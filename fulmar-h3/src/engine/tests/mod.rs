//! Unit and property tests for [`crate::engine`].

mod datagrams;
mod h3_behavior;
mod h3_clocks;
mod h3_conformance;
mod h3_rows;
pub(crate) mod peer;
mod seam;
mod silent_paths;

use super::*;
use crate::{
  ClientOptions, Limits, ServerOptions,
  quic::{ApplicationClose, ConnectionClose, TransportError, TransportErrorCode},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{BodyLength, Bytes, Method, RequestHead, ResponseHead, StatusCode};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  client::Resumption,
  crypto::{
    CryptoProvider, GetRandomFailed, Identity, SecureRandom,
    kx::{ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup},
  },
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
  server::{ServerSessionMemoryCache, WebPkiClientVerifier},
};
use http_semantics::priority::Priority;
use proptest::prelude::*;
use quic_sim::{Plan, SimNet};
use rcgen::{
  BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
  PKCS_ED25519,
};
use std::{
  collections::{BTreeMap, HashSet, VecDeque},
  error::Error as StdError,
  net::SocketAddr,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  time::Instant,
};

pub(super) const SERVER_NAME: &str = "localhost";

fn base_provider() -> &'static CryptoProvider {
  #[cfg(feature = "tls-aws-lc-rs")]
  {
    &fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER
  }
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  {
    &fulmar_tls::rustls_ring::DEFAULT_PROVIDER
  }
}

pub(super) fn fast_provider() -> Arc<CryptoProvider> {
  let mut provider = base_provider().clone();
  provider
    .kx_groups
    .to_mut()
    .retain(|group| group.name() == NamedGroup::X25519);
  Arc::new(provider)
}

pub(super) fn addr(s: &str) -> SocketAddr {
  s.parse().unwrap()
}

pub(super) fn client_addr(i: usize) -> SocketAddr {
  let port = 10_000 + (i % 50_000) as u16;
  let oct3 = ((i / 50_000) % 250) as u8;
  SocketAddr::from(([192, 0, 2, 10 + oct3], port))
}

pub(super) struct Ed25519Certs {
  authority: CertifiedIssuer<'static, KeyPair>,
  roots: Arc<RootCertStore>,
  pub(super) client: RustlsClientConfig,
  pub(super) server: RustlsServerConfig,
}

impl Ed25519Certs {
  pub(super) fn new(provider: Arc<CryptoProvider>) -> Self {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "test-ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let authority = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(authority.der().clone()).unwrap();
    let roots = Arc::new(roots);

    let (identity, key) = issue_ed25519(&authority, SERVER_NAME);

    let mut client = RustlsClientConfig::builder(provider.clone())
      .with_root_certificates(roots.clone())
      .with_no_client_auth()
      .unwrap();
    client.alpn_protocols = vec![ApplicationProtocol::Http3];

    let mut server = RustlsServerConfig::builder(provider)
      .with_no_client_auth()
      .with_single_cert(identity, key)
      .unwrap();
    server.alpn_protocols = vec![ApplicationProtocol::Http3];

    Self {
      authority,
      roots,
      client,
      server,
    }
  }

  fn with_unknown_client_auth(
    provider: Arc<CryptoProvider>,
  ) -> (RustlsClientConfig, RustlsServerConfig) {
    let base = Self::new(provider.clone());
    // Client cert signed by an authority the server does not trust.
    let mut other_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    other_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let other_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let other_ca = CertifiedIssuer::self_signed(other_params, other_key).unwrap();
    let (client_id, client_key) = issue_ed25519(&other_ca, "client.example");

    let mut client = RustlsClientConfig::builder(provider.clone())
      .with_root_certificates(base.roots.clone())
      .with_client_auth_cert(client_id, client_key)
      .unwrap();
    client.alpn_protocols = vec![ApplicationProtocol::Http3];

    let verifier = WebPkiClientVerifier::builder(base.roots.clone(), &provider)
      .build()
      .unwrap();
    let (server_id, server_key) = issue_ed25519(&base.authority, SERVER_NAME);
    let mut server = RustlsServerConfig::builder(provider)
      .with_client_cert_verifier(Arc::new(verifier))
      .with_single_cert(server_id, server_key)
      .unwrap();
    server.alpn_protocols = vec![ApplicationProtocol::Http3];
    (client, server)
  }
}

fn issue_ed25519(
  authority: &CertifiedIssuer<'static, KeyPair>,
  name: &str,
) -> (Arc<Identity<'static>>, PrivateKeyDer<'static>) {
  let mut params = CertificateParams::new([name.to_owned()]).unwrap();
  params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let cert: CertificateDer<'static> = params.signed_by(&key, authority).unwrap().into();
  let identity = Identity::from_cert_chain(vec![cert]).unwrap();
  (Arc::new(identity), PrivateKeyDer::from(key))
}

fn ecn_to_bits(ecn: Option<Ecn>) -> u8 {
  match ecn {
    None => 0,
    Some(Ecn::Ect1) => 0b01,
    Some(Ecn::Ect0) => 0b10,
    Some(Ecn::Ce) => 0b11,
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

pub(super) fn flush_engine<Ro: Role>(
  engine: &mut Engine<Ro>,
  local: SocketAddr,
  net: &mut SimNet,
  max_segments: usize,
  buf: &mut Vec<u8>,
) {
  let now = net.now();
  while let Some(tx) = engine.poll_transmit(now, max_segments, buf) {
    assert_eq!(buf.len(), tx.size());
    net.send(
      local,
      tx.destination(),
      ecn_to_bits(tx.ecn()),
      tx.segment_size(),
      buf,
    );
  }
}

pub(super) fn deliver_arrival<Ro: Role>(
  engine: &mut Engine<Ro>,
  now: Instant,
  arrival: &quic_sim::Arrival,
) {
  let mut meta = RecvMeta::new(arrival.from());
  if let Some(ecn) = bits_to_ecn(arrival.ecn()) {
    meta = meta.with_ecn(ecn);
  }
  if let Some(stride) = arrival.stride() {
    meta = meta.with_stride(stride);
  }
  engine.handle_datagrams(now, &meta, arrival.data());
}

/// Drives one client and one server over `SimNet` until `stop` returns true or `deadline` passes.
pub(super) fn drive_pair(
  net: &mut SimNet,
  (client, c_addr): (&mut Engine<Client>, SocketAddr),
  (server, s_addr): (&mut Engine<Server>, SocketAddr),
  deadline: Instant,
  (client_events, server_events): (&mut Vec<Event>, &mut Vec<Event>),
  mut stop: impl FnMut(&mut Engine<Client>, &mut Engine<Server>, &[Event], &[Event]) -> bool,
) {
  let mut buf = Vec::with_capacity(16_384);
  loop {
    flush_engine(client, c_addr, net, 10, &mut buf);
    flush_engine(server, s_addr, net, 10, &mut buf);
    while let Some(ev) = client.poll_event() {
      client_events.push(ev);
    }
    while let Some(ev) = server.poll_event() {
      server_events.push(ev);
    }
    if stop(client, server, client_events, server_events) {
      return;
    }

    let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min();
    let Some(at) = next_at else {
      return;
    };
    if at > deadline {
      return;
    }
    let arrivals = net.advance(at);
    for arrival in &arrivals {
      if arrival.to() == c_addr {
        deliver_arrival(client, at, arrival);
      } else if arrival.to() == s_addr {
        deliver_arrival(server, at, arrival);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }
}

pub(super) fn default_test_limits(is_server: bool) -> Limits {
  let base = if is_server {
    Limits::server()
  } else {
    Limits::client()
  };
  base.with_max_handshakes(64)
}

fn make_pair(
  provider: Arc<CryptoProvider>,
  start: Instant,
) -> (Ed25519Certs, Engine<Client>, Engine<Server>) {
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();
  let client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  (certs, client, server)
}

/// Builds a [`RequestHead`] via `fulmar_proto::Request::new` (since `RequestHead::new` is
/// crate-private in `fulmar-proto`).
pub(super) fn make_req(method: Method, uri: &str) -> RequestHead {
  fulmar_proto::Request::new(method, uri)
    .expect("valid request")
    .into_parts()
    .0
}

/// Builds a [`RequestHead`] via `HeadBuilder` so tests can supply CONNECT, `:protocol`, or raw
/// fields directly.
pub(super) fn make_raw_req(
  method: &[u8],
  scheme: Option<&[u8]>,
  authority: &[u8],
  path: Option<&[u8]>,
  protocol: Option<&[u8]>,
) -> RequestHead {
  let mut b = HeadBuilder::new(Version::H3);
  b.method(method);
  if let Some(s) = scheme {
    b.scheme(s);
  }
  b.authority(authority);
  if let Some(p) = path {
    b.path(p);
  }
  if let Some(proto) = protocol {
    b.protocol(proto);
  }
  b.take_request().expect("valid raw request head")
}

/// Public-API HTTP/3 POST echo server state used by endpoint tests.
#[derive(Default)]
struct EchoServer {
  bodies: BTreeMap<StreamKey, Vec<u8>>,
}

impl EchoServer {
  fn handle_event(&mut self, server: &mut Engine<Server>, now: Instant, ev: &Event) {
    match *ev {
      Event::Head(key) => {
        if let Some(req) = server.take_request(key) {
          let mut body = Vec::new();
          let res = if req.is_end() {
            Ok(BodyRead::End)
          } else {
            server.read_body_into(now, key, 64 * 1024, &mut body)
          };
          match res {
            Ok(BodyRead::End) => self.reply_and_release(server, now, key, body),
            Ok(BodyRead::More | BodyRead::Wait) => {
              self.bodies.insert(key, body);
            }
            Err(_) => {
              server.release(now, key);
            }
          }
        }
      }
      Event::Readable(key) => {
        if let Some(mut body) = self.bodies.remove(&key) {
          loop {
            match server.read_body_into(now, key, 64 * 1024, &mut body) {
              Ok(BodyRead::End) => {
                self.reply_and_release(server, now, key, body);
                break;
              }
              Ok(BodyRead::More) => continue,
              Ok(BodyRead::Wait) => {
                self.bodies.insert(key, body);
                break;
              }
              Err(_) => {
                server.release(now, key);
                break;
              }
            }
          }
        }
      }
      Event::Failed(key) => {
        self.bodies.remove(&key);
        server.release(now, key);
      }
      _ => {}
    }
  }

  fn reply_and_release(
    &mut self,
    server: &mut Engine<Server>,
    now: Instant,
    key: StreamKey,
    body: Vec<u8>,
  ) {
    let head = ResponseHead::new(StatusCode::OK);
    let len = body.len();
    if server
      .respond(now, key, &head, BodyLength::Exact(len as u64), len == 0)
      .is_ok()
      && len > 0
    {
      let _ = server.send(now, key, Bytes::from(body));
      let _ = server.finish(now, key, None);
    }
    server.release(now, key);
  }
}

/// Public-API HTTP/3 POST echo client tracker used by endpoint tests.
#[derive(Default)]
struct EchoClient {
  bodies: BTreeMap<StreamKey, Vec<u8>>,
  done: BTreeMap<StreamKey, Vec<u8>>,
}

impl EchoClient {
  fn start_post(
    &mut self,
    client: &mut Engine<Client>,
    now: Instant,
    cid: ConnId,
    payload: &[u8],
  ) -> StreamKey {
    let head = make_req(Method::POST, "https://localhost/echo");
    let end = payload.is_empty();
    let key = client
      .request(
        now,
        cid,
        head,
        BodyLength::Exact(payload.len() as u64),
        end,
        RequestSettings::default(),
      )
      .expect("echo request queued");
    if !end {
      let _ = client.send(now, key, Bytes::from(payload.to_vec()));
      let _ = client.finish(now, key, None);
    }
    self.bodies.insert(key, Vec::new());
    key
  }

  fn handle_event(&mut self, client: &mut Engine<Client>, now: Instant, ev: &Event) {
    match *ev {
      Event::Head(key) => {
        while let Some(resp) = client.take_response(key) {
          if !resp.is_interim() {
            self.drain_body(client, now, key);
          }
        }
      }
      Event::Readable(key) => {
        self.drain_body(client, now, key);
      }
      Event::Failed(key) => {
        self.bodies.remove(&key);
        client.release(now, key);
      }
      _ => {}
    }
  }

  fn drain_body(&mut self, client: &mut Engine<Client>, now: Instant, key: StreamKey) {
    let Some(mut buf) = self.bodies.remove(&key) else {
      return;
    };
    loop {
      match client.read_body_into(now, key, 64 * 1024, &mut buf) {
        Ok(BodyRead::End) => {
          self.done.insert(key, buf);
          client.release(now, key);
          break;
        }
        Ok(BodyRead::More) => continue,
        Ok(BodyRead::Wait) => {
          self.bodies.insert(key, buf);
          break;
        }
        Err(_) => {
          client.release(now, key);
          break;
        }
      }
    }
  }
}

fn send_h3_echo_pair(
  net: &mut SimNet,
  (client, ca, cid): (&mut Engine<Client>, SocketAddr, ConnId),
  (server, sa): (&mut Engine<Server>, SocketAddr),
  payload: &[u8],
  timeout: Duration,
) -> Vec<u8> {
  let mut ec = EchoClient::default();
  let mut es = EchoServer::default();
  let key = ec.start_post(client, net.now(), cid, payload);
  let deadline = net.now() + timeout;
  let mut buf = Vec::with_capacity(16_384);
  loop {
    let now = net.now();
    flush_engine(client, ca, net, 10, &mut buf);
    flush_engine(server, sa, net, 10, &mut buf);
    while let Some(ev) = client.poll_event() {
      ec.handle_event(client, now, &ev);
    }
    while let Some(ev) = server.poll_event() {
      es.handle_event(server, now, &ev);
    }
    if let Some(got) = ec.done.remove(&key) {
      return got;
    }
    let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .expect("echo stalled");
    assert!(next_at <= deadline, "echo timed out");
    let arrivals = net.advance(next_at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(client, next_at, a);
      } else if a.to() == sa {
        deliver_arrival(server, next_at, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= next_at) {
      client.handle_timeout(next_at);
    }
    if server.poll_timeout().is_some_and(|t| t <= next_at) {
      server.handle_timeout(next_at);
    }
  }
}

pub(super) fn connect_pair(
  net: &mut SimNet,
  client: &mut Engine<Client>,
  c_addr: SocketAddr,
  server: &mut Engine<Server>,
  s_addr: SocketAddr,
) -> (ConnId, ConnId) {
  let start = net.now();
  let cid = client.connect(start, s_addr, SERVER_NAME).unwrap();
  let mut c_ev = Vec::new();
  let mut s_ev = Vec::new();
  drive_pair(
    net,
    (client, c_addr),
    (server, s_addr),
    start + Duration::from_secs(10),
    (&mut c_ev, &mut s_ev),
    |_, _, ce, se| {
      ce.iter().any(|e| matches!(e, Event::Connected(_)))
        && se.iter().any(|e| matches!(e, Event::Connected(_)))
    },
  );
  let sid = s_ev
    .iter()
    .find_map(|e| match e {
      Event::Connected(id) => Some(*id),
      _ => None,
    })
    .expect("server did not connect");
  assert!(
    c_ev
      .iter()
      .any(|e| matches!(e, Event::Connected(id) if *id == cid)),
    "client did not connect: {c_ev:?}"
  );
  (cid, sid)
}

// ============================================================================
// 1. two_thousand_handshakes_at_20_percent_loss
// ============================================================================

#[test]
fn two_thousand_handshakes_at_20_percent_loss() {
  const TOTAL: usize = 2_000;
  const WAVE: usize = 24;

  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();

  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let s_addr = addr("192.0.2.2:443");
  let mut net = SimNet::new(2026_1227, start);
  net.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(200))
      .with_loss(200),
  );

  struct Slot {
    engine: Engine<Client>,
    id: ConnId,
    addr: SocketAddr,
    started_at: Instant,
    connected: bool,
    closed: bool,
    closing_at: Option<Instant>,
  }

  let mut active: Vec<Slot> = Vec::with_capacity(WAVE);
  let mut started = 0usize;
  let mut connected_count = 0usize;
  let mut timed_out_count = 0usize;
  let mut server_connected = 0usize;
  let mut server_closed = 0usize;
  let mut buf = Vec::with_capacity(16_384);

  loop {
    while active.len() < WAVE && started < TOTAL {
      let now = net.now();
      let mut engine = Engine::<Client>::new(c_cfg.clone(), false, now).unwrap();
      let id = engine.connect(now, s_addr, SERVER_NAME).unwrap();
      active.push(Slot {
        engine,
        id,
        addr: client_addr(started),
        started_at: now,
        connected: false,
        closed: false,
        closing_at: None,
      });
      started += 1;
    }

    for slot in &mut active {
      flush_engine(&mut slot.engine, slot.addr, &mut net, 10, &mut buf);
      if !slot.connected
        && slot.closing_at.is_none()
        && slot.engine.stage(slot.id) == Stage::Closing
      {
        slot.closing_at = Some(net.now());
      }
      while let Some(ev) = slot.engine.poll_event() {
        match ev {
          Event::Connected(id) => {
            assert_eq!(id, slot.id);
            slot.connected = true;
            connected_count += 1;
            slot.engine.abort(net.now(), id, Code::NO_ERROR);
          }
          Event::Closed(id, err) => {
            assert_eq!(id, slot.id);
            if !slot.connected {
              assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Connect));
              assert_eq!(err.retry_class(), RetryClass::Unprocessed);
              let closed_at = slot.closing_at.unwrap_or_else(|| net.now());
              assert_eq!(
                closed_at.saturating_duration_since(slot.started_at),
                Duration::from_secs(10),
                "connect timeout must fire after exactly 10 s"
              );
              timed_out_count += 1;
            }
            slot.closed = true;
          }
          _ => {}
        }
      }
    }

    flush_engine(&mut server, s_addr, &mut net, 10, &mut buf);
    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Connected(_) => server_connected += 1,
        Event::Closed(_, _) => server_closed += 1,
        _ => {}
      }
    }

    active.retain(|slot| !(slot.closed && slot.engine.is_empty()));

    if started == TOTAL && active.is_empty() && server.is_empty() {
      break;
    }

    let next_client = active
      .iter_mut()
      .filter_map(|s| s.engine.poll_timeout())
      .min();
    let next_at = [net.next(), server.poll_timeout(), next_client]
      .into_iter()
      .flatten()
      .min()
      .expect("simulation stalled before draining");

    let arrivals = net.advance(next_at);
    for arrival in &arrivals {
      if arrival.to() == s_addr {
        deliver_arrival(&mut server, next_at, arrival);
      } else if let Some(slot) = active.iter_mut().find(|s| s.addr == arrival.to()) {
        deliver_arrival(&mut slot.engine, next_at, arrival);
      }
    }

    if server.poll_timeout().is_some_and(|t| t <= next_at) {
      server.handle_timeout(next_at);
    }
    for slot in &mut active {
      if slot.engine.poll_timeout().is_some_and(|t| t <= next_at) {
        slot.engine.handle_timeout(next_at);
        if !slot.connected
          && slot.closing_at.is_none()
          && slot.engine.stage(slot.id) == Stage::Closing
        {
          slot.closing_at = Some(next_at);
        }
      }
    }
  }

  assert_eq!(connected_count + timed_out_count, TOTAL);
  assert!(connected_count > 0, "expected successful handshakes");
  assert!(server.is_empty());

  let stats = server.stats();
  assert_eq!(stats.connections(), 0);
  assert_eq!(stats.accepted(), server_closed as u64);
  assert!(stats.accepted() <= TOTAL as u64);
  assert!(stats.handshakes_failed() + server_connected as u64 >= stats.accepted());
  assert_eq!(stats.refused(), 0);
  assert_eq!(stats.ignored(), 0);
  assert_eq!(stats.panics(), 0);
  assert_eq!(stats.endpoint_panics(), 0);
  assert_eq!(stats.foreign(), 0);
  assert_eq!(stats.foreign_dropped(), 0);
  assert_eq!(stats.answers_dropped(), 0);
  assert_eq!(stats.unreachable(), 0);
  assert!(stats.datagrams_in() > 0 && stats.bytes_in() > 0);
  assert!(stats.datagrams_out() > 0 && stats.bytes_out() > 0);
}

// ============================================================================
// 2. every_end_has_its_reason
// ============================================================================

#[test]
fn every_end_has_its_reason() {
  let provider = fast_provider();

  // Direct verification of every QUIC close reason before and after Connected.
  let rows: Vec<(ConnectionError, ErrorKind, ErrorKind, Option<u64>)> = vec![
    (
      ConnectionError::TransportError(TransportError::from(TransportErrorCode::crypto(42))),
      ErrorKind::Tls,
      ErrorKind::Tls,
      None,
    ),
    (
      ConnectionError::ConnectionClosed(ConnectionClose {
        error_code: TransportErrorCode::crypto(48),
        frame_type: None,
        reason: QuicBytes::new(),
      }),
      ErrorKind::Tls,
      ErrorKind::Tls,
      None,
    ),
    (
      ConnectionError::TransportError(TransportError::from(TransportErrorCode::crypto(0x78))),
      ErrorKind::OtherVersion,
      ErrorKind::Tls,
      None,
    ),
    (
      ConnectionError::ConnectionClosed(ConnectionClose {
        error_code: TransportErrorCode::crypto(0x78),
        frame_type: None,
        reason: QuicBytes::new(),
      }),
      ErrorKind::OtherVersion,
      ErrorKind::Tls,
      None,
    ),
    (
      ConnectionError::TransportError(TransportError::from(TransportErrorCode::PROTOCOL_VIOLATION)),
      ErrorKind::Connect,
      ErrorKind::Protocol,
      None,
    ),
    (
      ConnectionError::ConnectionClosed(ConnectionClose {
        error_code: TransportErrorCode::NO_ERROR,
        frame_type: None,
        reason: QuicBytes::new(),
      }),
      ErrorKind::Connect,
      ErrorKind::Closed,
      None,
    ),
    (
      ConnectionError::ConnectionClosed(ConnectionClose {
        error_code: TransportErrorCode::CONNECTION_REFUSED,
        frame_type: None,
        reason: QuicBytes::new(),
      }),
      ErrorKind::Connect,
      ErrorKind::Protocol,
      None,
    ),
    (
      ConnectionError::ApplicationClosed(ApplicationClose {
        error_code: VarInt::from_u32(0x010b),
        reason: QuicBytes::new(),
      }),
      ErrorKind::Connect,
      ErrorKind::Closed,
      Some(0x010b),
    ),
    (
      ConnectionError::Reset,
      ErrorKind::Connect,
      ErrorKind::Closed,
      None,
    ),
    (
      ConnectionError::TimedOut,
      ErrorKind::Timeout(Phase::Connect),
      ErrorKind::Timeout(Phase::Idle),
      None,
    ),
    (
      ConnectionError::VersionMismatch,
      ErrorKind::Connect,
      ErrorKind::Protocol,
      None,
    ),
    (
      ConnectionError::LocallyClosed,
      ErrorKind::Internal,
      ErrorKind::Internal,
      None,
    ),
    (
      ConnectionError::CidsExhausted,
      ErrorKind::Internal,
      ErrorKind::Internal,
      None,
    ),
  ];

  for (reason, before_kind, after_kind, expected_code) in rows {
    let before = classify_lost(reason.clone(), false, None);
    assert_eq!(before.kind(), before_kind);
    assert_eq!(before.retry_class(), RetryClass::Unprocessed);
    assert_eq!(before.code(), expected_code);
    assert!(before.source().is_some());

    let after = classify_lost(reason, true, None);
    assert_eq!(after.kind(), after_kind);
    assert_eq!(after.retry_class(), RetryClass::Unknown);
    assert_eq!(after.code(), expected_code);
    assert!(after.source().is_some());
  }

  // End-to-end: TLS alert BEFORE Connected (untrusted server certificate).
  {
    let start = epoch();
    let certs_a = Ed25519Certs::new(provider.clone());
    let certs_b = Ed25519Certs::new(provider.clone());
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs_a.client))
        .with_limits(default_test_limits(false))
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs_b.server))
        .with_limits(default_test_limits(true))
        .isolate_panics(false),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(101, start);
    let (ca, sa) = (addr("192.0.2.1:50001"), addr("192.0.2.2:443"));
    let _ = client.connect(start, sa, SERVER_NAME).unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      start + Duration::from_secs(10),
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    assert_eq!(ce.len(), 1, "expected exactly one Closed on client: {ce:?}");
    let Event::Closed(_, err) = &ce[0] else {
      panic!("expected Closed, got {ce:?}");
    };
    assert_eq!(err.kind(), ErrorKind::Tls);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      err
        .source()
        .and_then(|s| s.downcast_ref::<rustls::Error>())
        .is_some(),
      "TLS source must be rustls::Error"
    );
    assert_eq!(se.len(), 1);
    let Event::Closed(_, serr) = &se[0] else {
      panic!("expected Closed on server, got {se:?}");
    };
    assert_eq!(serr.kind(), ErrorKind::Tls);
    assert_eq!(serr.retry_class(), RetryClass::Unprocessed);
  }

  // End-to-end: TLS alert AFTER Connected (client finishes handshake, server rejects client cert).
  {
    let start = epoch();
    let (c_tls, s_tls) = Ed25519Certs::with_unknown_client_auth(provider.clone());
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(c_tls))
        .with_limits(default_test_limits(false))
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(s_tls))
        .with_limits(default_test_limits(true))
        .isolate_panics(false),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(102, start);
    let (ca, sa) = (addr("192.0.2.1:50002"), addr("192.0.2.2:443"));
    let _ = client.connect(start, sa, SERVER_NAME).unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      start + Duration::from_secs(10),
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    // Client reached Connected before server rejected its certificate with a TLS alert.
    assert!(matches!(ce.first(), Some(Event::Connected(_))));
    let Event::Closed(_, cerr) = ce.last().unwrap() else {
      panic!("expected Closed on client: {ce:?}");
    };
    assert_eq!(cerr.kind(), ErrorKind::Tls);
    assert_eq!(cerr.retry_class(), RetryClass::Unknown);
    // Server rejected before Connected -> Unprocessed with rustls::Error source.
    assert_eq!(se.len(), 1);
    let Event::Closed(_, serr) = &se[0] else {
      panic!("expected Closed on server: {se:?}");
    };
    assert_eq!(serr.kind(), ErrorKind::Tls);
    assert_eq!(serr.retry_class(), RetryClass::Unprocessed);
    assert!(
      serr
        .source()
        .and_then(|s| s.downcast_ref::<rustls::Error>())
        .is_some(),
      "server TLS error must have rustls::Error source"
    );
  }

  // End-to-end: ApplicationClosed after Connected on both roles (with code).
  {
    let start = epoch();
    let (_, mut client, mut server) = make_pair(provider.clone(), start);
    let mut net = SimNet::new(103, start);
    let (ca, sa) = (addr("192.0.2.1:50003"), addr("192.0.2.2:443"));
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);
    server.abort(net.now(), sid, Code::REQUEST_REJECTED);
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let deadline = net.now() + Duration::from_secs(10);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      deadline,
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    assert_eq!(ce.len(), 1);
    let Event::Closed(closed_id, cerr) = &ce[0] else {
      panic!("expected Closed on client");
    };
    assert_eq!(*closed_id, cid);
    assert_eq!(cerr.kind(), ErrorKind::Closed);
    assert_eq!(cerr.retry_class(), RetryClass::Unknown);
    assert_eq!(cerr.code(), Some(Code::REQUEST_REJECTED.get()));

    assert_eq!(se.len(), 1);
    let Event::Closed(closed_sid, serr) = &se[0] else {
      panic!("expected Closed on server");
    };
    assert_eq!(*closed_sid, sid);
    assert_eq!(serr.kind(), ErrorKind::Closed);
    assert_eq!(serr.retry_class(), RetryClass::Unknown);
    assert_eq!(serr.code(), Some(Code::REQUEST_REJECTED.get()));
    assert!(client.poll_event().is_none());
    assert!(server.poll_event().is_none());
  }

  // End-to-end: Idle Timeout after Connected (TimedOut -> Timeout(Idle) / Unknown).
  {
    let start = epoch();
    let certs = Ed25519Certs::new(provider.clone());
    let short_idle = Timeouts::client().with_idle(Some(Duration::from_millis(500)));
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client))
        .with_limits(default_test_limits(false))
        .with_timeouts(short_idle)
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server))
        .with_limits(default_test_limits(true))
        .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_millis(500))))
        .isolate_panics(false),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(104, start);
    let (ca, sa) = (addr("192.0.2.1:50004"), addr("192.0.2.2:443"));
    let _ = connect_pair(&mut net, &mut client, ca, &mut server, sa);
    // Drop everything so idle timeout fires on both sides.
    net.set_plan(Plan::new().with_down(true));
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let deadline = net.now() + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      deadline,
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    let Event::Closed(_, cerr) = ce.last().unwrap() else {
      panic!("expected idle Closed on client: {ce:?}");
    };
    assert_eq!(cerr.kind(), ErrorKind::Timeout(Phase::Idle));
    assert_eq!(cerr.retry_class(), RetryClass::Unknown);
    let Event::Closed(_, serr) = se.last().unwrap() else {
      panic!("expected idle Closed on server: {se:?}");
    };
    assert_eq!(serr.kind(), ErrorKind::Timeout(Phase::Idle));
    assert_eq!(serr.retry_class(), RetryClass::Unknown);
  }

  // End-to-end: abort between the last packet of the handshake and the next poll -> Closed, never Connected.
  {
    let start = epoch();
    let (_, mut client, mut server) = make_pair(provider.clone(), start);
    let mut net = SimNet::new(105, start);
    let (ca, sa) = (addr("192.0.2.1:50005"), addr("192.0.2.2:443"));
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();
    let mut buf = Vec::with_capacity(16_384);

    // Step until the client receives the server's handshake flight (which makes QUIC queue Connected),
    // WITHOUT calling client.poll_event() / poll_transmit() in between.
    let mut aborted = false;
    while let Some(at) = {
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      if !aborted {
        flush_engine(&mut client, ca, &mut net, 10, &mut buf);
      }
      net.next()
    } {
      let arrivals = net.advance(at);
      for arrival in &arrivals {
        if arrival.to() == sa {
          deliver_arrival(&mut server, at, arrival);
        } else if arrival.to() == ca {
          deliver_arrival(&mut client, at, arrival);
        }
      }
      if !aborted
        && client
          .get(cid)
          .is_some_and(|conn| !conn.quic.is_handshaking())
      {
        client.abort(at, cid, Code::REQUEST_CANCELLED);
        aborted = true;
        break;
      }
    }
    assert!(aborted);

    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let deadline = net.now() + Duration::from_secs(10);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      deadline,
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    assert!(
      !ce.iter().any(|e| matches!(e, Event::Connected(_))),
      "aborted connection must never emit Connected: {ce:?}"
    );
    assert_eq!(ce.len(), 1);
    let Event::Closed(id, err) = &ce[0] else {
      panic!("expected Closed: {ce:?}");
    };
    assert_eq!(*id, cid);
    assert_eq!(err.kind(), ErrorKind::Closed);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(err.code(), Some(Code::REQUEST_CANCELLED.get()));
  }

  // End-to-end: accept failure response packet reaches client promptly instead of timing out.
  {
    let start = epoch();
    let certs = Ed25519Certs::new(provider.clone());
    // Client ALPN differs from server ALPN -> rustls rejects inside `accept` -> AcceptError with response!
    let mut bad_client_tls = certs.client.clone();
    bad_client_tls.alpn_protocols = vec![ApplicationProtocol::from(b"not-h3".as_slice())];

    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(bad_client_tls))
        .with_limits(default_test_limits(false))
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server))
        .with_limits(default_test_limits(true))
        .isolate_panics(false),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(106, start);
    let (ca, sa) = (addr("192.0.2.1:50006"), addr("192.0.2.2:443"));
    let _ = client.connect(start, sa, SERVER_NAME).unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      start + Duration::from_secs(5),
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    assert!(
      net.now().saturating_duration_since(start) < Duration::from_secs(5),
      "client should see refusal promptly (after QUIC drain), not wait for 10 s connect timeout"
    );
    assert_eq!(ce.len(), 1);
    let Event::Closed(_, err) = &ce[0] else {
      panic!("expected Closed on client: {ce:?}");
    };
    assert_eq!(err.kind(), ErrorKind::OtherVersion);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(server.stats().handshakes_failed(), 1);
  }
}

// ============================================================================
// 3. every_attempt_is_answered
// ============================================================================

#[test]
fn every_attempt_is_answered() {
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider.clone());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");

  // Helper: craft a fresh client Initial datagram.
  let make_initial =
    |now: Instant, seed_idx: usize| -> (Engine<Client>, ConnId, SocketAddr, Vec<u8>) {
      let mut client = Engine::<Client>::new(c_cfg.clone(), false, now).unwrap();
      let cid = client.connect(now, sa, SERVER_NAME).unwrap();
      let mut buf = Vec::new();
      let tx = client.poll_transmit(now, 1, &mut buf).unwrap();
      assert_eq!(buf.len(), tx.size());
      (client, cid, client_addr(seed_idx), buf)
    };

  // Test each Admission outcome 9 times (max_incoming == 8 in cfg(test)), then verify an honest
  // 10th client connects! If ANY Incoming leaked, the 9th or 10th would be ignored by quinn-proto.
  for case in [
    "refuse",
    "ignore",
    "retry",
    "panic",
    "double_retry",
    "stopping",
  ] {
    let start = epoch();
    let mode = Arc::new(AtomicUsize::new(0)); // 0 = scripted case, 1 = Accept
    let mode_cb = mode.clone();
    let case_str = case;

    let mut s_opts = ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .with_admission(move |_attempt: &Attempt<'_>| {
        if mode_cb.load(Ordering::Relaxed) == 1 {
          return Admit::Accept;
        }
        match case_str {
          "refuse" => Admit::Refuse,
          "ignore" => Admit::Ignore,
          "retry" | "double_retry" => Admit::Retry,
          "panic" => panic!("admission panic"),
          _ => Admit::Accept,
        }
      });
    // Enable panic isolation only for the admission panic case.
    s_opts = s_opts.isolate_panics(case == "panic");
    let s_cfg = ServerConfig::new(s_opts).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    if case == "stopping" {
      server.stop_accepting();
    }

    let mut answer_lens = Vec::new();
    let mut out = Vec::new();
    for i in 0..9 {
      let (mut client, _cid, ca, pkt) = make_initial(start, i);
      server.handle_datagrams(start, &RecvMeta::new(ca), &pkt);
      let mut answered = None;
      while let Some(tx) = server.poll_transmit(start, 1, &mut out) {
        assert_eq!(out.len(), tx.size());
        if tx.destination() == ca {
          answer_lens.push(out.len());
          answered = Some(out.clone());
          break;
        }
      }
      match case {
        "refuse" | "stopping" => {
          let resp = answered.expect("refuse must emit CONNECTION_REFUSED packet");
          // Verify `buf` was cleared between answers: second answer must not grow cumulatively.
          if answer_lens.len() >= 2 {
            assert!(
              answer_lens[1] < answer_lens[0] * 2,
              "buf was not cleared between answers: {answer_lens:?}"
            );
          }
          // Feed refusal to client -> client closes with Connect/Unprocessed promptly.
          client.handle_datagrams(start, &RecvMeta::new(sa), &resp);
          let mut closed_err = None;
          for _ in 0..10 {
            if let Some(Event::Closed(_, err)) = client.poll_event() {
              closed_err = Some(err);
              break;
            }
            if let Some(next) = client.poll_timeout() {
              client.handle_timeout(next);
            }
          }
          let err = closed_err.expect("refused client should close");
          assert_eq!(err.kind(), ErrorKind::Connect);
          assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        }
        "ignore" | "panic" => {
          assert!(answered.is_none(), "{case} must not emit a response");
        }
        "retry" => {
          assert!(answered.is_some(), "retry must emit Retry packet");
          if answer_lens.len() >= 2 {
            assert!(
              answer_lens[1] < answer_lens[0] * 2,
              "buf was not cleared between Retry answers: {answer_lens:?}"
            );
          }
        }
        "double_retry" => {
          // Client answers the Retry; server's Admission asks for Retry AGAIN -> must fall back to Accept!
          let retry_pkt = answered.expect("first retry must emit Retry packet");
          client.handle_datagrams(start, &RecvMeta::new(sa), &retry_pkt);
          let mut second_init = Vec::new();
          assert!(client.poll_transmit(start, 1, &mut second_init).is_some());
          server.handle_datagrams(start, &RecvMeta::new(ca), &second_init);
          assert_eq!(
            server.stats().accepted(),
            (i + 1) as u64,
            "second Retry must fall back to accept"
          );
        }
        _ => unreachable!(),
      }
    }

    match case {
      "refuse" | "stopping" => assert_eq!(server.stats().refused(), 9),
      "ignore" => assert_eq!(server.stats().ignored(), 9),
      "panic" => {
        assert_eq!(server.stats().panics(), 9);
        assert_eq!(server.stats().ignored(), 9);
      }
      "retry" => assert_eq!(server.stats().retried(), 9),
      "double_retry" => {
        assert_eq!(server.stats().retried(), 9);
        assert_eq!(server.stats().accepted(), 9);
      }
      _ => unreachable!(),
    }

    if case != "stopping" {
      // Now switch Admission to Accept and verify an honest 10th client completes the handshake.
      mode.store(1, Ordering::Relaxed);
      let mut net = SimNet::new(200, start);
      let mut honest = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
      let _ = connect_pair(&mut net, &mut honest, client_addr(99), &mut server, sa);
    }
  }

  // Also test open >= max_connections -> Refuse, and handshakes >= max_handshakes -> Ignore,
  // and 9 failing accepts followed by an honest client!
  {
    let start = epoch();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(
          Limits::server()
            .with_max_connections(1)
            .with_max_handshakes(1),
        )
        .isolate_panics(false),
    )
    .unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(201, start);
    let mut c1 = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let _ = connect_pair(&mut net, &mut c1, client_addr(1), &mut server, sa);

    let mut out = Vec::new();
    for i in 0..9 {
      let (_, _, ca, pkt) = make_initial(net.now(), 20 + i);
      server.handle_datagrams(net.now(), &RecvMeta::new(ca), &pkt);
      assert!(server.poll_transmit(net.now(), 1, &mut out).is_some());
    }
    assert_eq!(server.stats().refused(), 9);
  }

  {
    let start = epoch();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(
          Limits::server()
            .with_max_connections(10)
            .with_max_handshakes(1),
        )
        .isolate_panics(false),
    )
    .unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    // 1st attempt occupies the 1 handshake slot.
    let (_, _, ca0, pkt0) = make_initial(start, 100);
    server.handle_datagrams(start, &RecvMeta::new(ca0), &pkt0);
    assert_eq!(server.stats().accepted(), 1);
    // Next 9 attempts hit handshakes >= max_handshakes -> Ignore.
    for i in 0..9 {
      let (_, _, ca, pkt) = make_initial(start, 101 + i);
      server.handle_datagrams(start, &RecvMeta::new(ca), &pkt);
    }
    assert_eq!(server.stats().ignored(), 9);
  }

  // 9 failed accepts (ALPN mismatch), then 1 honest client succeeds.
  {
    let start = epoch();
    let mut bad_tls = certs.client.clone();
    bad_tls.alpn_protocols = vec![ApplicationProtocol::from(b"bad".as_slice())];
    let bad_c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(bad_tls))
        .with_limits(default_test_limits(false))
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(default_test_limits(true))
        .isolate_panics(false),
    )
    .unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut out = Vec::new();
    for i in 0..9 {
      let mut bad_c = Engine::<Client>::new(bad_c_cfg.clone(), false, start).unwrap();
      let _ = bad_c.connect(start, sa, SERVER_NAME).unwrap();
      let mut pkt = Vec::new();
      assert!(bad_c.poll_transmit(start, 1, &mut pkt).is_some());
      server.handle_datagrams(start, &RecvMeta::new(client_addr(200 + i)), &pkt);
      assert!(server.poll_transmit(start, 1, &mut out).is_some());
    }
    assert_eq!(server.stats().handshakes_failed(), 9);

    let mut net = SimNet::new(202, start);
    let mut honest = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let _ = connect_pair(&mut net, &mut honest, client_addr(300), &mut server, sa);
  }
}

// ============================================================================
// 4. a_flood_of_first_packets
// ============================================================================

#[test]
fn a_flood_of_first_packets() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true)) // max_handshakes = 64 -> >32 triggers Retry
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();

  // Build one valid Initial packet template and replay it with distinct spoofed DCIDs/sources.
  // Actually each spoofed packet needs a distinct valid Initial (quinn-proto parses Initial header
  // and validates decryption only on `accept`, and for `retry` only needs valid Initial header
  // protection). Generating 35 real Initials and rotating spoofed source addresses + unique DCIDs
  // for the remaining ones exercises `accept` on the first 33 and `retry` on 34..=10_000!
  // Wait: quinn-proto's `handle_first_packet` unprotects the Initial header with initial_keys(dcid)
  // BEFORE creating `Incoming`, so changing DCID changes header protection key. Reusing one valid
  // client Initial packet with a distinct `src_addr` still hits `connection_ids_initial` if DCID
  // matches an active accepted connection, whereas after the 33rd is Retried (`retry` removes the
  // initial DCID from `connection_ids_initial` immediately!), the SAME valid 34th Initial packet
  // can be replayed 9,967 times from 9,967 spoofed addresses and EVERY SINGLE ONE enters `admit`
  // and triggers `Retry`!
  let mut out = Vec::new();
  for i in 0..33 {
    let mut spoof = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let _ = spoof.connect(start, sa, SERVER_NAME).unwrap();
    let mut pkt = Vec::new();
    assert!(spoof.poll_transmit(start, 1, &mut pkt).is_some());
    server.handle_datagrams(start, &RecvMeta::new(client_addr(i)), &pkt);
  }
  assert_eq!(server.stats().accepted(), 33);
  assert_eq!(server.stats().retried(), 0);

  // 34th..=10_000th spoofed Initials: all get Retry!
  let mut template_client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
  let _ = template_client.connect(start, sa, SERVER_NAME).unwrap();
  let mut template_pkt = Vec::new();
  assert!(
    template_client
      .poll_transmit(start, 1, &mut template_pkt)
      .is_some()
  );

  for i in 33..10_000 {
    let spoof_ip = SocketAddr::from((
      [198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8],
      1024 + (i % 60_000) as u16,
    ));
    server.handle_datagrams(start, &RecvMeta::new(spoof_ip), &template_pkt);
    // Drain answer queue periodically so answers don't overflow during the flood.
    let _ = server.poll_transmit(start, 1, &mut out);
  }
  assert_eq!(server.stats().accepted(), 33);
  assert_eq!(server.stats().retried(), 10_000 - 33);

  // Drain any queued responses so the honest client's Retry answer isn't crowded out.
  while server.poll_transmit(start, 1, &mut out).is_some() {}

  // Meanwhile an honest client connects through Retry and succeeds!
  let mut net = SimNet::new(400, start);
  let mut honest = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let ha = addr("203.0.113.5:55555");
  let _ = connect_pair(&mut net, &mut honest, ha, &mut server, sa);
  assert_eq!(server.stats().accepted(), 34);
  assert!(server.stats().retried() > 10_000 - 33);
}

// ============================================================================
// 5. a_panic_stays_in_its_connection
// ============================================================================

#[test]
fn a_panic_stays_in_its_connection() {
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(Limits::client().with_max_handshakes(128))
      .isolate_panics(true),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(Limits::server().with_max_handshakes(128))
      .isolate_panics(true),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");

  for site in [
    PanicAt::Poll,
    PanicAt::PollTransmit,
    PanicAt::HandleTimeout,
    PanicAt::HandleEvent,
    PanicAt::Drop,
  ] {
    let start = epoch();
    let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(500, start);
    let mut clients: Vec<(Engine<Client>, ConnId, SocketAddr, Option<ConnId>)> =
      Vec::with_capacity(100);
    let mut buf = Vec::with_capacity(16_384);

    // Open 100 connections in small batches of 25 so handshakes complete quickly.
    for batch in 0..4 {
      let base_idx = batch * 25;
      for k in 0..25 {
        let idx = base_idx + k;
        let ca = client_addr(idx);
        let mut c = Engine::<Client>::new(c_cfg.clone(), false, net.now()).unwrap();
        let cid = c.connect(net.now(), sa, SERVER_NAME).unwrap();
        clients.push((c, cid, ca, None));
      }
      // Drive until all clients in this batch are Connected on both sides.
      let mut connected_server_ids = Vec::new();
      let deadline = net.now() + Duration::from_secs(5);
      loop {
        for (c, _, ca, _) in &mut clients[base_idx..] {
          flush_engine(c, *ca, &mut net, 10, &mut buf);
          while c.poll_event().is_some() {}
        }
        flush_engine(&mut server, sa, &mut net, 10, &mut buf);
        while let Some(ev) = server.poll_event() {
          if let Event::Connected(sid) = ev {
            connected_server_ids.push(sid);
          }
        }
        if connected_server_ids.len() == 25
          && clients[base_idx..]
            .iter()
            .all(|(c, cid, _, _)| c.stage(*cid) == Stage::Open)
        {
          break;
        }
        let next_at = net.next().unwrap_or(deadline);
        assert!(next_at <= deadline, "batch handshake timed out");
        let arrivals = net.advance(next_at);
        for arrival in &arrivals {
          if arrival.to() == sa {
            deliver_arrival(&mut server, next_at, arrival);
          } else if let Some((c, _, _, _)) =
            clients.iter_mut().find(|(_, _, ca, _)| *ca == arrival.to())
          {
            deliver_arrival(c, next_at, arrival);
          }
        }
      }
      for sid in connected_server_ids {
        let remote = server.info(sid).unwrap().remote();
        let entry = clients
          .iter_mut()
          .find(|(_, _, ca, _)| *ca == remote)
          .unwrap();
        entry.3 = Some(sid);
      }
    }

    assert_eq!(server.stats().connections(), 100);
    let victim_sid = clients[0].3.unwrap();
    server.test_arm_panic(victim_sid, site);

    // Trigger the panic at the exact named site on connection 0.
    let victim_cid = clients[0].1;
    let mut victim_echo = EchoClient::default();
    match site {
      PanicAt::Poll => {
        // Send an HTTP/3 POST from client 0 so server's turn runs `poll()`.
        let _ = victim_echo.start_post(&mut clients[0].0, net.now(), victim_cid, b"trigger");
      }
      PanicAt::PollTransmit => {
        let _ = victim_echo.start_post(&mut clients[0].0, net.now(), victim_cid, b"trigger");
      }
      PanicAt::HandleTimeout => {
        // Set victim's `next` deadline to fire immediately so `handle_timeout` serves victim.
        let trigger_at = net.now() + Duration::from_millis(5);
        server.test_set_next(victim_sid, Some(trigger_at));
        let _ = net.advance(trigger_at);
        server.handle_timeout(trigger_at);
      }
      PanicAt::HandleEvent => {
        // Deliver a packet from client 0 to server so `one()` runs `conn.quic.handle_event`.
        let _ = victim_echo.start_post(&mut clients[0].0, net.now(), victim_cid, b"trigger");
      }
      PanicAt::Drop => {
        // Abort victim so QUIC closes & drains it, triggering `gone(victim)` -> `drop(conn)`.
        server.abort(net.now(), victim_sid, Code::NO_ERROR);
      }
    }

    // Queue an HTTP/3 POST echo message on all other 99 connections!
    let msg = b"echo-survives-panic";
    let mut survivor_clients: Vec<(EchoClient, StreamKey)> = Vec::with_capacity(99);
    for (c, cid, _, _) in &mut clients[1..] {
      let mut ec = EchoClient::default();
      let key = ec.start_post(c, net.now(), *cid, msg);
      survivor_clients.push((ec, key));
    }
    let mut echo_server = EchoServer::default();

    // Drive until victim is Closed on server AND all 99 survivors received their echoed payload!
    let mut victim_closed = None;
    let deadline = net.now() + Duration::from_secs(10);
    loop {
      let now = net.now();
      for (idx, (c, _, ca, _)) in clients.iter_mut().enumerate() {
        flush_engine(c, *ca, &mut net, 10, &mut buf);
        while let Some(ev) = c.poll_event() {
          if idx > 0 {
            survivor_clients[idx - 1].0.handle_event(c, now, &ev);
          }
        }
      }
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      while let Some(ev) = server.poll_event() {
        match ev {
          Event::Closed(sid, err) if sid == victim_sid => {
            victim_closed = Some(err);
          }
          other => {
            echo_server.handle_event(&mut server, now, &other);
          }
        }
      }
      let all_echoed = survivor_clients
        .iter()
        .all(|(ec, key)| ec.done.get(key).is_some_and(|got| got == msg));
      if victim_closed.is_some() && all_echoed {
        break;
      }
      let next_c = clients
        .iter_mut()
        .filter_map(|(c, _, _, _)| c.poll_timeout())
        .min();
      let next_at = [net.next(), server.poll_timeout(), next_c]
        .into_iter()
        .flatten()
        .min()
        .expect("stalled");
      assert!(
        next_at <= deadline,
        "timed out waiting for panic site {site:?}"
      );
      let arrivals = net.advance(next_at);
      for arrival in &arrivals {
        if arrival.to() == sa {
          deliver_arrival(&mut server, next_at, arrival);
        } else if let Some((c, _, _, _)) =
          clients.iter_mut().find(|(_, _, ca, _)| *ca == arrival.to())
        {
          deliver_arrival(c, next_at, arrival);
        }
      }
      if server.poll_timeout().is_some_and(|t| t <= next_at) {
        server.handle_timeout(next_at);
      }
      for (c, _, _, _) in &mut clients {
        if c.poll_timeout().is_some_and(|t| t <= next_at) {
          c.handle_timeout(next_at);
        }
      }
    }

    let err = victim_closed.unwrap();
    if site != PanicAt::Drop {
      assert_eq!(err.kind(), ErrorKind::Internal);
      assert_eq!(err.retry_class(), RetryClass::Unknown);
    }
    assert_eq!(server.stats().panics(), 1, "site {site:?}");
    assert_eq!(server.stats().connections(), 99, "site {site:?}");
    for (ec, key) in &survivor_clients {
      assert_eq!(ec.done.get(key).map(Vec::as_slice), Some(msg.as_slice()));
    }
  }
}

// ============================================================================
// 6. three_panics_in_the_endpoint
// ============================================================================

#[test]
fn three_panics_in_the_endpoint() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(default_test_limits(false))
      .isolate_panics(true),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .isolate_panics(true),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(600, start);

  // Establish an existing open connection.
  let mut open_client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
  let open_addr = client_addr(0);
  let (open_cid, _) = connect_pair(&mut net, &mut open_client, open_addr, &mut server, sa);

  // First two endpoint panics: new clients still get accepted.
  for n in 1..=2 {
    server.test_arm_endpoint_panic();
    server.handle_datagrams(net.now(), &RecvMeta::new(client_addr(500 + n)), &[0; 20]);
    assert_eq!(server.stats().endpoint_panics(), n as u64);

    let mut c = Engine::<Client>::new(c_cfg.clone(), false, net.now()).unwrap();
    let _ = connect_pair(&mut net, &mut c, client_addr(10 + n), &mut server, sa);
  }

  // Third endpoint panic: stopping = true for good; new attempts are refused.
  server.test_arm_endpoint_panic();
  server.handle_datagrams(net.now(), &RecvMeta::new(client_addr(503)), &[0; 20]);
  assert_eq!(server.stats().endpoint_panics(), 3);

  let mut newcomer = Engine::<Client>::new(c_cfg, false, net.now()).unwrap();
  let _ = newcomer.connect(net.now(), sa, SERVER_NAME).unwrap();
  let mut init_pkt = Vec::new();
  assert!(
    newcomer
      .poll_transmit(net.now(), 1, &mut init_pkt)
      .is_some()
  );
  server.handle_datagrams(net.now(), &RecvMeta::new(client_addr(99)), &init_pkt);
  let mut resp = Vec::new();
  assert!(server.poll_transmit(net.now(), 1, &mut resp).is_some());
  assert_eq!(server.stats().refused(), 1);

  // Meanwhile the existing open connection continues echoing normally.
  let echoed = send_h3_echo_pair(
    &mut net,
    (&mut open_client, open_addr, open_cid),
    (&mut server, sa),
    b"still-alive",
    Duration::from_secs(2),
  );
  assert_eq!(echoed, b"still-alive");
}

// ============================================================================
// 7. shards_pass_on_what_is_not_theirs
// ============================================================================

#[test]
fn shards_pass_on_what_is_not_theirs() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let secret = [0x42u8; 32];

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::with_shards(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .isolate_panics(false),
    4,
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let mut shards: Vec<Engine<Server>> = (0..4)
    .map(|s| Engine::<Server>::new(s_cfg.clone(), ShardId::new(s), false, start).unwrap())
    .collect();

  // Connect one client to each shard and capture a real 1-RTT short-header datagram for each shard.
  let mut net = SimNet::new(700, start);
  let mut sample_dgrams: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
  for (s, shard) in shards.iter_mut().enumerate() {
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, net.now()).unwrap();
    let ca = client_addr(s);
    let (cid, _) = connect_pair(&mut net, &mut client, ca, shard, sa);
    let mut ec = EchoClient::default();
    let _ = ec.start_post(&mut client, net.now(), cid, b"shard-ping");
    let mut pkt = Vec::new();
    let tx = client.poll_transmit(net.now(), 1, &mut pkt).unwrap();
    assert_eq!(pkt.len(), tx.size());
    assert_eq!(pkt[0] & 0x80, 0, "expected short-header 1-RTT packet");
    sample_dgrams.push((ca, pkt));
  }

  // Send each shard's datagram to every other shard -> forwarded to the exact owner shard.
  for (owner, (ca, pkt)) in sample_dgrams.iter().enumerate() {
    let ca = *ca;
    for (other, shard) in shards.iter_mut().enumerate() {
      if other == owner {
        continue;
      }
      shard.handle_datagrams(net.now(), &RecvMeta::new(ca), pkt);
      let (target, meta, data) = shard
        .poll_foreign()
        .expect("wrong shard must queue foreign datagram");
      assert_eq!(target, ShardId::new(owner as u8));
      assert_eq!(meta.remote(), ca);
      assert_eq!(&data, pkt);
      assert!(shard.poll_foreign().is_none());

      // Forwarding with `with_forwarded(true)` to another wrong shard must not forward again.
      shard.handle_datagrams(net.now(), &meta.with_forwarded(true), &data);
      assert!(
        shard.poll_foreign().is_none(),
        "already-forwarded datagram must not loop"
      );

      // Flipping a bit in the CID tag breaks authentication -> NOT forwarded.
      let mut tampered = pkt.clone();
      tampered[12] ^= 0x01;
      shard.handle_datagrams(net.now(), &RecvMeta::new(ca), &tampered);
      assert!(
        shard.poll_foreign().is_none(),
        "tampered CID tag must stay on receiving shard"
      );
    }
  }

  // Send 300 foreign datagrams at once to shard 0 -> 256 wait, 44 dropped.
  let before_foreign = shards[0].stats().foreign();
  let before_dropped = shards[0].stats().foreign_dropped();
  let (ca1, ref pkt1) = sample_dgrams[1];
  for _ in 0..300 {
    shards[0].handle_datagrams(net.now(), &RecvMeta::new(ca1), pkt1);
  }
  assert_eq!(shards[0].stats().foreign() - before_foreign, 256);
  assert_eq!(shards[0].stats().foreign_dropped() - before_dropped, 44);
  let mut drained = 0;
  while shards[0].poll_foreign().is_some() {
    drained += 1;
  }
  assert_eq!(drained, 256);
}

#[test]
fn shard_out_of_range_is_handled_locally_and_stop_ignores_foreign() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let secret = [0x51u8; 32];
  let seed = [0x62u8; 32];

  // Bounds check on shard count (`0` and `257` rejected under `"shards"`, default is `1`).
  assert_eq!(
    ServerConfig::with_shards(ServerOptions::new(Arc::new(certs.server.clone())), 0)
      .unwrap_err()
      .option(),
    "shards"
  );
  assert_eq!(
    ServerConfig::with_shards(ServerOptions::new(Arc::new(certs.server.clone())), 257)
      .unwrap_err()
      .option(),
    "shards"
  );

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let one_shard_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .rng_seed(seed)
      .isolate_panics(false),
  )
  .unwrap();
  assert_eq!(one_shard_cfg.shards(), 1);

  let two_shard_cfg = ServerConfig::with_shards(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .rng_seed(seed)
      .isolate_panics(false),
    2,
  )
  .unwrap();
  assert_eq!(two_shard_cfg.shards(), 2);

  // Helper: use a Retry from shard 1 (same secret & seed) so a real client emits a valid
  // Initial packet whose 12-byte DCID is signed by the server's own key for shard 1.
  let sa = addr("192.0.2.2:443");
  let retry_cfg = ServerConfig::with_shards(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .rng_seed(seed)
      .with_admission(|_: &Attempt<'_>| Admit::Retry)
      .isolate_panics(false),
    2,
  )
  .unwrap();
  let make_shard1_initial = |ca: SocketAddr, now: Instant| -> (Engine<Client>, ConnId, Vec<u8>) {
    let mut issuer = Engine::<Server>::new(retry_cfg.clone(), ShardId::new(1), false, now).unwrap();
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, now).unwrap();
    let cid = client.connect(now, sa, SERVER_NAME).unwrap();
    let mut init1 = Vec::new();
    let tx1 = client.poll_transmit(now, 1, &mut init1).unwrap();
    assert_eq!(init1.len(), tx1.size());
    issuer.handle_datagrams(now, &RecvMeta::new(ca), &init1);
    let mut retry_pkt = Vec::new();
    let tx_r = issuer.poll_transmit(now, 1, &mut retry_pkt).unwrap();
    assert_eq!(retry_pkt.len(), tx_r.size());
    client.handle_datagrams(now, &RecvMeta::new(sa), &retry_pkt);
    let mut init2 = Vec::new();
    let tx2 = client.poll_transmit(now, 1, &mut init2).unwrap();
    assert_eq!(init2.len(), tx2.size());
    let dcid = destination(&init2).expect("Initial packet carries a 12-octet DCID");
    assert_eq!(
      one_shard_cfg.cid_key.shard(dcid),
      Some(1),
      "client Initial DCID must carry the server's own key tag for shard 1"
    );
    (client, cid, init2)
  };

  // Case 1: 1 shard -> Initial naming shard 1 is handled locally, opens a connection, and stop
  // finishes immediately without ever queueing a foreign datagram.
  {
    let mut net = SimNet::new(711, start);
    let ca = client_addr(1);
    let (mut client, _cid, init2) = make_shard1_initial(ca, net.now());
    let mut server =
      Engine::<Server>::new(one_shard_cfg.clone(), ShardId::new(0), false, net.now()).unwrap();
    server.handle_datagrams(net.now(), &RecvMeta::new(ca), &init2);
    assert!(
      server.poll_foreign().is_none(),
      "single-shard server must never queue foreign datagrams"
    );
    assert_eq!(server.stats().foreign(), 0);
    assert_eq!(server.stats().accepted(), 1);

    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let limit = net.now() + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      limit,
      (&mut ce, &mut se),
      |_, _, ce, se| {
        ce.iter().any(|e| matches!(e, Event::Connected(_)))
          && se.iter().any(|e| matches!(e, Event::Connected(_)))
      },
    );
    let srv_cid = se
      .iter()
      .find_map(|e| match e {
        Event::Connected(id) => Some(*id),
        _ => None,
      })
      .expect("single-shard server must open the connection");
    server.stop(net.now());
    // Drive the graceful close to completion; stop ends at once once the connection drains.
    let limit = net.now() + Duration::from_secs(10);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      limit,
      (&mut ce, &mut se),
      |_, s, _, _| s.is_empty(),
    );
    assert!(
      se.iter()
        .any(|e| matches!(e, Event::Closed(id, _) if *id == srv_cid))
    );
    assert!(server.is_empty());

    // A stray short-header packet with a valid shard-1 CID still leaves a 1-shard server empty.
    let mut stray = vec![0x40u8];
    stray.extend_from_slice(&one_shard_cfg.cid_key.make([0x77; 8], 1));
    stray.extend_from_slice(&[0u8; 32]);
    server.handle_datagrams(net.now(), &RecvMeta::new(ca), &stray);
    assert!(server.poll_foreign().is_none());
    let mut close_buf = Vec::new();
    while server.poll_transmit(net.now(), 1, &mut close_buf).is_some() {}
    assert!(server.is_empty());
  }

  // Case 2: 2 shards -> Initial naming shard 1 is handed over to shard 1, and stopping shard 0
  // ends immediately even while foreign datagrams sit unpolled.
  {
    let mut net = SimNet::new(712, start);
    let ca = client_addr(2);
    let (mut client, _cid, init2) = make_shard1_initial(ca, net.now());
    let mut shard0 =
      Engine::<Server>::new(two_shard_cfg.clone(), ShardId::new(0), false, net.now()).unwrap();
    let mut shard1 =
      Engine::<Server>::new(two_shard_cfg.clone(), ShardId::new(1), false, net.now()).unwrap();

    shard0.handle_datagrams(net.now(), &RecvMeta::new(ca), &init2);
    assert_eq!(shard0.stats().foreign(), 1);
    assert_eq!(shard0.stats().accepted(), 0);

    // Stop shard 0 BEFORE polling foreign: `is_empty()` must already be true.
    shard0.stop(net.now());
    assert!(
      shard0.is_empty(),
      "unpolled foreign datagrams must not hold back stop"
    );

    let (target, meta, data) = shard0
      .poll_foreign()
      .expect("two-shard shard 0 must hand shard-1 packet over");
    assert_eq!(target, ShardId::new(1));
    shard1.handle_datagrams(net.now(), &meta.with_forwarded(true), &data);
    assert_eq!(shard1.stats().accepted(), 1);

    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let limit = net.now() + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut shard1, sa),
      limit,
      (&mut ce, &mut se),
      |_, _, ce, se| {
        ce.iter().any(|e| matches!(e, Event::Connected(_)))
          && se.iter().any(|e| matches!(e, Event::Connected(_)))
      },
    );
    shard1.stop(net.now());
    let limit = net.now() + Duration::from_secs(10);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut shard1, sa),
      limit,
      (&mut ce, &mut se),
      |_, s, _, _| s.is_empty(),
    );
    assert!(shard1.is_empty());
  }
}

// ============================================================================
// 8. a_header_of_any_length
// ============================================================================

#[test]
fn a_header_of_any_length() {
  for len in 0..=300usize {
    // Short header
    let mut short = vec![0x40u8; len];
    for (i, b) in short.iter_mut().enumerate().skip(1) {
      *b = (i & 0xff) as u8;
    }
    let got_short = destination(&short);
    if len > CidKey::LEN {
      assert_eq!(got_short, Some(&short[1..1 + CidKey::LEN]));
    } else {
      assert_eq!(got_short, None);
    }

    // Long header with every possible length octet 0..=255
    for dcid_len in 0..=255u8 {
      let mut long = vec![0xc0u8; len];
      if len > 5 {
        long[5] = dcid_len;
      }
      let got_long = destination(&long);
      if len >= 6 + usize::from(dcid_len) {
        assert_eq!(got_long, Some(&long[6..6 + usize::from(dcid_len)]));
      } else {
        assert_eq!(got_long, None);
      }
    }
  }
}

// ============================================================================
// 9. the_next_process_knows_the_ids
// ============================================================================

#[test]
fn the_next_process_knows_the_ids() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let secret = [0x99u8; 32];
  let other_secret = [0x11u8; 32];

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s1_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let ca = client_addr(0);
  let mut net = SimNet::new(900, start);
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server1 = Engine::<Server>::new(s1_cfg, ShardId::new(0), false, start).unwrap();
  let (cid, _) = connect_pair(&mut net, &mut client, ca, &mut server1, sa);

  // Client sends a 1-RTT packet belonging to the old server1 connection.
  let mut ec = EchoClient::default();
  let req_key = ec.start_post(
    &mut client,
    net.now(),
    cid,
    b"after-restart-probe-payload-padded-for-reset-min-len",
  );
  let mut pkt = Vec::new();
  assert!(client.poll_transmit(net.now(), 1, &mut pkt).is_some());

  // Server 3: same secret WITHOUT with_stateless_resets(true) -> says nothing, resets_withheld += 1.
  let s3_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .isolate_panics(false),
  )
  .unwrap();
  let mut server3 = Engine::<Server>::new(s3_cfg, ShardId::new(0), false, net.now()).unwrap();
  server3.handle_datagrams(net.now(), &RecvMeta::new(ca), &pkt);
  let mut out = Vec::new();
  assert!(server3.poll_transmit(net.now(), 1, &mut out).is_none());
  assert_eq!(server3.stats().resets_withheld(), 1);

  // Server 4: different secret (even with stateless resets on) -> CID fails validation -> says nothing.
  let s4_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .with_secret(other_secret)
      .with_stateless_resets(true)
      .isolate_panics(false),
  )
  .unwrap();
  let mut server4 = Engine::<Server>::new(s4_cfg, ShardId::new(0), false, net.now()).unwrap();
  server4.handle_datagrams(net.now(), &RecvMeta::new(ca), &pkt);
  assert!(server4.poll_transmit(net.now(), 1, &mut out).is_none());
  assert_eq!(server4.stats().resets_withheld(), 0);

  // Server 2: same secret WITH with_stateless_resets(true) -> emits stateless reset -> client closes with Closed!
  let s2_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .with_secret(secret)
      .with_stateless_resets(true)
      .isolate_panics(false),
  )
  .unwrap();
  let mut server2 = Engine::<Server>::new(s2_cfg, ShardId::new(0), false, net.now()).unwrap();
  server2.handle_datagrams(net.now(), &RecvMeta::new(ca), &pkt);
  assert!(server2.poll_transmit(net.now(), 1, &mut out).is_some());
  assert_eq!(server2.stats().resets_withheld(), 0);

  client.handle_datagrams(net.now(), &RecvMeta::new(sa), &out);
  let mut closed = None;
  let mut failed_req = false;
  for _ in 0..16 {
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Failed(k) if k == req_key => {
          failed_req = true;
          client.release(net.now(), k);
        }
        Event::Closed(_, err) => {
          closed = Some(err);
        }
        _ => {}
      }
    }
    if closed.is_some() {
      break;
    }
    if let Some(next) = client.poll_timeout() {
      client.handle_timeout(next);
    }
  }
  assert!(failed_req, "in-flight request must fail on stateless reset");
  let err = closed.expect("client must accept stateless reset and close");
  assert_eq!(err.kind(), ErrorKind::Closed);
  assert_eq!(err.retry_class(), RetryClass::Unknown);
}

// ============================================================================
// 10. the_order_of_sending_is_fair
// ============================================================================

#[test]
fn the_order_of_sending_is_fair() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false).with_max_request_streams(4))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(1000, start);
  let mut clients = Vec::with_capacity(50);

  // Connect 50 clients and let handshake packets settle so every connection starts with full cwnd.
  let mut buf = Vec::with_capacity(16_384);
  for i in 0..50 {
    let ca = client_addr(i);
    let mut c = Engine::<Client>::new(c_cfg.clone(), false, net.now()).unwrap();
    let (cid, sid) = connect_pair(&mut net, &mut c, ca, &mut server, sa);
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let settle_deadline = net.now() + Duration::from_millis(20);
    drive_pair(
      &mut net,
      (&mut c, ca),
      (&mut server, sa),
      settle_deadline,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    clients.push((c, cid, ca, sid));
  }

  // Each client sends a GET, then the server queues a 1 MiB response on all 50 connections at once.
  let mut server_keys = Vec::with_capacity(50);
  for (c, cid, ca, _sid) in &mut clients {
    let head = make_req(Method::GET, "https://localhost/dl");
    let _ = c
      .request(
        net.now(),
        *cid,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut skey = None;
    let deadline = net.now() + Duration::from_secs(2);
    loop {
      flush_engine(c, *ca, &mut net, 10, &mut buf);
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      while c.poll_event().is_some() {}
      while let Some(ev) = server.poll_event() {
        if let Event::Head(k) = ev {
          let _ = server.take_request(k);
          skey = Some(k);
        }
      }
      if skey.is_some() {
        break;
      }
      let next_at = [net.next(), c.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      assert!(next_at <= deadline);
      for a in net.advance(next_at) {
        if a.to() == *ca {
          deliver_arrival(c, next_at, &a);
        } else if a.to() == sa {
          deliver_arrival(&mut server, next_at, &a);
        }
      }
      if c.poll_timeout().is_some_and(|t| t <= next_at) {
        c.handle_timeout(next_at);
      }
      if server.poll_timeout().is_some_and(|t| t <= next_at) {
        server.handle_timeout(next_at);
      }
    }
    server_keys.push(skey.unwrap());
  }

  let payload = Bytes::from(vec![0x5au8; 1024 * 1024]);
  let resp_head = ResponseHead::new(StatusCode::OK);
  for &skey in &server_keys {
    assert_eq!(
      server
        .respond(
          net.now(),
          skey,
          &resp_head,
          BodyLength::Exact(payload.len() as u64),
          false,
        )
        .unwrap(),
      BodyRule::Send
    );
    let _ = server.send(net.now(), skey, payload.clone()).unwrap();
    server.finish(net.now(), skey, None).unwrap();
  }

  // Poll 50 transmits at a time (without pacing exhaustion blocking fairness — check the first
  // full round of 50 transmits, and then advance 1ms and check several more full rounds).
  let mut checked_rounds = 0usize;
  let mut now = net.now();
  for _ in 0..5 {
    let mut seen = HashSet::new();
    let mut count = 0usize;
    while count < 50 {
      if let Some(tx) = server.poll_transmit(now, 1, &mut buf) {
        assert!(
          seen.insert(tx.destination()),
          "connection {:?} appeared twice in a run of 50 Transmits (count={count})",
          tx.destination()
        );
        count += 1;
      } else {
        break;
      }
    }
    if count == 50 {
      checked_rounds += 1;
    }
    now += Duration::from_millis(5);
    if server.poll_timeout().is_some_and(|t| t <= now) {
      server.handle_timeout(now);
    }
  }
  assert!(
    checked_rounds >= 1,
    "expected at least one full round of 50 fair transmits"
  );
}

#[test]
fn answers_and_connections_take_turns() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false).with_max_request_streams(4))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let ca = addr("192.0.2.1:50099");
  let mut client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(1001, start);
  let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  // Client opens one GET so server can queue a 512 KiB HTTP/3 response before stopping acceptance.
  let req = make_req(Method::GET, "https://localhost/turns");
  let _ = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut skey = None;
  let mut ce = Vec::new();
  let mut se = Vec::new();
  let until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    until,
    (&mut ce, &mut se),
    |_, srv, _, se_ev| {
      for ev in se_ev {
        if let Event::Head(k) = *ev
          && skey.is_none()
        {
          let _ = srv.take_request(k);
          skey = Some(k);
        }
      }
      skey.is_some()
    },
  );
  let skey = skey.unwrap();

  // Stop accepting new clients so each incoming Initial enqueues a Refuse answer.
  server.stop_accepting();
  let payload = Bytes::from(vec![0x3cu8; 512 * 1024]);
  let resp = ResponseHead::new(StatusCode::OK);
  server
    .respond(
      net.now(),
      skey,
      &resp,
      BodyLength::Exact(payload.len() as u64),
      false,
    )
    .unwrap();
  let _ = server.send(net.now(), skey, payload).unwrap();
  server.finish(net.now(), skey, None).unwrap();

  let mut next_probe = 0usize;
  let mut make_refusal_initial = |now: Instant| -> (SocketAddr, Vec<u8>) {
    let probe_addr = client_addr(next_probe);
    next_probe += 1;
    let mut probe = Engine::<Client>::new(c_cfg.clone(), false, now).unwrap();
    let _ = probe.connect(now, sa, SERVER_NAME).unwrap();
    let mut pkt = Vec::new();
    let _ = probe.poll_transmit(now, 1, &mut pkt).unwrap();
    (probe_addr, pkt)
  };

  let mut now = net.now();
  for _ in 0..64 {
    let (from, pkt) = make_refusal_initial(now);
    server.handle_datagrams(now, &RecvMeta::new(from), &pkt);
  }
  assert_eq!(server.stats().refused(), 64);
  assert_eq!(server.stats().answers_dropped(), 0);

  let mut out = Vec::with_capacity(16_384);
  let mut c_out = Vec::with_capacity(16_384);
  let mut conn_datagrams = 0usize;
  let mut answer_datagrams = 0usize;

  for _ in 0..128 {
    now += Duration::from_millis(1);
    if server.poll_timeout().is_some_and(|t| t <= now) {
      server.handle_timeout(now);
    }
    let tx = server
      .poll_transmit(now, 1, &mut out)
      .expect("either an answer or the live connection must transmit");
    if tx.destination() == ca {
      conn_datagrams += 1;
      client.handle_datagrams(now, &RecvMeta::new(sa), &out);
      while client.poll_event().is_some() {}
      while let Some(ack_tx) = client.poll_transmit(now, 1, &mut c_out) {
        assert_eq!(ack_tx.destination(), sa);
        server.handle_datagrams(now, &RecvMeta::new(ca), &c_out);
      }
    } else {
      answer_datagrams += 1;
      let (from, pkt) = make_refusal_initial(now);
      server.handle_datagrams(now, &RecvMeta::new(from), &pkt);
    }
  }

  assert_eq!(conn_datagrams, 64);
  assert_eq!(answer_datagrams, 64);
  assert_eq!(server.stats().answers_dropped(), 0);
}

#[test]
fn unreachable_after_handshake_packet_preserves_connected() {
  let start = epoch();
  let provider = fast_provider();
  let (_, mut client, mut server) = make_pair(provider, start);
  let mut net = SimNet::new(1002, start);
  let (ca, sa) = (addr("192.0.2.1:50100"), addr("192.0.2.2:443"));
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();
  let mut buf = Vec::with_capacity(16_384);

  let mut completed_on_wire = false;
  while let Some(at) = {
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    net.next()
  } {
    let arrivals = net.advance(at);
    for arrival in &arrivals {
      if arrival.to() == sa {
        deliver_arrival(&mut server, at, arrival);
      } else if arrival.to() == ca {
        deliver_arrival(&mut client, at, arrival);
      }
    }
    if client
      .get(cid)
      .is_some_and(|conn| !conn.quic.is_handshaking())
    {
      // Deliver unreachable BEFORE polling events; handshake is already done so it must survive.
      client.handle_unreachable(at, sa, Unreachable::Icmp);
      completed_on_wire = true;
      break;
    }
  }
  assert!(completed_on_wire);
  assert_eq!(client.stage(cid), Stage::Open);
  assert!(matches!(client.poll_event(), Some(Event::Connected(id)) if id == cid));
}

#[test]
fn closed_connections_do_not_grow_send_queue_without_bound() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(
        Limits::client()
          .with_max_connections(1)
          .with_max_handshakes(1),
      )
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let sa = addr("192.0.2.2:443");

  for _ in 0..300 {
    let _ = client.connect(start, sa, SERVER_NAME).unwrap();
    let _ = client.poll_timeout();
    client.handle_unreachable(start, sa, Unreachable::Icmp);
    while client.poll_event().is_some() {}
  }

  assert!(client.is_empty());
  assert!(
    client.test_send_len() <= 64,
    "expected send queue compaction, len={}",
    client.test_send_len()
  );
}

// ============================================================================
// 11 & 12. the_earliest_deadline & a_deadline_that_moves_earlier
// ============================================================================

/// Standalone timer model mirroring `Engine`'s `timers`/`rearm`/`poll_timeout`/`handle_timeout`
/// to verify earliest-deadline, single-service, and bounded-heap invariants across deadline moves.
struct TimerOracle {
  slots: Vec<(u64, Option<Option<Instant>>)>,
  armed: Vec<Option<Instant>>,
  heap: BinaryHeap<Reverse<(Instant, ConnId)>>,
  open: usize,
}

impl TimerOracle {
  fn new() -> Self {
    Self {
      slots: Vec::new(),
      armed: Vec::new(),
      heap: BinaryHeap::new(),
      open: 0,
    }
  }

  fn insert(&mut self, due: Option<Instant>) -> ConnId {
    if let Some((idx, (gen_ref, slot))) = self
      .slots
      .iter_mut()
      .enumerate()
      .find(|(_, (_, s))| s.is_none())
    {
      *slot = Some(due);
      self.armed[idx] = None;
      self.open += 1;
      let id = ConnId {
        index: idx,
        generation: *gen_ref,
      };
      self.rearm(id);
      id
    } else {
      let idx = self.slots.len();
      self.slots.push((0, Some(due)));
      self.armed.push(None);
      self.open += 1;
      let id = ConnId {
        index: idx,
        generation: 0,
      };
      self.rearm(id);
      id
    }
  }

  fn remove(&mut self, id: ConnId) {
    if let Some((gen_ref, slot)) = self.slots.get_mut(id.index)
      && *gen_ref == id.generation
      && slot.is_some()
    {
      *slot = None;
      *gen_ref = gen_ref.wrapping_add(1);
      self.armed[id.index] = None;
      self.open -= 1;
    }
  }

  fn set_due(&mut self, id: ConnId, due: Option<Instant>) {
    if let Some((gen_ref, slot)) = self.slots.get_mut(id.index)
      && *gen_ref == id.generation
      && let Some(d) = slot.as_mut()
    {
      *d = due;
      self.rearm(id);
    }
  }

  fn due_of(&self, id: ConnId) -> Option<Option<Instant>> {
    self
      .slots
      .get(id.index)
      .filter(|(g, _)| *g == id.generation)
      .and_then(|(_, s)| *s)
  }

  fn rearm(&mut self, id: ConnId) {
    if let Some(Some(d)) = self.due_of(id)
      && self.armed[id.index].is_none_or(|a| d < a)
    {
      self.armed[id.index] = Some(d);
      self.heap.push(Reverse((d, id)));
    }
    if self.heap.len() > self.open * 2 + 64 {
      self.heap.clear();
      for (index, (generation, slot)) in self.slots.iter().enumerate() {
        if let Some(due) = *slot {
          self.armed[index] = due;
          if let Some(at) = due {
            self.heap.push(Reverse((
              at,
              ConnId {
                index,
                generation: *generation,
              },
            )));
          }
        }
      }
    }
  }

  fn poll_timeout(&mut self) -> Option<Instant> {
    while let Some(&Reverse((at, id))) = self.heap.peek() {
      let Some(cur) = self.due_of(id) else {
        self.heap.pop();
        continue;
      };
      if self.armed[id.index] != Some(at) {
        self.heap.pop();
        continue;
      }
      if cur == Some(at) {
        return Some(at);
      }
      self.heap.pop();
      self.armed[id.index] = None;
      self.rearm(id);
    }
    None
  }

  fn handle_timeout(
    &mut self,
    now: Instant,
    mut next_for: impl FnMut(ConnId) -> Option<Instant>,
  ) -> Vec<ConnId> {
    let mut due_list = Vec::new();
    while let Some(at) = self.poll_timeout() {
      if at > now {
        break;
      }
      let Reverse((_, id)) = self.heap.pop().unwrap();
      self.armed[id.index] = None;
      due_list.push(id);
    }
    for &id in &due_list {
      // Even if the new deadline is `<= now`, it must NOT be served a second time in this call.
      self.set_due(id, next_for(id));
    }
    due_list
  }
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(64))]

  #[test]
  fn the_earliest_deadline(ops in proptest::collection::vec((0u8..5, 0usize..12, 0u64..200), 10..120)) {
    let start = epoch();
    let mut now = start;
    let mut oracle = TimerOracle::new();
    let mut table: BTreeMap<ConnId, Option<Instant>> = BTreeMap::new();
    let mut ids: Vec<ConnId> = Vec::new();

    for (op, idx_raw, dt) in ops {
      match op {
        0 => {
          let due = (dt > 0).then(|| now + Duration::from_millis(dt));
          let id = oracle.insert(due);
          table.insert(id, due);
          ids.push(id);
        }
        1 if !ids.is_empty() => {
          let id = ids[idx_raw % ids.len()];
          if table.contains_key(&id) {
            let due = (dt > 0).then(|| now + Duration::from_millis(dt));
            oracle.set_due(id, due);
            table.insert(id, due);
          }
        }
        2 if !ids.is_empty() => {
          let id = ids[idx_raw % ids.len()];
          oracle.remove(id);
          table.remove(&id);
        }
        _ => {
          // T1: poll_timeout() equals the exact earliest deadline in the reference table.
          let want = table.values().flatten().copied().min();
          prop_assert_eq!(oracle.poll_timeout(), want);
          if let Some(earliest) = want {
            now = now.max(earliest + Duration::from_millis(dt % 20));
            let expected_due: Vec<ConnId> = table
              .iter()
              .filter_map(|(&id, &d)| d.filter(|&at| at <= now).map(|_| id))
              .collect();
            // T2: every due connection is served exactly once, even when its new deadline is `<= now`.
            let served = oracle.handle_timeout(now, |id| {
              let next = if dt % 3 == 0 {
                Some(now) // immediately due again!
              } else if dt % 3 == 1 {
                Some(now + Duration::from_millis(50))
              } else {
                None
              };
              table.insert(id, next);
              next
            });
            let mut sorted_served = served.clone();
            sorted_served.sort();
            let mut sorted_expected = expected_due;
            sorted_expected.sort();
            prop_assert_eq!(sorted_served, sorted_expected);
          }
        }
      }
      // T3: heap size never exceeds 2 * open + 64.
      prop_assert!(oracle.heap.len() <= oracle.open * 2 + 64);
    }

    // Also verify T1/T2/T3 directly on a real Engine<Client> with multiple connections.
    let provider = fast_provider();
    let certs = Ed25519Certs::new(provider);
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client))
        .with_limits(default_test_limits(false))
        .isolate_panics(false),
    )
    .unwrap();
    let mut engine = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let a = engine.connect(start, addr("192.0.2.2:443"), SERVER_NAME).unwrap();
    let b = engine.connect(start, addr("192.0.2.3:443"), SERVER_NAME).unwrap();
    engine.test_set_next(a, Some(start + Duration::from_millis(20)));
    engine.test_set_next(b, Some(start + Duration::from_millis(10)));
    prop_assert_eq!(engine.poll_timeout(), Some(start + Duration::from_millis(10)));
    // Move `b` later -> `poll_timeout` must not trust the stale 10ms entry!
    engine.test_set_next(b, Some(start + Duration::from_millis(30)));
    prop_assert_eq!(engine.poll_timeout(), Some(start + Duration::from_millis(20)));
    prop_assert!(engine.test_timers_len() <= 2 * 2 + 64);
  }
}

#[test]
fn a_deadline_that_moves_earlier() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let mut engine = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let a = engine
    .connect(start, addr("192.0.2.2:443"), SERVER_NAME)
    .unwrap();
  let b = engine
    .connect(start, addr("192.0.2.3:443"), SERVER_NAME)
    .unwrap();

  let pinned = start + Duration::from_micros(1);
  engine.test_set_next(a, Some(pinned));

  let mut max_entries = 0usize;
  for n in 0u64..10_000 {
    let earlier = start + Duration::from_micros(20_000 - n);
    engine.test_set_next(b, Some(earlier));
    assert_eq!(engine.poll_timeout(), Some(pinned));
    max_entries = max_entries.max(engine.test_timers_len());
  }
  assert!(
    max_entries <= 68,
    "expected at most 68 heap entries for two connections, saw {max_entries}"
  );
}

#[test]
fn handle_timeout_services_each_connection_once_across_heap_rebuild() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(
        Limits::client()
          .with_max_connections(128)
          .with_max_handshakes(128),
      )
      .isolate_panics(false),
  )
  .unwrap();
  let mut engine = Engine::<Client>::new(c_cfg, false, start).unwrap();

  let keep_a_addr = addr("192.0.2.2:443");
  let keep_b_addr = addr("192.0.2.3:443");
  let drop_addr = addr("192.0.2.4:443");

  let a = engine.connect(start, keep_a_addr, SERVER_NAME).unwrap();
  let b = engine.connect(start, keep_b_addr, SERVER_NAME).unwrap();
  for _ in 0..70 {
    let _ = engine.connect(start, drop_addr, SERVER_NAME).unwrap();
  }
  assert!(engine.poll_timeout().is_some());

  // Set A to expire at +10ms and B initially at +15ms, then postpone B to +50ms while leaving
  // B's stale +15ms entry ahead in the heap.
  engine.test_set_next(a, Some(start + Duration::from_millis(10)));
  engine.test_set_next(b, Some(start + Duration::from_millis(15)));
  engine.test_set_next(b, Some(start + Duration::from_millis(50)));

  // Remove the 70 extra handshakes without polling timers so the heap exceeds 2*open + 64 = 68.
  engine.handle_unreachable(start, drop_addr, Unreachable::Icmp);
  while engine.poll_event().is_some() {}
  assert!(engine.test_timers_len() > 68);

  // Verify A is serviced exactly once and B stays in Handshake.
  engine.handle_timeout(start + Duration::from_millis(20));
  assert_eq!(engine.get(a).unwrap().timeout_hits, 1);
  assert_eq!(engine.stage(a), Stage::Closing);
  assert_eq!(engine.stage(b), Stage::Handshake);
  assert!(engine.test_timers_len() <= 2 * 2 + 64);
}

#[test]
fn poll_transmit_clamps_huge_max_segments() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let _ = client
    .connect(start, addr("192.0.2.2:443"), SERVER_NAME)
    .unwrap();
  let mut buf = Vec::new();
  let tx = client
    .poll_transmit(start, usize::MAX, &mut buf)
    .expect("clamped huge max_segments should emit Initial");
  assert_eq!(buf.len(), tx.size());
  assert!(buf.capacity() < 1024 * 1024);
}

#[test]
fn dropping_engine_isolates_connection_drop_panic() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(true),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let cid = client
    .connect(start, addr("192.0.2.2:443"), SERVER_NAME)
    .unwrap();
  client.test_arm_panic(cid, PanicAt::Drop);
  drop(client);
}

// ============================================================================
// 13. an_old_name_names_nothing
// ============================================================================

#[test]
fn an_old_name_names_nothing() {
  let start = epoch();
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let mut engine = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let sa = addr("192.0.2.2:443");

  let mut old_ids = Vec::with_capacity(1_000);
  for _ in 0..1_000 {
    let id = engine.connect(start, sa, SERVER_NAME).unwrap();
    assert_eq!(id.index, 0, "slot index 0 must be reused");
    engine.handle_unreachable(start, sa, Unreachable::Icmp);
    assert!(matches!(engine.poll_event(), Some(Event::Closed(cid, _)) if cid == id));
    old_ids.push(id);
  }

  // Open one fresh live connection at slot index 0.
  let live = engine.connect(start, sa, SERVER_NAME).unwrap();
  assert_eq!(live.index, 0);
  assert_eq!(live.generation, 1_000);

  // Every single old ConnId must name nothing and disturb nothing on every call.
  for &old in &old_ids {
    assert_eq!(engine.stage(old), Stage::Closed);
    assert!(engine.info(old).is_none());
    engine.abort(start, old, Code::INTERNAL_ERROR);
  }
  assert_eq!(engine.stage(live), Stage::Handshake);
  assert!(engine.info(live).is_some());
  assert_eq!(engine.stats().connections(), 1);
}

// ============================================================================
// 14. an_unreachable_port
// ============================================================================

#[test]
fn an_unreachable_port() {
  let provider = fast_provider();
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(0);

  for who in [Unreachable::Local, Unreachable::Icmp] {
    // Client in Handshake -> immediately Closed(Connect, Unprocessed).
    let start = epoch();
    let (_, mut client, mut server) = make_pair(provider.clone(), start);
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();
    client.handle_unreachable(start, sa, who);
    assert_eq!(client.stats().unreachable(), 1);
    let Event::Closed(id, err) = client.poll_event().expect("expected Closed") else {
      panic!("expected Closed");
    };
    assert_eq!(id, cid);
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(client.stage(cid), Stage::Closed);

    // Server in Handshake -> does NOT close.
    let mut c2 = Engine::<Client>::new(
      match &client.state {
        RoleState::Client { config, .. } => config.clone(),
        _ => unreachable!(),
      },
      false,
      start,
    )
    .unwrap();
    let _ = c2.connect(start, sa, SERVER_NAME).unwrap();
    let mut pkt = Vec::new();
    assert!(c2.poll_transmit(start, 1, &mut pkt).is_some());
    server.handle_datagrams(start, &RecvMeta::new(ca), &pkt);
    assert_eq!(server.stats().connections(), 1);
    server.handle_unreachable(start, ca, who);
    assert_eq!(server.stats().unreachable(), 1);
    assert_eq!(server.stats().connections(), 1);
    assert!(server.poll_event().is_none());

    // Open client and open server -> NEITHER closes!
    let mut net = SimNet::new(1400, start);
    let (_, mut c3, mut s3) = make_pair(provider.clone(), start);
    let (cid3, sid3) = connect_pair(&mut net, &mut c3, ca, &mut s3, sa);
    c3.handle_unreachable(net.now(), sa, who);
    s3.handle_unreachable(net.now(), ca, who);
    assert_eq!(c3.stats().unreachable(), 1);
    assert_eq!(s3.stats().unreachable(), 1);
    assert_eq!(c3.stage(cid3), Stage::Open);
    assert_eq!(s3.stage(sid3), Stage::Open);
    assert!(c3.poll_event().is_none());
    assert!(s3.poll_event().is_none());
  }
}

// ============================================================================
// 15. gro_and_gso
// ============================================================================

#[test]
fn gro_and_gso() {
  // Coalesced GRO run lengths for representative strides.
  assert_eq!(part(1), 16_384);
  assert_eq!(part(1_200), 15_600);
  assert_eq!(part(1_472), 16_192);
  assert_eq!(part(16_385), 16_385);

  let start = epoch();
  let provider = fast_provider();
  let (_, mut client, mut server) = make_pair(provider, start);
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(0);
  let mut net = SimNet::new(1500, start);
  let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  // Queue data on client and test max_segments = 0, 1, 10 (0 counts as 1 and never panics).
  let mut ec = EchoClient::default();
  let _ = ec.start_post(&mut client, net.now(), cid, &[0x33u8; 64 * 1024]);
  let mut out = Vec::new();
  assert!(client.poll_transmit(net.now(), 0, &mut out).is_some());
  assert!(client.poll_transmit(net.now(), 1, &mut out).is_some());
  let tx10 = client.poll_transmit(net.now(), 10, &mut out).unwrap();
  assert_eq!(out.len(), tx10.size());

  // Build a 64 KiB GRO buffer of 1,200-byte datagrams plus a trailing 40-byte datagram.
  // Verify every single datagram in the batch is delivered to `one()` (exact datagrams_in count).
  let full_count = 54usize; // 54 * 1200 = 64,800; + 40 = 64,840 (> 64 KiB)
  let gro_buf = vec![0x40u8; full_count * 1_200 + 40];
  let before = server.stats().datagrams_in();
  server.handle_datagrams(net.now(), &RecvMeta::new(ca).with_stride(1_200), &gro_buf);
  assert_eq!(
    server.stats().datagrams_in() - before,
    (full_count + 1) as u64
  );

  // Also check real QUIC packets delivered via GRO batch (stride 1200 + trailing smaller packet).
  let mut real_batch = Vec::new();
  let mut dgram_sizes = Vec::new();
  while client.poll_transmit(net.now(), 1, &mut out).is_some() {
    if dgram_sizes.is_empty() || out.len() == dgram_sizes[0] {
      dgram_sizes.push(out.len());
      real_batch.extend_from_slice(&out);
      if dgram_sizes.len() == 4 {
        break;
      }
    }
  }
  if dgram_sizes.len() >= 2 {
    let before = server.stats().datagrams_in();
    server.handle_datagrams(
      net.now(),
      &RecvMeta::new(ca).with_stride(dgram_sizes[0]),
      &real_batch,
    );
    assert_eq!(
      server.stats().datagrams_in() - before,
      dgram_sizes.len() as u64
    );
  }

  // Edge strides: 0, 1, and > data.len().
  let before0 = server.stats().datagrams_in();
  server.handle_datagrams(net.now(), &RecvMeta::new(ca).with_stride(0), &[0u8; 50]);
  assert_eq!(server.stats().datagrams_in() - before0, 1);

  let before1 = server.stats().datagrams_in();
  server.handle_datagrams(net.now(), &RecvMeta::new(ca).with_stride(1), &[0u8; 10]);
  assert_eq!(server.stats().datagrams_in() - before1, 10);

  let before_big = server.stats().datagrams_in();
  server.handle_datagrams(net.now(), &RecvMeta::new(ca).with_stride(999), &[0u8; 50]);
  assert_eq!(server.stats().datagrams_in() - before_big, 1);
}

// ============================================================================
// 16. a_small_datagram_has_its_own_buffer
// ============================================================================

#[test]
fn a_small_datagram_has_its_own_buffer() {
  let meta_200 = RecvMeta::new(client_addr(0)).with_stride(200);
  let data_200 = vec![0x11u8; 20 * 200];
  let mut small_bufs = Vec::new();
  split_datagrams(&meta_200, &data_200, |b| small_bufs.push(b));
  assert_eq!(small_bufs.len(), 20);
  // Each small datagram was copied into its own buffer (capacity == 200, never sharing 4,000 bytes).
  for b in &small_bufs {
    assert_eq!(b.len(), 200);
    assert_eq!(b.capacity(), 200);
  }
  // Verify distinct allocations by comparing their raw start pointers are not contiguous chunks of
  // a single 4,000-byte slab (in `BytesMut::split_to`, contiguous slices from one buffer satisfy
  // `next.as_ptr() == prev.as_ptr().wrapping_add(prev.len())` for EVERY pair).
  let all_contiguous_small = small_bufs
    .windows(2)
    .all(|w| w[1].as_ptr() == w[0].as_ptr().wrapping_add(w[0].len()));
  assert!(
    !all_contiguous_small,
    "20 small datagrams must have 20 independent buffers, not one shared buffer"
  );

  let meta_1200 = RecvMeta::new(client_addr(0)).with_stride(1_200);
  let data_1200 = vec![0x22u8; 5 * 1_200];
  let mut large_bufs = Vec::new();
  split_datagrams(&meta_1200, &data_1200, |b| large_bufs.push(b));
  assert_eq!(large_bufs.len(), 5);
  // All 5 large datagrams were sliced from ONE shared 6,000-byte `QuicBuffer` allocation!
  let all_contiguous_large = large_bufs
    .windows(2)
    .all(|w| w[1].as_ptr() == w[0].as_ptr().wrapping_add(w[0].len()));
  assert!(
    all_contiguous_large,
    "5 datagrams of 1,200 octets must come from 1 shared buffer"
  );
}

// ============================================================================
// 17. the_mtu_is_probed_if_it_may
// ============================================================================

#[test]
fn the_mtu_is_probed_if_it_may() {
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let ca = client_addr(0);

  for may_fragment in [false, true] {
    let start = epoch();
    let mut client = Engine::<Client>::new(c_cfg.clone(), may_fragment, start).unwrap();
    let mut server =
      Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), may_fragment, start).unwrap();
    let mut net = SimNet::new(1700, start);
    net.set_plan(Plan::new().with_mtu(1_500));

    let (cid, _) = connect_pair(&mut net, &mut client, ca, &mut server, sa);
    // Send enough data to trigger MTU probing after handshake.
    let mut ec = EchoClient::default();
    let mut es = EchoServer::default();
    let key = ec.start_post(&mut client, net.now(), cid, &[0x77u8; 32 * 1024]);

    let mut max_dgram = 0usize;
    let mut buf = Vec::with_capacity(16_384);
    let deadline = net.now() + Duration::from_secs(3);
    loop {
      let now = net.now();
      while let Some(tx) = client.poll_transmit(now, 1, &mut buf) {
        max_dgram = max_dgram.max(tx.size());
        net.send(
          ca,
          tx.destination(),
          ecn_to_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(tx) = server.poll_transmit(now, 1, &mut buf) {
        max_dgram = max_dgram.max(tx.size());
        net.send(
          sa,
          tx.destination(),
          ecn_to_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(ev) = client.poll_event() {
        ec.handle_event(&mut client, now, &ev);
      }
      while let Some(ev) = server.poll_event() {
        es.handle_event(&mut server, now, &ev);
      }

      if ec.done.get(&key).is_some_and(|b| b.len() == 32 * 1024) {
        break;
      }
      let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min();
      let Some(at) = next_at else {
        break;
      };
      if at > deadline {
        break;
      }
      let arrivals = net.advance(at);
      for arrival in &arrivals {
        if arrival.to() == ca {
          deliver_arrival(&mut client, at, arrival);
        } else if arrival.to() == sa {
          deliver_arrival(&mut server, at, arrival);
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= at) {
        client.handle_timeout(at);
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
    }

    if may_fragment {
      assert!(
        max_dgram <= 1_200,
        "may_fragment=true must never probe above 1200, saw {max_dgram}"
      );
    } else {
      assert!(
        max_dgram > 1_200,
        "may_fragment=false must probe above 1200 over 1500 MTU path, saw {max_dgram}"
      );
    }
  }
}

// ============================================================================
// 18. early_data_is_off
// ============================================================================

/// Returns `true` if any coalesced QUIC long-header packet in `datagram` is a 0-RTT packet
/// (`octet & 0xB0 == 0x90`, RFC 9000 §17.2.3).
fn contains_zero_rtt(mut datagram: &[u8]) -> bool {
  while let Some(&first) = datagram.first() {
    if first & 0x80 == 0 {
      // Short header is always last in a datagram.
      return false;
    }
    if first & 0xB0 == 0x90 {
      return true;
    }
    // Parse RFC 9000 §17.2 long header to advance past this coalesced packet.
    if datagram.len() < 6 {
      return false;
    }
    let dcid_len = usize::from(datagram[5]);
    let scid_len_pos = 6 + dcid_len;
    if scid_len_pos >= datagram.len() {
      return false;
    }
    let scid_len = usize::from(datagram[scid_len_pos]);
    let mut pos = scid_len_pos + 1 + scid_len;
    // Initial packets (type 0x00 -> (first & 0x30) == 0x00) carry a Token Length varint + token.
    if (first & 0x30) == 0x00 {
      let Ok((used, tok_len)) = h3_proto::varint::decode(datagram.get(pos..).unwrap_or_default())
      else {
        return false;
      };
      pos += used + tok_len as usize;
    }
    let Ok((used, payload_len)) = h3_proto::varint::decode(datagram.get(pos..).unwrap_or_default())
    else {
      return false;
    };
    pos += used + payload_len as usize;
    if pos >= datagram.len() {
      return false;
    }
    datagram = &datagram[pos..];
  }
  false
}

#[test]
fn early_data_is_off() {
  let start = epoch();
  let provider = fast_provider();
  let mut certs = Ed25519Certs::new(provider);
  certs.client.enable_early_data = true;
  certs.client.resumption = Resumption::in_memory_sessions(8);
  certs.server.max_early_data_size = u32::MAX;
  certs.server.session_storage = ServerSessionMemoryCache::new(8);

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();

  let sa = addr("192.0.2.2:443");
  let ca1 = client_addr(0);
  let ca2 = client_addr(1);
  let mut net = SimNet::new(1800, start);
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();

  // First connection obtains a session ticket.
  let mut client1 = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
  let (cid1, _) = connect_pair(&mut net, &mut client1, ca1, &mut server, sa);
  // Exchange one message so NewSessionTicket arrives on client1.
  let echoed = send_h3_echo_pair(
    &mut net,
    (&mut client1, ca1, cid1),
    (&mut server, sa),
    b"ticket",
    Duration::from_secs(2),
  );
  assert_eq!(echoed, b"ticket");

  // Second connection resumes using the shared ClientConfig's ticket cache.
  // Inspect EVERY datagram emitted by client2 for any 0-RTT packet at front or behind Initial.
  let mut client2 = Engine::<Client>::new(c_cfg, false, net.now()).unwrap();
  let cid2 = client2.connect(net.now(), sa, SERVER_NAME).unwrap();
  // Queue a request immediately during handshake (if 0-RTT were enabled, this would send 0-RTT).
  let mut ec2 = EchoClient::default();
  let _ = ec2.start_post(&mut client2, net.now(), cid2, b"early-attempt");

  let mut buf = Vec::with_capacity(16_384);
  let mut sid2 = None;
  let deadline = net.now() + Duration::from_secs(5);
  loop {
    let now = net.now();
    while let Some(tx) = client2.poll_transmit(now, 1, &mut buf) {
      assert!(
        !contains_zero_rtt(&buf),
        "client emitted a 0-RTT packet even though early data must be off"
      );
      net.send(
        ca2,
        tx.destination(),
        ecn_to_bits(tx.ecn()),
        tx.segment_size(),
        &buf,
      );
    }
    flush_engine(&mut server, sa, &mut net, 1, &mut buf);
    while client2.poll_event().is_some() {}
    while let Some(ev) = server.poll_event() {
      if let Event::Connected(id) = ev {
        sid2 = Some(id);
      }
    }
    if sid2.is_some() && client2.stage(cid2) == Stage::Open {
      break;
    }
    let next_at = [net.next(), client2.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .unwrap();
    assert!(next_at <= deadline);
    let arrivals = net.advance(next_at);
    for arrival in &arrivals {
      if arrival.to() == ca2 {
        deliver_arrival(&mut client2, next_at, arrival);
      } else if arrival.to() == sa {
        deliver_arrival(&mut server, next_at, arrival);
      }
    }
  }

  let sid2 = sid2.unwrap();
  assert!(!server.test_accepted_0rtt(sid2));
  assert!(!client2.test_accepted_0rtt(cid2));
  assert!(
    client2.info(cid2).unwrap().tls(false).unwrap().is_resumed(),
    "second connection should still resume TLS 1.3 session without 0-RTT"
  );
}

// ============================================================================
// 19. random_calls (property)
// ============================================================================

proptest! {
  #![proptest_config(ProptestConfig::with_cases(32))]

  #[test]
  fn random_calls(
    ops in proptest::collection::vec(
      (0u8..20, 0usize..8, 0u64..500, proptest::collection::vec(any::<u8>(), 0..64)),
      5..60
    )
  ) {
    let start = epoch();
    let provider = fast_provider();
    let certs = Ed25519Certs::new(provider);
    let c_limits = Limits::client().with_max_connections(4).with_max_handshakes(2);
    let s_limits = Limits::server().with_max_connections(4).with_max_handshakes(2);

    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client))
        .with_limits(c_limits)
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server))
        .with_limits(s_limits)
        .isolate_panics(false),
    )
    .unwrap();

    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut now = start;
    let mut c_ids = vec![ConnId { index: 0, generation: 99 }];
    let mut s_ids = vec![ConnId { index: 0, generation: 99 }];
    let mut c_keys = vec![StreamKey { conn: c_ids[0], index: 0, generation: 7 }];
    let mut s_keys = vec![StreamKey { conn: s_ids[0], index: 0, generation: 7 }];
    let mut out = Vec::new();
    let mut body_q = VecDeque::new();
    let mut body_v = Vec::new();

    for (op, idx, dt, data) in ops {
      now += Duration::from_millis(dt);
      let cid = c_ids[idx % c_ids.len()];
      let sid = s_ids[idx % s_ids.len()];
      let ckey = c_keys[idx % c_keys.len()];
      let skey = s_keys[idx % s_keys.len()];
      match op {
        0 => {
          if let Ok(id) = client.connect(now, addr("192.0.2.2:443"), SERVER_NAME) {
            c_ids.push(id);
          }
        }
        1 => {
          let meta = RecvMeta::new(client_addr(idx)).with_stride(idx * 3);
          client.handle_datagrams(now, &meta, &data);
          server.handle_datagrams(now, &meta, &data);
        }
        2 => {
          let who = if idx % 2 == 0 { Unreachable::Local } else { Unreachable::Icmp };
          client.handle_unreachable(now, addr("192.0.2.2:443"), who);
          server.handle_unreachable(now, client_addr(idx), who);
        }
        3 => {
          let _ = client.poll_transmit(now, idx, &mut out);
          let _ = server.poll_transmit(now, idx, &mut out);
        }
        4 => {
          let _ = client.poll_timeout();
          let _ = server.poll_timeout();
        }
        5 => {
          client.handle_timeout(now);
          server.handle_timeout(now);
        }
        6 => {
          if let Some(ev) = server.poll_event() {
            match ev {
              Event::Connected(id) => s_ids.push(id),
              Event::Head(k) => s_keys.push(k),
              _ => {}
            }
          }
          if let Some(Event::Head(k)) = client.poll_event() {
            c_keys.push(k);
          }
        }
        7 => {
          client.abort(now, cid, Code::new(idx as u64));
          server.abort(now, sid, Code::new(idx as u64));
        }
        8 => {
          let _ = client.stage(cid);
          let _ = client.info(cid);
          let _ = client.free_streams(cid);
          let _ = client.queued(cid);
          let _ = server.stage(sid);
          let _ = server.info(sid);
        }
        9 => {
          let _ = server.poll_foreign();
          if idx == 7 {
            server.stop_accepting();
          }
        }
        10 => {
          let head = make_req(Method::POST, "https://localhost/rnd");
          if let Ok(k) = client.request(
            now,
            cid,
            head,
            BodyLength::Unknown,
            idx % 2 == 0,
            RequestSettings::default(),
          ) {
            c_keys.push(k);
          }
        }
        11 => {
          let _ = client.send(now, ckey, Bytes::from(data.clone()));
          let _ = server.send(now, skey, Bytes::from(data));
        }
        12 => {
          let _ = client.finish(now, ckey, None);
          let _ = server.finish(now, skey, None);
        }
        13 => {
          body_q.clear();
          let _ = client.read_body(now, ckey, idx * 64, &mut body_q);
          let _ = server.read_body(now, skey, idx * 64, &mut body_q);
        }
        14 => {
          body_v.clear();
          let _ = client.read_body_into(now, ckey, idx * 64, &mut body_v);
          let _ = server.read_body_into(now, skey, idx * 64, &mut body_v);
        }
        15 => {
          let _ = client.take_response(ckey);
          let _ = server.take_request(skey);
          let _ = client.take_trailers(ckey);
          let _ = server.take_trailers(skey);
        }
        16 => {
          let h = ResponseHead::new(if idx % 2 == 0 { StatusCode::OK } else { StatusCode::EARLY_HINTS });
          let _ = server.inform(now, skey, &h);
          let _ = server.respond(now, skey, &h, BodyLength::Unknown, idx % 3 == 0);
          server.set_date(*b"Sun, 06 Nov 1994 08:49:37 GMT");
        }
        17 => {
          client.stop_reading(now, ckey);
          server.stop_reading(now, skey);
          let p = Priority::new((idx as u8) % 8, idx % 2 == 0).unwrap();
          client.set_priority(now, ckey, p);
          server.set_priority(now, skey, p);
        }
        18 => {
          client.reset(now, ckey, Code::new(idx as u64));
          server.reset(now, skey, Code::new(idx as u64));
          let _ = client.failure(ckey);
          let _ = server.failure(skey);
        }
        _ => {
          client.release(now, ckey);
          server.release(now, skey);
        }
      }

      prop_assert_eq!(client.stats().surprises(), 0);
      prop_assert_eq!(server.stats().surprises(), 0);
      prop_assert!(client.stats().connections() <= c_limits.max_connections() as u64);
      prop_assert!(server.stats().connections() <= s_limits.max_connections() as u64);
      prop_assert!(client.handshakes <= c_limits.max_handshakes());
      prop_assert!(server.handshakes <= s_limits.max_handshakes());
    }

    // Afterwards each engine has an event, a packet, a deadline, unreleased leaving streams,
    // or is empty.
    for has_work_or_empty in [
      client.poll_timeout().is_some()
        || client.poll_transmit(now, 1, &mut out).is_some()
        || client.poll_event().is_some()
        || !client.leaving.is_empty()
        || client.is_empty(),
      server.poll_timeout().is_some()
        || server.poll_transmit(now, 1, &mut out).is_some()
        || server.poll_event().is_some()
        || server.poll_foreign().is_some()
        || !server.leaving.is_empty()
        || server.is_empty(),
    ] {
      prop_assert!(has_work_or_empty);
    }

    // Releasing every key held by the caller must clear any leaving connection waiting on keys.
    for k in c_keys {
      client.release(now, k);
    }
    for k in s_keys {
      server.release(now, k);
    }
    prop_assert!(client.leaving.is_empty());
    prop_assert!(server.leaving.is_empty());
  }
}

// ============================================================================
// 20. the_same_seed_the_same_run
// ============================================================================

#[derive(Debug)]
struct DeterministicRandom(Mutex<Prng>);

impl SecureRandom for DeterministicRandom {
  fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
    self.0.lock().unwrap().fill_bytes(buf);
    Ok(())
  }
}

#[derive(Debug)]
struct DeterministicKx;

struct DeterministicActiveKx;

impl ActiveKeyExchange for DeterministicActiveKx {
  fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
    Ok(SharedSecret::from(&[0x22u8; 32][..]))
  }

  fn pub_key(&self) -> &[u8] {
    &[0x11u8; 32]
  }

  fn group(&self) -> NamedGroup {
    NamedGroup::X25519
  }
}

impl SupportedKxGroup for DeterministicKx {
  fn start(&self) -> Result<StartedKeyExchange, rustls::Error> {
    Ok(StartedKeyExchange::Single(Box::new(DeterministicActiveKx)))
  }

  fn name(&self) -> NamedGroup {
    NamedGroup::X25519
  }
}

#[derive(Debug)]
struct FixedRustlsTime;

impl fulmar_tls::rustls::time_provider::TimeProvider for FixedRustlsTime {
  fn current_time(&self) -> Option<fulmar_tls::rustls::pki_types::UnixTime> {
    Some(fulmar_tls::rustls::pki_types::UnixTime::since_unix_epoch(
      Duration::from_secs(1_800_000_000),
    ))
  }
}

#[test]
fn the_same_seed_the_same_run() {
  static DET_KX: DeterministicKx = DeterministicKx;
  static DET_KX_SLICE: &[&dyn SupportedKxGroup] = &[&DET_KX];
  static DET_RNG: std::sync::LazyLock<DeterministicRandom> =
    std::sync::LazyLock::new(|| DeterministicRandom(Mutex::new(Prng::from_seed([0xab; 32]))));

  let start = epoch();
  let mut provider = base_provider().clone();
  provider.kx_groups = std::borrow::Cow::Borrowed(DET_KX_SLICE);
  provider.secure_random = &*DET_RNG;
  let provider = Arc::new(provider);

  // Build Ed25519 certificate material once, then construct fresh TLS configs per run with a fixed
  // time provider and reset RNG so no ticket key or wall clock leaks across runs.
  let certs = Ed25519Certs::new(provider.clone());
  let (server_identity, server_key) = issue_ed25519(&certs.authority, SERVER_NAME);

  let run_once = |seed_byte: u8| -> u64 {
    *DET_RNG.0.lock().unwrap() = Prng::from_seed([seed_byte; 32]);
    let time_provider: Arc<dyn fulmar_tls::rustls::time_provider::TimeProvider> =
      Arc::new(FixedRustlsTime);
    let mut c_tls =
      RustlsClientConfig::builder_with_details(provider.clone(), time_provider.clone())
        .with_root_certificates(certs.roots.clone())
        .with_no_client_auth()
        .unwrap();
    c_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

    let mut s_tls = RustlsServerConfig::builder_with_details(provider.clone(), time_provider)
      .with_no_client_auth()
      .with_single_cert(server_identity.clone(), server_key.clone_key())
      .unwrap();
    s_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(c_tls))
        .with_limits(default_test_limits(false))
        .rng_seed([seed_byte; 32])
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(s_tls))
        .with_limits(default_test_limits(true))
        .rng_seed([seed_byte.wrapping_add(1); 32])
        .isolate_panics(false),
    )
    .unwrap();

    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(u64::from(seed_byte), start);
    net.set_plan(
      Plan::new()
        .with_delay(Duration::from_millis(5)..Duration::from_millis(40))
        .with_loss(50),
    );
    let (ca, sa) = (addr("192.0.2.1:50020"), addr("192.0.2.2:443"));
    let (cid, _) = connect_pair(&mut net, &mut client, ca, &mut server, sa);
    let echoed = send_h3_echo_pair(
      &mut net,
      (&mut client, ca, cid),
      (&mut server, sa),
      b"deterministic-payload",
      Duration::from_secs(5),
    );
    assert_eq!(echoed, b"deterministic-payload");
    assert!(net.report().delivered() > 0);
    net.report().fingerprint()
  };

  let fp1 = run_once(0x55);
  let fp2 = run_once(0x55);
  assert_eq!(fp1, fp2);
}

// ============================================================================
// 21 & 22. the_options_are_checked & the_defaults_are_the_table
// ============================================================================

#[test]
fn the_options_are_checked() {
  let provider = fast_provider();
  let certs = Ed25519Certs::new(provider.clone());
  let over_varint = 1u64 << 62;
  let huge_idle = Duration::from_secs(u64::MAX);

  // Client option refusals by exact name.
  let c_cases: [(&str, ClientOptions); 12] = [
    (
      "max_connections",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_max_connections(0)),
    ),
    (
      "max_handshakes",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_max_handshakes(0)),
    ),
    (
      "qpack_table",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_qpack(65_537, 0)),
    ),
    (
      "qpack_blocked",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_qpack(4_096, 257)),
    ),
    (
      "connection_window",
      ClientOptions::new(Arc::new(certs.client.clone())).with_limits(
        Limits::client()
          .with_qpack(4_096, 16)
          .with_stream_window(512 * 1024)
          .with_connection_window(8 * 1024 * 1024),
      ),
    ),
    (
      "max_fields",
      ClientOptions::new(Arc::new(certs.client.clone())).with_limits(
        Limits::client().with_common(fulmar_proto::Limits::client().with_max_fields(4_092)),
      ),
    ),
    (
      "max_head_bytes",
      ClientOptions::new(Arc::new(certs.client.clone())).with_limits(
        Limits::client().with_common(
          fulmar_proto::Limits::client()
            .with_max_fields(100)
            .with_max_head_bytes(1_048_576),
        ),
      ),
    ),
    (
      "stream_window",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_stream_window(over_varint)),
    ),
    (
      "connection_window",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_connection_window(over_varint)),
    ),
    (
      "send_window",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(Limits::client().with_send_window(over_varint)),
    ),
    (
      "idle",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_timeouts(Timeouts::client().with_idle(Some(huge_idle))),
    ),
    (
      "idle",
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_timeouts(Timeouts::client().with_idle(Some(Duration::ZERO))),
    ),
  ];
  for (expected, opts) in c_cases {
    let err = ClientConfig::new(opts).unwrap_err();
    assert_eq!(err.option(), expected);
  }

  // Server option refusals by exact name.
  let s_cases: [(&str, ServerOptions); 12] = [
    (
      "max_connections",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_max_connections(0)),
    ),
    (
      "max_handshakes",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_max_handshakes(0)),
    ),
    (
      "qpack_table",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_qpack(65_537, 0)),
    ),
    (
      "qpack_blocked",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_qpack(4_096, 257)),
    ),
    (
      "connection_window",
      ServerOptions::new(Arc::new(certs.server.clone())).with_limits(
        Limits::server()
          .with_qpack(4_096, 4)
          .with_stream_window(512 * 1024)
          .with_connection_window(2 * 1024 * 1024),
      ),
    ),
    (
      "max_fields",
      ServerOptions::new(Arc::new(certs.server.clone())).with_limits(
        Limits::server().with_common(fulmar_proto::Limits::server().with_max_fields(4_092)),
      ),
    ),
    (
      "max_head_bytes",
      ServerOptions::new(Arc::new(certs.server.clone())).with_limits(
        Limits::server().with_common(
          fulmar_proto::Limits::server()
            .with_max_fields(100)
            .with_max_head_bytes(1_048_576),
        ),
      ),
    ),
    (
      "stream_window",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_stream_window(over_varint)),
    ),
    (
      "connection_window",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_connection_window(over_varint)),
    ),
    (
      "send_window",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(Limits::server().with_send_window(over_varint)),
    ),
    (
      "idle",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_timeouts(Timeouts::server().with_idle(Some(huge_idle))),
    ),
    (
      "idle",
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_timeouts(Timeouts::server().with_idle(Some(Duration::ZERO))),
    ),
  ];
  for (expected, opts) in s_cases {
    let err = ServerConfig::new(opts).unwrap_err();
    assert_eq!(err.option(), expected);
  }

  // Invalid TLS config (TLS 1.2 only -> QUIC requires TLS 1.3) refused as `tls` with rustls source.
  let mut tls12_provider = base_provider().clone();
  tls12_provider.tls13_cipher_suites = std::borrow::Cow::Borrowed(&[]);
  let bad_c_tls = RustlsClientConfig::builder(Arc::new(tls12_provider.clone()))
    .with_root_certificates(certs.roots.clone())
    .with_no_client_auth()
    .unwrap();
  let err = ClientConfig::new(ClientOptions::new(Arc::new(bad_c_tls))).unwrap_err();
  assert_eq!(err.option(), "tls");
  assert!(
    err
      .source()
      .and_then(|s| s.downcast_ref::<rustls::Error>())
      .is_some()
  );

  let (sid, skey) = issue_ed25519(&certs.authority, SERVER_NAME);
  let bad_s_tls = RustlsServerConfig::builder(Arc::new(tls12_provider))
    .with_no_client_auth()
    .with_single_cert(sid, skey)
    .unwrap();
  let err = ServerConfig::new(ServerOptions::new(Arc::new(bad_s_tls))).unwrap_err();
  assert_eq!(err.option(), "tls");
  assert!(
    err
      .source()
      .and_then(|s| s.downcast_ref::<rustls::Error>())
      .is_some()
  );

  // Debug redaction: ServerOptions prints `secret: ..` and never leaks secret bytes.
  let s_opts = ServerOptions::new(Arc::new(certs.server)).with_secret([0xde; 32]);
  let dbg = format!("{s_opts:?}");
  assert!(dbg.contains("secret: .."), "ServerOptions Debug: {dbg}");
  assert!(!dbg.contains("222"));

  // Failing SecureRandom causes Engine::new to return Internal / Unprocessed.
  #[derive(Debug)]
  struct FailingRandom(AtomicBool);
  impl SecureRandom for FailingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
      if self.0.load(Ordering::Relaxed) {
        Err(GetRandomFailed)
      } else {
        buf.fill(0x55);
        Ok(())
      }
    }
  }
  static FAIL_RNG: FailingRandom = FailingRandom(AtomicBool::new(false));
  let mut fail_provider = base_provider().clone();
  fail_provider.secure_random = &FAIL_RNG;
  let fail_certs = Ed25519Certs::new(Arc::new(fail_provider));
  let fc_cfg = ClientConfig::new(ClientOptions::new(Arc::new(fail_certs.client))).unwrap();
  let fs_cfg =
    ServerConfig::new(ServerOptions::new(Arc::new(fail_certs.server)).with_secret([0x12; 32]))
      .unwrap();
  FAIL_RNG.0.store(true, Ordering::Relaxed);
  let c_err = Engine::<Client>::new(fc_cfg, false, epoch()).unwrap_err();
  assert_eq!(
    (c_err.kind(), c_err.retry_class()),
    (ErrorKind::Internal, RetryClass::Unprocessed)
  );
  let s_err = Engine::<Server>::new(fs_cfg, ShardId::new(0), false, epoch()).unwrap_err();
  assert_eq!(
    (s_err.kind(), s_err.retry_class()),
    (ErrorKind::Internal, RetryClass::Unprocessed)
  );
  FAIL_RNG.0.store(false, Ordering::Relaxed);
}

#[test]
fn the_defaults_are_the_table() {
  let c = Limits::client();
  assert_eq!(c.common(), fulmar_proto::Limits::client());
  assert_eq!(c.max_connections(), 65_536);
  assert_eq!(c.max_handshakes(), 4_096);
  assert_eq!(c.max_request_streams(), 0);
  assert_eq!(c.max_uni_streams(), 8);
  assert_eq!(c.stream_window(), 4 * 1024 * 1024);
  assert_eq!(c.connection_window(), 16 * 1024 * 1024);
  assert_eq!(c.send_window(), 8 * 1024 * 1024);
  assert_eq!(c.max_queued(), 1_024);
  assert_eq!(c.qpack_table(), 0);
  assert_eq!(c.qpack_blocked(), 0);

  let s = Limits::server();
  assert_eq!(s.common(), fulmar_proto::Limits::server());
  assert_eq!(s.max_connections(), 65_536);
  assert_eq!(s.max_handshakes(), 4_096);
  assert_eq!(s.max_request_streams(), 100);
  assert_eq!(s.max_uni_streams(), 8);
  assert_eq!(s.stream_window(), 512 * 1024);
  assert_eq!(s.connection_window(), 2 * 1024 * 1024);
  assert_eq!(s.send_window(), 4 * 1024 * 1024);
  assert_eq!(s.max_queued(), 0);
  assert_eq!(s.qpack_table(), 0);
  assert_eq!(s.qpack_blocked(), 0);
}

// ============================================================================
// 23. the_engine_is_send
// ============================================================================

#[test]
fn the_engine_is_send() {
  fn assert_send<T: Send>() {}
  fn assert_sync<T: Sync>() {}

  assert_send::<Engine<Client>>();
  assert_send::<Engine<Server>>();
  assert_send::<ClientConfig>();
  assert_sync::<ClientConfig>();
  assert_send::<ServerConfig>();
  assert_sync::<ServerConfig>();
}

#[test]
fn socket_is_empty_lifts_refused_send_hold() {
  let start = epoch();
  let provider = fast_provider();
  let (_, mut client, mut server) = make_pair(provider, start);
  let mut net = SimNet::new(1003, start);
  let (ca, sa) = (addr("192.0.2.1:50103"), addr("192.0.2.2:443"));
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, ce, se| {
      ce.iter().any(|e| matches!(e, Event::Connected(_)))
        && se.iter().any(|e| matches!(e, Event::Connected(_)))
    },
  );
  assert_eq!(client.stage(cid), Stage::Open);

  // Calling `socket_is_empty` with no active doubt is a no-op.
  client.socket_is_empty(cid);

  // Reporting a local refused send holds back all packets until `socket_is_empty` is called.
  client.handle_unreachable(net.now(), sa, Unreachable::Local);
  let req_head = make_req(Method::GET, "https://localhost/after-empty");
  let ck = client
    .request(
      net.now(),
      cid,
      req_head,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();

  let mut buf = Vec::with_capacity(16_384);
  assert!(
    client.poll_transmit(net.now(), 10, &mut buf).is_none(),
    "open client must hold back transmits after Unreachable::Local until socket_is_empty"
  );

  // Once the caller reports the socket read empty, packets leave and the exchange completes.
  client.socket_is_empty(cid);
  let tx = client
    .poll_transmit(net.now(), 10, &mut buf)
    .expect("socket_is_empty must release held transmits");
  net.send(
    ca,
    tx.destination(),
    ecn_to_bits(tx.ecn()),
    tx.segment_size(),
    &buf,
  );

  ce.clear();
  se.clear();
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, _, se| se.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let sk = se
    .iter()
    .find_map(|e| match e {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("server must receive request once socket_is_empty lifted the hold");
  assert!(server.take_request(sk).is_some());
  server
    .respond(
      net.now(),
      sk,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), sk);

  ce.clear();
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, ce, _| ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ck)),
  );
  let resp = client.take_response(ck).expect("client response head");
  assert_eq!(resp.head().status(), StatusCode::OK);
  client.release(net.now(), ck);
}

#[test]
fn a_shard_that_does_not_exist() {
  let certs = Ed25519Certs::new(fast_provider());
  let server_tls = Arc::new(certs.server);

  for (shards, last_valid, first_invalid) in [(1usize, 0u8, 1u8), (4, 3, 4), (255, 254, 255)] {
    let cfg =
      ServerConfig::with_shards(ServerOptions::new(Arc::clone(&server_tls)), shards).unwrap();
    assert_eq!(cfg.shards(), shards);
    assert!(
      Engine::<Server>::new(Arc::clone(&cfg), ShardId::new(last_valid), false, epoch()).is_ok(),
      "shard {last_valid} of {shards} must be accepted"
    );
    let err = Engine::<Server>::new(cfg, ShardId::new(first_invalid), false, epoch())
      .expect_err("shard at or above config.shards() must be rejected");
    assert_eq!(
      (err.kind(), err.retry_class()),
      (ErrorKind::Internal, RetryClass::Unprocessed),
      "shard {first_invalid} of {shards} must fail with Internal / Unprocessed"
    );
  }

  let cfg_256 =
    ServerConfig::with_shards(ServerOptions::new(Arc::clone(&server_tls)), 256).unwrap();
  assert!(Engine::<Server>::new(cfg_256, ShardId::new(255), false, epoch()).is_ok());
}

#[test]
fn what_is_due_comes_before_migration() {
  let start = epoch();
  let (_, mut client, mut server) = make_pair(fast_provider(), start);
  let mut net = SimNet::new(7_001, start);
  let ca1 = addr("192.0.2.1:50701");
  let ca2 = addr("192.0.2.1:50702");
  let sa = addr("192.0.2.2:443");

  let cid = client.connect(start, sa, SERVER_NAME).unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca1),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, ce, se| {
      ce.iter().any(|e| matches!(e, Event::Connected(_)))
        && se.iter().any(|e| matches!(e, Event::Connected(_)))
    },
  );
  let sid = se
    .iter()
    .find_map(|e| match e {
      Event::Connected(id) => Some(*id),
      _ => None,
    })
    .expect("server connected");

  // Complete one exchange so the handshake is confirmed before the migration probe test.
  let ck1 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/warm"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  ce.clear();
  se.clear();
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca1),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, _, se| se.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let sk1 = se
    .iter()
    .find_map(|e| match e {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("warmup request");
  assert!(server.take_request(sk1).is_some());
  server
    .respond(
      net.now(),
      sk1,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), sk1);
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca1),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, ce, _| ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ck1)),
  );
  assert_eq!(
    client
      .take_response(ck1)
      .expect("warmup response")
      .head()
      .status(),
    StatusCode::OK
  );
  client.release(net.now(), ck1);

  // Send a second request, respond on the server, and drop the server's response packets so the
  // server holds an ack-eliciting packet in flight with its loss-detection probe clock armed.
  let ck2 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/in-flight"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  ce.clear();
  se.clear();
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca1),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, _, se| se.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let sk2 = se
    .iter()
    .find_map(|e| match e {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("second request");
  assert!(server.take_request(sk2).is_some());
  server
    .respond(
      net.now(),
      sk2,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), sk2);

  let mut buf = Vec::with_capacity(16_384);
  let mut dropped = 0usize;
  while server.poll_transmit(net.now(), 10, &mut buf).is_some() {
    dropped += 1;
  }
  assert!(dropped > 0, "server must put its response packet in flight");

  let pto_at = server
    .poll_timeout()
    .expect("server probe clock must be armed");
  assert!(
    pto_at < net.now() + Duration::from_secs(5),
    "next server deadline must be the loss-detection probe clock"
  );
  assert_eq!(
    server.get_mut(sid).unwrap().quic.poll_timeout(),
    Some(pto_at),
    "probe deadline must belong to the QUIC connection"
  );
  assert_eq!(server.get(sid).unwrap().quic.remote_address(), ca1);

  // Advance simulated time to the exact probe deadline without delivering old-path packets.
  let _ = net.advance(pto_at);

  // Produce a fresh 1-RTT client packet and deliver it to the server from a different client port
  // in the same turn as `handle_timeout(pto_at)`.
  let ck3 = client
    .request(
      pto_at,
      cid,
      make_req(Method::GET, "https://localhost/after-migration"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut migrated = Vec::new();
  while client.poll_transmit(pto_at, 1, &mut buf).is_some() {
    migrated.push(buf.clone());
  }
  assert!(!migrated.is_empty(), "client must emit a 1-RTT datagram");

  for d in &migrated {
    server.handle_datagrams(pto_at, &RecvMeta::new(ca2), d);
  }
  server.handle_timeout(pto_at);

  assert_eq!(server.stats().panics(), 0);
  assert_eq!(server.stage(sid), Stage::Open);
  assert_eq!(server.get(sid).unwrap().quic.remote_address(), ca2);

  // The migrated connection must keep serving on the new client address.
  se.clear();
  while let Some(ev) = server.poll_event() {
    se.push(ev);
  }
  let sk3 = se
    .iter()
    .find_map(|e| match e {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("server must decode the migrated request");
  assert!(server.take_request(sk3).is_some());
  server
    .respond(
      pto_at,
      sk3,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(pto_at, sk3);

  ce.clear();
  let limit = net.now() + Duration::from_secs(5);
  drive_pair(
    &mut net,
    (&mut client, ca2),
    (&mut server, sa),
    limit,
    (&mut ce, &mut se),
    |_, _, ce, _| ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ck3)),
  );
  assert_eq!(
    client
      .take_response(ck3)
      .expect("migrated response")
      .head()
      .status(),
    StatusCode::OK
  );
  client.release(net.now(), ck2);
  client.release(net.now(), ck3);
  assert_eq!(server.stats().panics(), 0);
  assert_eq!(client.stats().panics(), 0);
}

#[test]
fn old_path_probe_clock_after_small_migration() {
  fn run_case(isolate: bool, assert_raw_panics: bool) {
    const BODY_LEN: usize = 100 * 1024;
    let payload: Vec<u8> = (0..BODY_LEN)
      .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xff) as u8)
      .collect();

    let start = epoch();
    let certs = Ed25519Certs::new(fast_provider());
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(default_test_limits(false))
        .isolate_panics(isolate),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(
          default_test_limits(true)
            .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(256 * 1024))),
        )
        .isolate_panics(isolate),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();

    let mut net = SimNet::new(7_002, start);
    net.set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
    let ca1 = addr("192.0.2.1:50711");
    let ca2 = addr("192.0.2.1:50712");
    let sa = addr("192.0.2.2:443");

    let (cid, sid) = connect_pair(&mut net, &mut client, ca1, &mut server, sa);

    // Complete one exchange and let delayed ACKs settle so handshake is confirmed and no ACK is
    // pending when the client sends its small migrating datagram.
    let ck1 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/warm"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let limit = net.now() + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca1),
      (&mut server, sa),
      limit,
      (&mut ce, &mut se),
      |_, _, _, se| se.iter().any(|e| matches!(e, Event::Head(_))),
    );
    let sk1 = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("warmup request");
    assert!(server.take_request(sk1).is_some());
    server
      .respond(
        net.now(),
        sk1,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .unwrap();
    server.release(net.now(), sk1);
    let limit = net.now() + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca1),
      (&mut server, sa),
      limit,
      (&mut ce, &mut se),
      |_, _, ce, _| ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ck1)),
    );
    assert_eq!(
      client
        .take_response(ck1)
        .expect("warmup response")
        .head()
        .status(),
      StatusCode::OK
    );
    client.release(net.now(), ck1);

    let settle = net.now() + Duration::from_millis(80);
    drive_pair(
      &mut net,
      (&mut client, ca1),
      (&mut server, sa),
      settle,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );

    // Send a second request and drop every packet of the server's response so the server holds an
    // ack-eliciting packet in flight on `ca1` with its loss-detection probe clock strictly ahead.
    let ck2 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/in-flight"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    ce.clear();
    se.clear();
    let limit = net.now() + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca1),
      (&mut server, sa),
      limit,
      (&mut ce, &mut se),
      |_, _, _, se| se.iter().any(|e| matches!(e, Event::Head(_))),
    );
    let sk2 = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("in-flight request");
    assert!(server.take_request(sk2).is_some());
    server
      .respond(
        net.now(),
        sk2,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .unwrap();
    server.release(net.now(), sk2);

    let mut buf = Vec::with_capacity(16_384);
    let mut dropped = 0usize;
    while server.poll_transmit(net.now(), 10, &mut buf).is_some() {
      dropped += 1;
    }
    assert!(dropped > 0, "server must put its response packet in flight");

    let pto_at = server
      .poll_timeout()
      .expect("server probe clock must be armed");
    assert!(
      pto_at > net.now() && pto_at < net.now() + Duration::from_secs(5),
      "probe clock must sit strictly ahead of now"
    );
    assert_eq!(
      server.get_mut(sid).unwrap().quic.poll_timeout(),
      Some(pto_at),
      "probe deadline must belong to the QUIC connection"
    );

    // Move 20 ms before the old probe clock (under QUIC's 25 ms delayed-ACK timer) and deliver a
    // small (< 400 octet) datagram from `ca2`.
    let mid = pto_at
      .checked_sub(Duration::from_millis(20))
      .expect("migration time must not underflow");
    assert!(mid > net.now(), "migration time must sit ahead of now");
    let _ = net.advance(mid);
    let ck3 = client
      .request(
        mid,
        cid,
        make_req(Method::GET, "https://localhost/100k"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut migrated = Vec::new();
    while client.poll_transmit(mid, 1, &mut buf).is_some() {
      migrated.push(buf.clone());
    }
    assert!(!migrated.is_empty(), "client must emit a 1-RTT datagram");
    let migrated_bytes: usize = migrated.iter().map(Vec::len).sum();
    assert!(
      migrated_bytes < 400,
      "migrating datagram must stay below 400 octets (got {migrated_bytes})"
    );

    for d in &migrated {
      server.handle_datagrams(mid, &RecvMeta::new(ca2), d);
    }
    assert_eq!(server.get(sid).unwrap().quic.remote_address(), ca2);
    assert!(
      server.get(sid).unwrap().moved,
      "server must record pending move before transmitting to the new address"
    );
    assert_eq!(
      server.get_mut(sid).unwrap().quic.poll_timeout(),
      Some(pto_at),
      "old path's probe clock must stay armed after small migration"
    );

    // The first transmit probes the previous address (`ca1`) and must not clear `moved`.
    let first_tx = server
      .poll_transmit(mid, 1, &mut buf)
      .expect("server must first probe previous address");
    assert_eq!(first_tx.destination(), ca1);
    assert!(
      server.get(sid).unwrap().moved,
      "transmit to previous address must not clear moved"
    );
    assert_eq!(
      server.get_mut(sid).unwrap().quic.poll_timeout(),
      Some(pto_at)
    );

    // Advance to the old probe clock while nothing has gone out to `ca2`.
    let _ = net.advance(pto_at);
    if assert_raw_panics {
      let err = catch_unwind(AssertUnwindSafe(|| {
        server.get_mut(sid).unwrap().quic.handle_timeout(pto_at);
      }))
      .expect_err("raw quinn-proto must trip its validation assertion without the mend");
      let msg = err
        .downcast_ref::<&'static str>()
        .copied()
        .or_else(|| err.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("");
      assert!(
        msg.contains("peer_completed_address_validation"),
        "unexpected panic message: {msg}"
      );
      return;
    }

    server.handle_timeout(pto_at);
    let after_pto = pto_at + Duration::from_millis(5);
    let _ = net.advance(after_pto);
    server.handle_timeout(after_pto);

    assert_eq!(server.stats().panics(), 0);
    assert_eq!(server.stage(sid), Stage::Open);
    assert_eq!(server.get(sid).unwrap().quic.remote_address(), ca2);
    #[cfg(debug_assertions)]
    assert!(
      !server.get(sid).unwrap().moved,
      "stale probe clock must have fired and consumed moved"
    );

    // Now answer the migrated request with 100 KB; the client validates `ca2` and receives all of
    // it without any panic.
    se.clear();
    while let Some(ev) = server.poll_event() {
      se.push(ev);
    }
    let sk3 = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("server must decode migrated request");
    assert!(server.take_request(sk3).is_some());
    server
      .respond(
        after_pto,
        sk3,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(BODY_LEN as u64),
        false,
      )
      .unwrap();

    let mut s_off = 0usize;
    let mut s_writable = true;
    let mut s_released = false;
    let mut c_got = Vec::with_capacity(BODY_LEN);
    let mut c_done = false;
    let mut chunk = Vec::new();
    let deadline = net.now() + Duration::from_secs(10);

    while !c_done {
      while s_writable && s_off < BODY_LEN {
        let end = (s_off + 16 * 1024).min(BODY_LEN);
        match server.send(net.now(), sk3, Bytes::copy_from_slice(&payload[s_off..end])) {
          Ok(more) => {
            s_writable = more;
            s_off = end;
            if s_off == BODY_LEN {
              server.finish(net.now(), sk3, None).unwrap();
              server.release(net.now(), sk3);
              s_released = true;
            }
          }
          Err(e) => panic!("server.send failed: {e:?}"),
        }
      }

      flush_engine(&mut client, ca2, &mut net, 10, &mut buf);
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);

      while let Some(ev) = server.poll_event() {
        match ev {
          Event::Writable(k) if k == sk3 => s_writable = true,
          Event::Closed(_, err) => panic!("server connection closed unexpectedly: {err}"),
          _ => {}
        }
      }
      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Head(k) if k == ck3 => {
            while let Some(r) = client.take_response(k) {
              if !r.is_interim() {
                assert_eq!(r.head().status(), StatusCode::OK);
                loop {
                  chunk.clear();
                  match client.read_body_into(net.now(), k, 32 * 1024, &mut chunk) {
                    Ok(BodyRead::More) => c_got.extend_from_slice(&chunk),
                    Ok(BodyRead::Wait) => {
                      c_got.extend_from_slice(&chunk);
                      break;
                    }
                    Ok(BodyRead::End) => {
                      c_got.extend_from_slice(&chunk);
                      client.release(net.now(), k);
                      c_done = true;
                      break;
                    }
                    Err(e) => panic!("client read_body_into failed: {e}"),
                  }
                }
              }
            }
          }
          Event::Readable(k) if k == ck3 => loop {
            chunk.clear();
            match client.read_body_into(net.now(), k, 32 * 1024, &mut chunk) {
              Ok(BodyRead::More) => c_got.extend_from_slice(&chunk),
              Ok(BodyRead::Wait) => {
                c_got.extend_from_slice(&chunk);
                break;
              }
              Ok(BodyRead::End) => {
                c_got.extend_from_slice(&chunk);
                client.release(net.now(), k);
                c_done = true;
                break;
              }
              Err(e) => panic!("client read_body_into failed: {e}"),
            }
          },
          Event::Closed(_, err) => panic!("client connection closed unexpectedly: {err}"),
          _ => {}
        }
      }
      if c_done {
        break;
      }

      let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .expect("transfer stalled");
      assert!(next_at <= deadline, "100 KB transfer timed out");
      for a in net.advance(next_at) {
        if a.to() == ca2 {
          deliver_arrival(&mut client, next_at, &a);
        } else if a.to() == sa {
          deliver_arrival(&mut server, next_at, &a);
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= next_at) {
        client.handle_timeout(next_at);
      }
      if server.poll_timeout().is_some_and(|t| t <= next_at) {
        server.handle_timeout(next_at);
      }
    }

    assert!(s_released);
    assert_eq!(c_got.len(), BODY_LEN);
    assert_eq!(c_got, payload);
    assert!(
      server.get(sid).unwrap().quic.stats().frame_rx.path_response > 0,
      "new path must be validated via PATH_RESPONSE"
    );
    client.release(net.now(), ck2);
    assert_eq!(server.stats().panics(), 0);
    assert_eq!(client.stats().panics(), 0);
  }

  #[cfg(debug_assertions)]
  run_case(false, true);
  run_case(true, false);
  run_case(false, false);
}
