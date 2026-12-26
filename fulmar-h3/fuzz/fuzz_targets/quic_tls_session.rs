//! Fuzz: the two TLS sessions of a QUIC connection, whose octets are cut, changed,
//! repeated and lost, and whose functions are called in any order.
//!
//! A session may end with an error. It never panics, gives nothing after an error but
//! the updates of keys that it gave before, and no keys out of turn. While each octet
//! arrives as it was sent, both sides come to the end with the same keys, wherever the
//! octets are cut.
#![no_main]

use bytes::BytesMut;
use fulmar_h3::harness;
use fulmar_tls::{
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::{KeyShareSelection, KeyShareSelector, Resumption},
    crypto::{Identity, kx::SupportedKxGroup},
    enums::ApplicationProtocol,
    pki_types::PrivateKeyDer,
    server::{ServerSessionMemoryCache, WebPkiClientVerifier},
  },
  rustls_ring::DEFAULT_PROVIDER,
};
use libfuzzer_sys::{
  arbitrary::{Result, Unstructured},
  fuzz_target,
};
use quinn_proto::{
  ConnectionId, Side, TransportErrorCode,
  crypto::{KeyPair, Keys, PacketKey, Session},
  transport_parameters::TransportParameters,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa};
use std::sync::{Arc, LazyLock};

const NAME: &str = "localhost";

type Configs = (ClientConfig, ServerConfig);

/// Without a certificate for the client, and with one.
static CONFIGS: LazyLock<[Configs; 2]> = LazyLock::new(|| [false, true].map(configs));

fuzz_target!(|data: &[u8]| {
  // The end of the input ends the run.
  let _ = run(&mut Unstructured::new(data));
});

fn configs(client_auth: bool) -> Configs {
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let key = rcgen::KeyPair::generate().unwrap();
  let authority = CertifiedIssuer::self_signed(params, key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(authority.der().clone()).unwrap();
  let roots = Arc::new(roots);
  let issue = |name: &str| {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = CertificateParams::new([name.to_owned()]).unwrap();
    let certificate = params.signed_by(&key, &authority).unwrap();
    let identity = Identity::from_cert_chain(vec![certificate.into()]).unwrap();
    (Arc::new(identity), PrivateKeyDer::from(key))
  };

  let provider = Arc::new(DEFAULT_PROVIDER.clone());
  let client = ClientConfig::builder(provider.clone()).with_root_certificates(roots.clone());
  let server = ServerConfig::builder(provider);
  let (mut client, server) = if client_auth {
    let (identity, key) = issue("client.example");
    let verifier = WebPkiClientVerifier::builder(roots, &DEFAULT_PROVIDER)
      .build()
      .unwrap();
    (
      client.with_client_auth_cert(identity, key).unwrap(),
      server.with_client_cert_verifier(Arc::new(verifier)),
    )
  } else {
    (
      client.with_no_client_auth().unwrap(),
      server.with_no_client_auth(),
    )
  };
  let (identity, key) = issue(NAME);
  let mut server = server.with_single_cert(identity, key).unwrap();
  client.alpn_protocols = vec![ApplicationProtocol::Http3];
  client.enable_early_data = true;
  server.alpn_protocols = vec![ApplicationProtocol::Http3];
  server.max_early_data_size = u32::MAX;
  (client, server)
}

/// Sends no key share at first, and gets a HelloRetryRequest.
#[derive(Debug)]
struct NoShare;

impl KeyShareSelector for NoShare {
  fn select_key_shares(
    &self,
    _: Option<usize>,
    _: &[&'static dyn SupportedKxGroup],
  ) -> KeyShareSelection {
    KeyShareSelection::new()
  }
}

/// Both sides of a new connection.
fn pair((client, server): &Configs) -> (Party, Party) {
  // `initial_max_data` of 1,000,000.
  let mut octets: &[u8] = &[0x04, 0x04, 0x80, 0x0f, 0x42, 0x40];
  let params = TransportParameters::read(Side::Client, &mut octets).unwrap();
  let client = harness::client(Arc::new(client.clone())).unwrap();
  let server = harness::server(Arc::new(server.clone())).unwrap();
  (
    Party::new(
      client.start_session(1, NAME, &params).unwrap(),
      Side::Client,
    ),
    Party::new(server.start_session(1, &params), Side::Server),
  )
}

/// One side of a connection, and what quinn-proto keeps about it.
struct Party {
  session: Box<dyn Session>,
  side: Side,
  /// What it has written and the other side has not read, for each level.
  out: [Vec<u8>; 3],
  /// Those of the handshake, and then the 1-RTT keys.
  keys: Vec<Keys>,
  updates: Vec<KeyPair<Box<dyn PacketKey>>>,
  told: bool,
  failed: Option<TransportErrorCode>,
}

impl Party {
  fn new(session: Box<dyn Session>, side: Side) -> Self {
    Self {
      session,
      side,
      out: Default::default(),
      keys: Vec::new(),
      updates: Vec::new(),
      told: false,
      failed: None,
    }
  }

  /// The level of the next octets that it can read.
  fn level(&self) -> usize {
    match self.keys.len() {
      0 => 0,
      _ if self.session.is_handshaking() => 1,
      _ => 2,
    }
  }

  fn read(&mut self, octets: &[u8]) {
    match (self.session.read_handshake(octets), self.failed) {
      (Ok(told), None) => {
        assert!(!(told && self.told), "the handshake data came twice");
        self.told |= told;
      }
      (Err(error), None) => self.failed = Some(error.code),
      (result, Some(code)) => assert_eq!(result.unwrap_err().code, code),
    }
  }

  /// Writes once. `false`: there was nothing.
  fn write(&mut self) -> bool {
    let mut out = Vec::new();
    let keys = self.session.write_handshake(&mut out);
    let is_silent = keys.is_none() && out.is_empty();
    assert!(is_silent || self.failed.is_none(), "it came after an error");
    self.out[self.keys.len()].extend(out);
    self.keys.extend(keys);
    assert!(self.keys.len() <= 2, "keys for a third time");
    !is_silent
  }

  /// quinn-proto asks when it gets the 1-RTT keys and at each update of them, and
  /// panics when none come.
  fn update(&mut self) {
    let keys = self.session.next_1rtt_keys();
    assert_eq!(keys.is_some(), self.keys.len() == 2);
    self.updates.extend(keys);
  }

  fn look(&self) {
    let session = &self.session;
    assert_eq!(session.handshake_data().is_some(), self.told);
    let accepted = session.early_data_accepted();
    assert_eq!(accepted.is_some(), self.side.is_client());
    let has_early_keys = session.early_crypto().is_some();
    // Not again when it has its 1-RTT keys. A server has these before it is asked.
    assert!(!has_early_keys || self.side.is_server() || self.keys.len() < 2);
    match (session.transport_parameters(), self.failed) {
      (params, Some(code)) => {
        assert_eq!(params.unwrap_err().code, code);
        assert!(!has_early_keys);
      }
      (params, None) => {
        // quinn-proto takes the parameters together with these keys.
        assert!(!has_early_keys || self.side.is_server() || matches!(params, Ok(Some(_))));
      }
    }
    let exported = session.export_keying_material(&mut [0; 32], b"label", b"context");
    assert!(exported.is_err() || !session.is_handshaking());
    let _ = session.peer_identity();
  }
}

/// All that `from` has written for the level of `to`, in one packet.
fn flight(from: &mut Party, to: &mut Party) {
  let octets = core::mem::take(&mut from.out[to.level()]);
  if !octets.is_empty() {
    to.read(&octets);
  }
  while to.write() {}
}

/// A packet with some octets of a flight in up to two frames, as quinn-proto takes it.
fn packet(from: &mut Party, to: &mut Party, u: &mut Unstructured<'_>) -> Result<()> {
  let flight = &mut from.out[to.level()];
  let len = u.int_in_range(0..=flight.len())?;
  let octets: Vec<u8> = flight.drain(..len).collect();
  let (one, two) = octets.split_at(u.int_in_range(0..=len)?);
  for frame in [one, two] {
    if !frame.is_empty() {
      to.read(frame);
    }
  }
  while to.write() {}
  Ok(())
}

/// Both sides to the end of the handshake, and the tickets.
fn finish(client: &mut Party, server: &mut Party) {
  for _ in 0..8 {
    flight(client, server);
    flight(server, client);
  }
  for party in [&*client, &*server] {
    party.look();
    assert_eq!(party.failed, None);
    assert!(party.told && !party.session.is_handshaking());
    assert!(party.out.iter().all(Vec::is_empty));
  }
  for (one, other) in client.keys.iter().zip(&server.keys) {
    assert_same(&one.packet, &other.packet);
  }
  for (one, other) in client.updates.iter().zip(&server.updates) {
    assert_same(one, other);
  }
}

/// Each side opens what the other one has sealed.
fn assert_same(one: &KeyPair<Box<dyn PacketKey>>, other: &KeyPair<Box<dyn PacketKey>>) {
  for (local, remote) in [(&one.local, &other.remote), (&other.local, &one.remote)] {
    let mut packet = b"header and more".to_vec();
    packet.resize(packet.len() + local.tag_len(), 0);
    local.encrypt(7, &mut packet, 6);
    let mut payload = BytesMut::from(&packet[6..]);
    remote.decrypt(7, b"header", &mut payload).unwrap();
    assert_eq!(payload, b" and more"[..]);
  }
}

/// Up to `most` octets of the input.
fn octets<'a>(u: &mut Unstructured<'a>, most: usize) -> Result<&'a [u8]> {
  let len = u.int_in_range(0..=most)?;
  u.bytes(len.min(u.len()))
}

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let (mut client, mut server) = u.choose(&*CONFIGS)?.clone();
  client.resumption = Resumption::in_memory_sessions(8);
  server.session_storage = ServerSessionMemoryCache::new(8);
  if u.ratio(1, 4)? {
    client.kx_selector = &NoShare;
  }
  let configs = (client, server);
  if u.arbitrary()? {
    // It leaves a ticket for the second one.
    let (mut client, mut server) = pair(&configs);
    finish(&mut client, &mut server);
  }

  let (mut client, mut server) = pair(&configs);
  let mut is_disturbed = false;
  while !u.is_empty() {
    let (one, other) = if u.arbitrary()? {
      (&mut client, &mut server)
    } else {
      (&mut server, &mut client)
    };
    let call = u.int_in_range(0..=15)?;
    is_disturbed |= call > 6;
    match call {
      0..=2 => packet(one, other, u)?,
      3 => flight(one, other),
      4 => one.look(),
      5 if one.updates.len() < 20 => one.update(),
      6 => {
        one.write();
      }
      // Octets that nobody has sent, at any time.
      7 => other.read(octets(u, 64)?),
      8 => {
        let len = u.int_in_range(0..=40_000)?;
        other.read(&vec![u.arbitrary()?; len]);
      }
      // The start of a message that says to be long.
      9 => other.read(&[u.arbitrary()?, 0, u.arbitrary()?, u.arbitrary()?]),
      // Those of a flight, changed, and of any level.
      10 | 11 => {
        let flight = &mut one.out[u.int_in_range(0..=2)?];
        if !flight.is_empty() {
          let at = u.choose_index(flight.len())?;
          flight[at] ^= u.int_in_range(1..=255)?;
        }
      }
      12 => {
        let flight = &mut one.out[u.int_in_range(0..=2)?];
        flight.truncate(u.int_in_range(0..=flight.len())?);
      }
      13 => {
        let flight = &mut one.out[u.int_in_range(0..=2)?];
        let len = u.int_in_range(0..=flight.len().min(4_096))?;
        flight.extend_from_within(..len);
      }
      14 => {
        let octets = core::mem::take(&mut one.out[u.int_in_range(0..=2)?]);
        other.read(&octets);
      }
      // What a client gets from anybody.
      15 => {
        let cid = ConnectionId::new(octets(u, 20)?);
        let (header, payload) = (octets(u, 64)?, octets(u, 64)?);
        let _ = one.session.is_valid_retry(&cid, header, payload);
      }
      _ => {}
    }
  }

  if is_disturbed {
    for party in [&mut client, &mut server] {
      while party.write() {}
      party.look();
      party.update();
    }
  } else {
    finish(&mut client, &mut server);
  }
  Ok(())
}
