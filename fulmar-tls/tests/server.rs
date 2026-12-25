//! What a server alone has to answer for: which configurations it takes, what a
//! client that nobody knows can do to it, and who its client then is.
#![cfg(all(
  feature = "test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

mod common;

use common::{Local, Peer, connect, connected_over, is_tls13, one_byte_records, serving};
use fulmar_tls::{
  Eof, MAX_TLS_PENDING_SERVER, RecordIo, RecordIoError, RxEvent,
  harness::peer::{client_config, client_config_with, frozen, server_config, server_name},
  rustls::{
    ClientConfig, DistinguishedName, Error, HandshakeKind, ServerConfig,
    client::{Resumption, danger::HandshakeSignatureValid},
    crypto::{
      CryptoProvider, SignatureScheme, VerifiedIdentity,
      kx::{ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup},
    },
    enums::ApplicationProtocol,
    error::{AlertDescription, CertificateError},
    pki_types::{ServerName, UnixTime},
    server::{
      AlpnPolicy, NoServerSessionStorage,
      danger::{ClientIdentity, ClientVerifier, SignatureVerificationInput},
    },
    time_provider::TimeProvider,
  },
};
use std::{
  sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
  },
  time::Duration,
};

fn ids(ids: &[&[u8]]) -> Vec<ApplicationProtocol<'static>> {
  ids
    .iter()
    .map(|id| ApplicationProtocol::from(*id).to_owned())
    .collect()
}

#[test]
fn a_configuration_that_cannot_be_served_is_refused() {
  let (_, provider) = common::suites().remove(0);
  let started = |config: ServerConfig| RecordIo::server(&Arc::new(config)).err();
  let usual = server_config(provider, &[64]).unwrap();
  assert_eq!(started(usual.clone()), None);

  let mut config = usual.clone();
  config.max_early_data_size = 1;
  assert_eq!(started(config), Some(RecordIoError::EarlyDataEnabled));

  let mut config = usual.clone();
  config.max_fragment_size = Some(10);
  let error = RecordIoError::Tls(Error::BadMaxFragmentSize);
  assert_eq!(started(config), Some(error));

  let long = [b'x'; 256];
  let cases: [(&[&[u8]], _); 4] = [
    (&[b"h2", b"http/1.1"], None),
    (&[b"h2", b""], Some((1, 0))),
    (&[&long], Some((0, 256))),
    // Four ids of 255 bytes fill the list exactly.
    (&[&long[..255]; 5], Some((4, 255))),
  ];
  for (list, expected) in cases {
    let mut config = usual.clone();
    config.alpn_protocols = ids(list);
    let refused = match started(config) {
      None => None,
      Some(RecordIoError::InvalidAlpn(refused)) => Some((refused.index(), refused.len())),
      Some(error) => panic!("{error}"),
    };
    assert_eq!(refused, expected);
  }
}

/// Nothing is answered before the whole hello is there.
#[test]
fn a_hello_in_single_bytes() {
  for (suite, provider) in common::suites() {
    let mut local = Local::server(server_config(provider.clone(), &[64]).unwrap());
    let mut peer = Peer::client(client_config(provider).unwrap());
    assert!(local.out.is_empty());
    let hello = peer.read(&[]).unwrap();
    for (index, byte) in hello.iter().enumerate() {
      let events = local.read(&[*byte]).unwrap();
      assert!(matches!(events[..], [RxEvent::NeedInput(_)]), "{suite:?}");
      assert_eq!(local.out.is_empty(), index + 1 < hello.len(), "{suite:?}");
    }
    connect(&mut local, &mut peer);
  }
}

/// A key exchange whose public key has any length, so that a hello can have any.
#[derive(Clone, Debug)]
struct Wide(Vec<u8>);

const WIDE: NamedGroup = NamedGroup(0xfe01);

impl SupportedKxGroup for Wide {
  fn start(&self) -> Result<StartedKeyExchange, Error> {
    Ok(StartedKeyExchange::Single(Box::new(self.clone())))
  }

  fn name(&self) -> NamedGroup {
    WIDE
  }
}

impl ActiveKeyExchange for Wide {
  fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, Error> {
    Ok(SharedSecret::from(&[7; 32][..]))
  }

  fn pub_key(&self) -> &[u8] {
    &self.0
  }

  fn group(&self) -> NamedGroup {
    WIDE
  }
}

/// `provider` with a public key of `len` bytes.
fn with_key(provider: &CryptoProvider, len: usize) -> CryptoProvider {
  let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(Wide(vec![9; len])));
  CryptoProvider {
    kx_groups: vec![group].into(),
    ..provider.clone()
  }
}

#[test]
fn a_hello_in_tiny_records_meets_the_cap() {
  let suites = common::suites();
  let (_, provider) = suites.iter().find(|(suite, _)| is_tls13(*suite)).unwrap();
  let hello = |key: usize| {
    let config = client_config(with_key(provider, key)).unwrap();
    Peer::client(config).read(&[]).unwrap()
  };
  // What is in the message beside the key.
  let others = hello(1).len() - 5 - 1;

  // One byte of the message in each record takes six bytes. The last record
  // completes the message, so it is never pending.
  let most = MAX_TLS_PENDING_SERVER / 6 + 1;
  for (message, fits) in [(most, true), (most + 1, false)] {
    let hello = hello(message - others);
    assert_eq!(hello.len(), 5 + message);
    let config = server_config(with_key(provider, 32), &[64]).unwrap();
    let mut local = Local::server(config);
    let refused = one_byte_records(&hello)
      .chunks(6)
      .find_map(|record| local.read(record).err());
    if fits {
      assert_eq!(refused, None);
      assert!(!local.out.is_empty());
    } else {
      let Some(RecordIoError::TlsPendingTooLarge(refused)) = refused else {
        panic!("{refused:?}");
      };
      assert_eq!(refused.cap(), MAX_TLS_PENDING_SERVER);
      assert_eq!(refused.pending(), 6 * most);
      assert!(local.out.is_empty());
    }
  }
}

/// What a client offers, what the server speaks, and what they agree on.
type Agreement = (
  &'static [&'static [u8]],
  &'static [&'static [u8]],
  Option<&'static [u8]>,
);

#[test]
fn names_and_protocols_are_silent_until_the_handshake_is_complete() {
  const H2: &[u8] = b"h2";
  const HTTP11: &[u8] = b"http/1.1";
  let protocols: [Agreement; 4] = [
    (&[H2, HTTP11], &[HTTP11], Some(HTTP11)),
    (&[H2, HTTP11], &[H2, HTTP11], Some(H2)),
    (&[], &[H2], None),
    (&[H2], &[], None),
  ];
  // Whom the client connects to, whether it says so, and what the server hears.
  let name = ServerName::try_from("fulmar.example").unwrap();
  let names = [
    (name.clone(), true, Some("fulmar.example")),
    (name, false, None),
    (server_name(), true, None),
  ];

  for (_, provider) in common::suites() {
    for (offered, spoken, agreed) in protocols {
      for (name, says, heard) in names.clone() {
        let mut client = client_config(provider.clone()).unwrap();
        client.alpn_protocols = ids(offered);
        client.enable_sni = says;
        let mut server = server_config(provider.clone(), &[64]).unwrap();
        server.alpn_protocols = ids(spoken);

        let mut local = Local::server(server);
        let mut peer = Peer::client_of(client, name);
        // Byte by byte, because rustls knows both as soon as it has the hello.
        for _ in 0..2 {
          for byte in peer.read(&local.send()).unwrap() {
            local.read(&[byte]).unwrap();
            if local.io.is_handshaking() {
              assert_eq!(local.io.alpn(), None);
              assert_eq!(local.io.as_tls().unwrap().server_name(), None);
            }
          }
        }
        assert!(!local.io.is_handshaking());
        assert_eq!(local.io.alpn(), agreed);
        assert_eq!(local.io.as_tls().unwrap().server_name(), heard);
      }
    }
    // A client has asked for a name, and has been asked for none.
    let (local, _) = connected_over(&provider);
    assert_eq!(local.io.as_tls().unwrap().server_name(), None);
  }
}

/// A client whose protocols are none of ours is refused, and one that offers none
/// is refused under the strict policy alone.
#[test]
fn a_client_without_our_protocol() {
  for (suite, provider) in common::suites() {
    let cases: [(&[&[u8]], _); 2] = [(&[b"h3"], AlpnPolicy::Lax), (&[], AlpnPolicy::Strict)];
    for (offered, policy) in cases {
      let mut client = client_config(provider.clone()).unwrap();
      client.alpn_protocols = ids(offered);
      let mut server = server_config(provider.clone(), &[64]).unwrap();
      server.alpn_protocols = ids(&[b"h2"]);
      server.alpn_policy = policy;

      let mut local = Local::server(server);
      let mut peer = Peer::client(client);
      let hello = peer.read(&[]).unwrap();
      let error = RecordIoError::Tls(Error::NoApplicationProtocol);
      assert_eq!(local.read(&hello), Err(error), "{suite:?} {policy:?}");
      let alert = AlertDescription::NoApplicationProtocol;
      assert_eq!(peer.read(&local.send()), Err(Error::AlertReceived(alert)));
    }
  }
}

#[test]
fn a_client_that_stops_after_a_flight() {
  for (suite, provider) in common::suites() {
    for flights in 0..=2 {
      let mut local = Local::server(server_config(provider.clone(), &[64]).unwrap());
      let mut peer = Peer::client(client_config(provider.clone()).unwrap());
      for _ in 0..flights {
        let flight = peer.read(&local.send()).unwrap();
        local.read(&flight).unwrap();
      }
      local.rx.set_eof();
      let end = if flights < 2 {
        Eof::MidHandshake
      } else {
        Eof::Truncated
      };
      let events = local.read(&[]).unwrap();
      assert_eq!(events, [RxEvent::Eof(end)], "{suite:?} after {flights}");
      assert_eq!(local.io.is_handshaking(), flights < 2);
    }
  }
}

/// The records of `wire`.
fn records(mut wire: &[u8]) -> Vec<&[u8]> {
  let mut records = Vec::new();
  while let [_, _, _, high, low, ..] = wire {
    let len = 5 + usize::from(u16::from_be_bytes([*high, *low]));
    let (record, rest) = wire.split_at(len);
    records.push(record);
    wire = rest;
  }
  records
}

/// Application data in front of the client's Finished message is nobody's yet,
/// whether it is sealed or not.
#[test]
fn application_data_before_the_finished_message() {
  for (suite, provider) in common::suites() {
    // Servers that say the same, so that the parts of one conversation can be
    // played to another in a wrong order.
    let provider = frozen(&provider, suite);
    let config = server_config(provider.clone(), &[64]).unwrap();
    let mut first = Local::server(config.clone());
    let mut peer = Peer::client(client_config(provider).unwrap());
    let hello = peer.read(&[]).unwrap();
    first.read(&hello).unwrap();
    let flight = peer.read(&first.send()).unwrap();
    first.read(&flight).unwrap();
    peer.read(&first.send()).unwrap();
    let sealed = peer.seal(b"too early");

    let parts = records(&flight);
    let (finished, before) = parts.split_last().unwrap();
    let in_front = [before.concat(), sealed, finished.to_vec()].concat();
    let in_the_clear = [&[23, 3, 3, 0, 9][..], b"too early", &flight].concat();
    for wire in [in_front, in_the_clear] {
      let mut local = Local::server(config.clone());
      local.read(&hello).unwrap();
      let result = local.read(&wire);
      assert!(matches!(result, Err(RecordIoError::Tls(_))), "{suite:?}");
      assert!(local.io.is_handshaking());
      assert_eq!(local.io.plaintext_len(), 0);
      assert!(local.plaintext.is_empty());
    }
  }
}

/// A clock that a test moves. It begins where that of `client_config` stands.
#[derive(Clone, Debug)]
struct Clock(Arc<AtomicU64>);

impl Clock {
  fn new() -> Self {
    Self(Arc::new(AtomicU64::new(1_800_000_000)))
  }

  fn pass(&self, hours: u64) {
    self.0.fetch_add(hours * 3_600, Relaxed);
  }
}

impl TimeProvider for Clock {
  fn current_time(&self) -> Option<UnixTime> {
    let now = Duration::from_secs(self.0.load(Relaxed));
    Some(UnixTime::since_unix_epoch(now))
  }
}

/// A verifier of client certificates that counts how often it is asked.
#[derive(Debug, Default)]
struct Verifier {
  asked: AtomicUsize,
  /// For how many hours an identity holds. For ever if this is `None`.
  hours: Option<u64>,
  /// Whether it refuses everybody.
  refuses: bool,
}

impl ClientVerifier for Verifier {
  fn verify_identity<'a>(
    &self,
    identity: &ClientIdentity<'a, '_>,
  ) -> Result<VerifiedIdentity<'a>, Error> {
    self.asked.fetch_add(1, Relaxed);
    if self.refuses {
      return Err(CertificateError::ApplicationVerificationFailure.into());
    }
    let expiry = self.hours.map(|hours| {
      let end = identity.now.as_secs() + hours * 3_600;
      UnixTime::since_unix_epoch(Duration::from_secs(end))
    });
    Ok(VerifiedIdentity::assertion(
      identity.identity.clone(),
      expiry,
    ))
  }

  fn verify_tls12_signature(
    &self,
    _: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, Error> {
    Ok(HandshakeSignatureValid::assertion())
  }

  fn verify_tls13_signature(
    &self,
    _: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, Error> {
    Ok(HandshakeSignatureValid::assertion())
  }

  fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
    Arc::new([])
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    vec![
      SignatureScheme::ECDSA_NISTP256_SHA256,
      SignatureScheme::RSA_PSS_SHA256,
    ]
  }
}

/// A server that asks `verifier` who its clients are, with a store of its own.
fn asking(provider: &CryptoProvider, clock: &Clock, verifier: &Arc<Verifier>) -> ServerConfig {
  let certificate = server_config(provider.clone(), &[64])
    .unwrap()
    .cert_resolver;
  ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(clock.clone()))
    .with_client_cert_verifier(verifier.clone())
    .with_server_credential_resolver(certificate)
    .unwrap()
}

/// A client with a certificate, which remembers its sessions. Its clock stands
/// still, so it never takes one for too old, and the server alone decides.
fn remembering(provider: &CryptoProvider) -> ClientConfig {
  let mut config = client_config_with(provider.clone(), &[80]).unwrap();
  config.resumption = Resumption::in_memory_sessions(8);
  config
}

/// One connection, up to the end of its handshake: which kind that was, and whom
/// the server took the client for.
fn visit(
  server: &ServerConfig,
  client: &ClientConfig,
) -> (HandshakeKind, VerifiedIdentity<'static>) {
  let (local, _) = serving(server.clone(), client.clone());
  let outputs = local.io.as_tls().unwrap().outputs();
  let kind = outputs.handshake_kind().unwrap();
  (kind, outputs.peer_identity().unwrap().clone())
}

/// On a resumed session the verifier does not run again, and the identity is that
/// of the first handshake. Under TLS 1.3 every handshake makes new sessions with a
/// new life, so this goes on for far longer than the 24 hours of a store. Under
/// TLS 1.2 only a ticketer makes a session anew. Without one it is in the store,
/// and ends.
#[test]
fn a_resumed_session_has_the_identity_of_its_first_handshake() {
  let suites = common::suites().into_iter();
  for ((suite, provider), has_ticketer) in
    suites.flat_map(|suite| [(suite.clone(), false), (suite, true)])
  {
    let clock = Clock::new();
    let verifier = Arc::new(Verifier::default());
    let mut server = asking(&provider, &clock, &verifier);
    if has_ticketer {
      server.ticketer = Some(provider.ticketer_factory.ticketer().unwrap());
    }
    let client = remembering(&provider);
    let (kind, first) = visit(&server, &client);
    assert_eq!(kind, HandshakeKind::Full);

    let mut full = 1;
    for visits in 1..=5 {
      clock.pass(20);
      let (kind, identity) = visit(&server, &client);
      let expected = if is_tls13(suite) || has_ticketer || visits % 2 == 1 {
        HandshakeKind::Resumed
      } else {
        full += 1;
        HandshakeKind::Full
      };
      assert_eq!(kind, expected, "{suite:?} after {visits} times 20 hours");
      assert_eq!(identity, first);
    }
    assert_eq!(verifier.asked.load(Relaxed), full, "{suite:?}");
  }
}

/// The two ways out that the documentation names: no resumption, and an identity
/// that ends.
#[test]
fn a_server_can_ask_its_verifier_again() {
  for (suite, provider) in common::suites() {
    let clock = Clock::new();
    let verifier = Arc::new(Verifier::default());
    let mut server = asking(&provider, &clock, &verifier);
    server.session_storage = Arc::new(NoServerSessionStorage {});
    let client = remembering(&provider);
    for visits in 1..=3 {
      assert_eq!(visit(&server, &client).0, HandshakeKind::Full, "{suite:?}");
      assert_eq!(verifier.asked.load(Relaxed), visits);
    }

    // The session of the second visit ends with the identity, 30 hours after the
    // first one, and not 24 hours after its own handshake.
    let verifier = Arc::new(Verifier {
      hours: Some(30),
      ..Verifier::default()
    });
    let server = asking(&provider, &clock, &verifier);
    let client = remembering(&provider);
    let kinds = [
      HandshakeKind::Full,
      HandshakeKind::Resumed,
      HandshakeKind::Full,
    ];
    for kind in kinds {
      assert_eq!(visit(&server, &client).0, kind, "{suite:?}");
      clock.pass(20);
    }
  }
}

/// rustls takes up a session from every configuration that shares its ticketer
/// with this one, and checks only that the session has an identity where one is
/// demanded. So configurations with different verifiers never share a ticketer.
///
/// When this test fails, rustls has changed that, and the sentence can go from the
/// documentation of `RecordIo::server`.
#[test]
fn a_shared_ticketer_lets_in_whom_the_verifier_refuses() {
  for (suite, provider) in common::suites() {
    let clock = Clock::new();
    let strict = Arc::new(Verifier {
      refuses: true,
      ..Verifier::default()
    });
    let mut open = asking(&provider, &clock, &Arc::new(Verifier::default()));
    let mut closed = asking(&provider, &clock, &strict);

    // By itself, the strict server lets nobody in.
    let mut local = Local::server(closed.clone());
    let mut peer = Peer::client(remembering(&provider));
    let hello = peer.read(&[]).unwrap();
    local.read(&hello).unwrap();
    let flight = peer.read(&local.send()).unwrap();
    let refusal = CertificateError::ApplicationVerificationFailure;
    let error = RecordIoError::Tls(Error::InvalidCertificate(refusal));
    assert_eq!(local.read(&flight), Err(error), "{suite:?}");
    assert_eq!(strict.asked.load(Relaxed), 1);

    let ticketer = provider.ticketer_factory.ticketer().unwrap();
    open.ticketer = Some(ticketer.clone());
    closed.ticketer = Some(ticketer);
    let client = remembering(&provider);
    let (kind, first) = visit(&open, &client);
    assert_eq!(kind, HandshakeKind::Full);
    let resumed = (HandshakeKind::Resumed, first);
    assert_eq!(visit(&closed, &client), resumed, "{suite:?}");
    assert_eq!(strict.asked.load(Relaxed), 1);
  }
}
