use super::*;
use crate::testing::{for_each_provider, hex};
use configs::{Configs, NAME, PARAMETERS, only_x25519, parameters, suite, suites};
use driver::{
  CID, Driver, LEVELS, Level, assert_opens, assert_same_keys, shake, shake_with, split_message,
};
use endpoints::Endpoints;
use faulty::{Fault, counters, fail_next, faulty, is_pending};
use fulmar_tls::rustls::{
  client::{KeyShareSelection, KeyShareSelector, Resumption},
  crypto::{CipherSuite, CryptoProvider, kx::SupportedKxGroup},
  enums::ApplicationProtocol,
  error::{ApiMisuse, CertificateError, InvalidMessage, PeerIncompatible, PeerMisbehaved},
  server::ServerSessionMemoryCache,
};
use proptest::{
  collection::vec,
  prelude::{Just, any, prop_oneof},
  test_runner::{Config, TestRunner},
};
use quinn_proto::{
  ConnectionError, Event, TransportConfig,
  crypto::{ClientConfig as _, HeaderKey as _, PacketKey as _, ServerConfig as _},
};

mod configs;
mod driver;
mod endpoints;
mod faulty;
mod printed;
mod rfc9001;

for_each_provider! {
  rfc9001_a1_a2_a3
  rfc9001_a4_retry
  rfc9001_a5_chacha20
  two_levels_in_one_packet
  the_space_moves_with_the_keys
  each_call_gives_one_level
  a_handshake_cut_anywhere
  a_handshake_in_pieces
  a_message_of_64_kib_and_one_byte
  contract_s1
  the_error_of_tls_is_kept
  an_attempt_is_for_one_session
  a_client_that_is_refused
  contract_s2
  contract_s3
  contract_s4
  contract_s5
  contract_s6
  contract_s7
  nothing_comes_after_an_error
  a_server_that_rustls_refuses
  the_exporter_outlives_the_handshake
  version_1_and_no_other
  who_the_peer_is
  a_failed_seal_leaves_no_plaintext
  a_connection_survives_failed_seals
  short_packets_do_not_panic
  may_migrate_is_read
  idle_timeout_is_read
  what_only_a_server_may_send
  limits_are_passed_through
  the_reset_key_of_an_endpoint
}

fn code(code: TransportErrorCode) -> u64 {
  code.into()
}

/// The two configurations as this module takes them, with early data if they have it.
fn tls(configs: &Configs) -> (Arc<ClientTls>, Arc<ServerTls>) {
  let (client, server) = (configs.client.clone(), configs.server.clone());
  let (sends, takes) = (client.enable_early_data, server.max_early_data_size != 0);
  (
    ClientTls::new(Arc::new(client), sends).unwrap(),
    ServerTls::new(Arc::new(server), takes).unwrap(),
  )
}

fn client_of(configs: &Configs) -> Driver {
  let attempt = tls(configs).0.attempt();
  Driver::new(attempt.session(1, NAME, &parameters(PARAMETERS)).unwrap())
}

fn server_of(configs: &Configs) -> Driver {
  Driver::new(tls(configs).1.attempt().session(1, &parameters(PARAMETERS)))
}

/// Both sides of a new connection. Tickets of an earlier one with these
/// configurations are used.
fn pair(configs: &Configs) -> (Driver, Driver) {
  (client_of(configs), server_of(configs))
}

/// A server that sends `params`, whatever they are.
fn server_with(configs: &Configs, params: &[u8]) -> Driver {
  let config = Arc::new(configs.server.clone());
  let initial = Initial::new(config.check_quic().unwrap());
  let conn = Connection::new_quic(config, Version::V1, params.to_vec()).unwrap();
  Driver::new(Session::new(
    Some(Conn::Server(conn)),
    Side::Server,
    initial,
    Failure::default(),
  ))
}

/// Protects `header` and `payload`. The packet number is at `pn_offset` in the header.
fn protected(
  header_key: &dyn crypto::HeaderKey,
  packet_key: &dyn crypto::PacketKey,
  (number, pn_offset): (u64, usize),
  header: &[u8],
  payload: &[u8],
) -> Vec<u8> {
  let mut packet = [header, payload].concat();
  packet.resize(packet.len() + packet_key.tag_len(), 0);
  packet_key.encrypt(number, &mut packet, header.len());
  header_key.encrypt(pn_offset, &mut packet);
  packet
}

/// Takes the protection off, and compares the result.
fn assert_unprotects(
  header_key: &dyn crypto::HeaderKey,
  packet_key: &dyn crypto::PacketKey,
  (number, pn_offset): (u64, usize),
  (header, payload): (&[u8], &[u8]),
  mut packet: Vec<u8>,
) {
  header_key.decrypt(pn_offset, &mut packet);
  assert_eq!(packet[..header.len()], *header);
  let mut rest = BytesMut::from(&packet[header.len()..]);
  packet_key.decrypt(number, header, &mut rest).unwrap();
  assert_eq!(rest, payload);
}

fn rfc9001_a1_a2_a3(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (client, server) = tls(&configs);
  let params = parameters(PARAMETERS);
  let cid = ConnectionId::new(&hex("8394c8f03e515708"));
  let client = client.attempt().session(1, NAME, &params).unwrap();
  let client = client.initial_keys(&cid, Side::Client);

  // A server takes them from its configuration, and once more from its session.
  for server in [
    server.initial_keys(1, &cid).unwrap(),
    server
      .attempt()
      .session(1, &params)
      .initial_keys(&cid, Side::Server),
  ] {
    let header = hex(rfc9001::CLIENT_HEADER);
    let mut payload = hex(rfc9001::CLIENT_FRAMES);
    payload.resize(1_162, 0);
    let place = (2, 18);
    let (local, seal) = (&*client.header.local, &*client.packet.local);
    let packet = protected(local, seal, place, &header, &payload);
    assert_eq!(packet, hex(rfc9001::CLIENT_PACKET));
    let (remote, open) = (&*server.header.remote, &*server.packet.remote);
    assert_unprotects(remote, open, place, (&header, &payload), packet);

    let header = hex(rfc9001::SERVER_HEADER);
    let payload = hex(rfc9001::SERVER_PAYLOAD);
    let place = (1, 18);
    let (local, seal) = (&*server.header.local, &*server.packet.local);
    let packet = protected(local, seal, place, &header, &payload);
    assert_eq!(packet, hex(rfc9001::SERVER_PACKET));
    let (remote, open) = (&*client.header.remote, &*client.packet.remote);
    assert_unprotects(remote, open, place, (&header, &payload), packet);
  }
}

fn rfc9001_a4_retry(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (client, server) = tls(&configs);
  let cid = hex("8394c8f03e515708");
  let packet = hex(rfc9001::RETRY_PACKET);
  let (rest, tag) = packet.split_last_chunk::<16>().unwrap();
  assert_eq!(server.retry_tag(1, &ConnectionId::new(&cid), rest), *tag);

  let session = client
    .attempt()
    .session(1, NAME, &parameters(PARAMETERS))
    .unwrap();
  // The first octet, the version, no destination ID and a source ID of 8 octets.
  const HEADER: usize = 1 + 4 + 1 + 1 + 8;
  let is_valid = |cid: &[u8], packet: &[u8]| {
    let (header, payload) = packet.split_at(HEADER);
    session.is_valid_retry(&ConnectionId::new(cid), header, payload)
  };
  assert!(is_valid(&cid, &packet));
  for bit in 0..cid.len() * 8 {
    let mut changed = cid.clone();
    changed[bit / 8] ^= 1 << (bit % 8);
    assert!(!is_valid(&changed, &packet), "bit {bit} of the ID");
  }
  for bit in 0..packet.len() * 8 {
    let mut changed = packet.clone();
    changed[bit / 8] ^= 1 << (bit % 8);
    assert!(!is_valid(&cid, &changed), "bit {bit} of the packet");
  }
  for len in HEADER..packet.len() {
    assert!(!is_valid(&cid, &packet[..len]), "{len} octets");
  }
}

fn rfc9001_a5_chacha20(provider: &CryptoProvider) {
  let suite = suite(provider, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
  let secret = OkmBlock::new(&hex(rfc9001::SHORT_SECRET));
  let builder = quic::KeyBuilder::new(&secret, Version::V1, suite.quic, suite.inner.hkdf_provider);
  let header_key = Header(builder.header_protection_key());
  let packet_key = Packet(builder.packet_key());

  let place = (654_360_564, 1);
  let header = hex(rfc9001::SHORT_HEADER);
  let packet = protected(&header_key, &packet_key, place, &header, &[1]);
  assert_eq!(packet, hex(rfc9001::SHORT_PACKET));
  assert_unprotects(&header_key, &packet_key, place, (&header, &[1]), packet);
}

/// Sends no key share at first. So a server has to answer with a HelloRetryRequest.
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

/// Fails unless `session` has ended with `why`, and gives nothing any more.
fn assert_ended(session: &mut Session, why: TransportErrorCode) {
  for _ in 0..3 {
    let mut out = Vec::new();
    assert!(session.write_handshake(&mut out).is_none());
    assert!(out.is_empty());
    assert_eq!(session.read_handshake(&[0]).unwrap_err().code, why);
    assert_eq!(session.transport_parameters().unwrap_err().code, why);
    assert!(session.early_crypto().is_none());
  }
}

fn two_levels_in_one_packet(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let ticket = {
    let (mut client, mut server) = pair(&configs);
    let mut tickets = Vec::new();
    let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
      if level == Level::Data {
        tickets.extend_from_slice(flight);
      }
      side.packet(level, &[flight])
    };
    shake_with(&mut client, &mut server, deliver).unwrap();
    split_message(&tickets).0.to_vec()
  };
  let configs = Configs::new(provider);
  // Begins anew, and stops where the server has answered the ClientHello.
  let begin = |configs: &Configs| {
    let (mut client, mut server) = pair(configs);
    let hello = client.take(Level::Initial);
    server.packet(Level::Initial, &[&hello]).unwrap();
    let hello = server.take(Level::Initial);
    let flight = server.take(Level::Handshake);
    (client, server, hello, flight)
  };
  // The same, where the client has answered too.
  let finish = |configs: &Configs| {
    let (mut client, server, hello, flight) = begin(configs);
    client.packet(Level::Initial, &[&hello]).unwrap();
    client.packet(Level::Handshake, &[&flight]).unwrap();
    let finished = client.take(Level::Handshake);
    (server, finished)
  };
  let mut retried = Configs::new(provider);
  retried.client.kx_selector = &NoShare;
  let mut without_tickets = Configs::new(provider);
  without_tickets.server.send_tls13_tickets.default = 0;
  without_tickets.server.send_tls13_tickets.max = 0;

  // Each case reaches the end of a level: the side that reads, the level, its last
  // flight there, and what stands behind it.
  type Case<'a> = (&'a str, &'a dyn Fn() -> (Driver, Level, Vec<u8>, Vec<u8>));
  let cases: &[Case<'_>] = &[
    // It would get through without protection.
    ("EncryptedExtensions behind a ServerHello", &|| {
      let (client, _, hello, flight) = begin(&configs);
      let extensions = split_message(&flight).0.to_vec();
      (client, Level::Initial, hello, extensions)
    }),
    ("all that a server says", &|| {
      let (client, _, hello, flight) = begin(&configs);
      (client, Level::Initial, hello, flight)
    }),
    ("one octet of it", &|| {
      let (client, _, hello, flight) = begin(&configs);
      (client, Level::Initial, hello, flight[..1].to_vec())
    }),
    ("a ticket behind the server's Finished", &|| {
      let (mut client, _, hello, flight) = begin(&configs);
      client.packet(Level::Initial, &[&hello]).unwrap();
      (client, Level::Handshake, flight, ticket.clone())
    }),
    // The server's 1-RTT keys have been out for long.
    ("a ticket behind the client's Finished", &|| {
      let (server, finished) = finish(&configs);
      (server, Level::Handshake, finished, ticket.clone())
    }),
    // And here it has nothing more to say.
    ("one octet behind the client's Finished", &|| {
      let (server, finished) = finish(&without_tickets);
      (server, Level::Handshake, finished, vec![4])
    }),
    ("a ClientHello behind a ClientHello", &|| {
      let (mut client, server) = pair(&configs);
      let hello = client.take(Level::Initial);
      (server, Level::Initial, hello.clone(), hello)
    }),
    // No keys change here, but the other side has the turn.
    ("a ServerHello behind a HelloRetryRequest", &|| {
      let (client, _, request, _) = begin(&retried);
      let (_, _, hello, _) = begin(&configs);
      (client, Level::Initial, request, hello)
    }),
    (
      "a ClientHello behind one that gets a HelloRetryRequest",
      &|| {
        let (mut client, server) = pair(&retried);
        let hello = client.take(Level::Initial);
        (server, Level::Initial, hello.clone(), hello)
      },
    ),
  ];
  for (name, reach) in cases {
    for is_one_piece in [false, true] {
      let (mut side, level, flight, behind) = reach();
      let result = if is_one_piece {
        side.packet(level, &[&[flight, behind].concat()])
      } else {
        side.packet(level, &[&flight, &behind])
      };
      let violation = TransportErrorCode::PROTOCOL_VIOLATION;
      let context = format!("{name}, {is_one_piece}");
      assert_eq!(result, Err(violation.into()), "{context}");
      // It is this module that refuses. rustls does it too, and has not been asked.
      assert_eq!(side.session.failure.take(), None, "{context}");
      // The handshake data is there if that was said, and not if the error came instead.
      let is_there = side.session.handshake_data().is_some();
      assert_eq!(is_there, side.ready == 1, "{context}");
      assert_ended(&mut side.session, violation);
    }
  }

  // The handshake is over and nothing waits to be written. Today rustls leaves an empty
  // message there when it sends no tickets.
  let (mut server, finished) = finish(&without_tickets);
  server.session.read_handshake(&finished).unwrap();
  server.session.events.clear();
  let error = server.session.read_handshake(&[4]).unwrap_err();
  assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);

  // What an honest peer does: a ServerHello alone, also in several frames of a packet,
  // and every other flight likewise.
  for cut in [1, 4, 40] {
    let (mut client, mut server) = pair(&configs);
    let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
      let (one, rest) = flight.split_at(cut.min(flight.len() - 1));
      let (two, three) = rest.split_at(rest.len() / 2);
      side.packet(level, &[one, two, three])
    };
    shake_with(&mut client, &mut server, deliver).unwrap();
    assert_same_keys(&mut client, &mut server);
  }
  // A ClientHello in two packets.
  let (mut client, mut server) = pair(&configs);
  let hello = client.take(Level::Initial);
  let (one, two) = hello.split_at(100);
  server.packet(Level::Initial, &[one]).unwrap();
  assert!(server.take(Level::Initial).is_empty());
  server.packet(Level::Initial, &[two]).unwrap();
  shake(&mut client, &mut server).unwrap();
  assert_same_keys(&mut client, &mut server);
  // A HelloRetryRequest, and with it a second hello of each side at the first level.
  let mut configs = Configs::new(provider);
  configs.client.kx_selector = &NoShare;
  let (mut client, mut server) = pair(&configs);
  let mut initials = 0;
  let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
    initials += usize::from(level == Level::Initial);
    side.packet(level, &[flight])
  };
  shake_with(&mut client, &mut server, deliver).unwrap();
  assert_eq!(initials, 4);
  assert_same_keys(&mut client, &mut server);
}

/// What rustls is told is the level at which quinn-proto is, and never one ahead.
fn the_space_moves_with_the_keys(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (mut client, mut server) = pair(&configs);
  let mut out = Vec::new();

  let hello = client.take(Level::Initial);
  let session = &mut server.session;
  assert!(session.read_handshake(&hello).unwrap());
  assert_eq!(session.space, Space::Initial);
  assert!(session.write_handshake(&mut out).is_some());
  assert_eq!(session.space, Space::Handshake);
  let hello = core::mem::take(&mut out);
  // The 1-RTT keys of a server come long before the client's last word.
  assert!(session.write_handshake(&mut out).is_some());
  assert_eq!(session.space, Space::Handshake);
  let flight = core::mem::take(&mut out);

  let session = &mut client.session;
  assert!(!session.read_handshake(&hello).unwrap());
  assert_eq!(session.space, Space::Initial);
  assert!(session.write_handshake(&mut out).is_some());
  assert_eq!(session.space, Space::Handshake);
  assert!(out.is_empty());
  assert!(session.read_handshake(&flight).unwrap());
  assert_eq!(session.space, Space::Handshake);
  assert!(session.write_handshake(&mut out).is_some());
  assert_eq!(session.space, Space::ApplicationData);
  let finished = core::mem::take(&mut out);

  let session = &mut server.session;
  assert!(!session.read_handshake(&finished).unwrap());
  assert_eq!(session.space, Space::Handshake);
  assert!(session.write_handshake(&mut out).is_none());
  assert_eq!(session.space, Space::ApplicationData);
  assert!(!out.is_empty(), "the tickets");
}

/// The octets in front of a key change come with the keys, and what is behind it in the
/// next call.
fn each_call_gives_one_level(provider: &CryptoProvider) {
  /// The types of the messages in `flight`.
  fn types(mut flight: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while !flight.is_empty() {
      types.push(flight[0]);
      flight = split_message(flight).1;
    }
    types
  }

  fn calls(session: &mut Session) -> Vec<(Vec<u8>, bool)> {
    let call = || {
      let mut out = Vec::new();
      let keys = session.write_handshake(&mut out).is_some();
      (keys || !out.is_empty()).then(|| (types(&out), keys))
    };
    core::iter::from_fn(call).collect()
  }

  // The types of RFC 8446 section 4.
  const CLIENT_HELLO: u8 = 1;
  const SERVER_HELLO: u8 = 2;
  const NEW_SESSION_TICKET: u8 = 4;
  const ENCRYPTED_EXTENSIONS: u8 = 8;
  const CERTIFICATE: u8 = 11;
  const CERTIFICATE_VERIFY: u8 = 15;
  const FINISHED: u8 = 20;

  let configs = Configs::new(provider);
  let (client, server) = tls(&configs);
  let params = parameters(PARAMETERS);
  let mut client = client.attempt().session(1, NAME, &params).unwrap();
  let mut server = server.attempt().session(1, &params);

  let mut hello = Vec::new();
  assert!(client.write_handshake(&mut hello).is_none());
  assert_eq!(types(&hello), [CLIENT_HELLO]);
  assert!(calls(&mut client).is_empty());
  assert!(calls(&mut server).is_empty());

  server.read_handshake(&hello).unwrap();
  let mut flights = [Vec::new(), Vec::new()];
  for flight in &mut flights {
    assert!(server.write_handshake(flight).is_some());
  }
  let [hello, flight] = &flights;
  assert_eq!(types(hello), [SERVER_HELLO]);
  assert_eq!(
    types(flight),
    [
      ENCRYPTED_EXTENSIONS,
      CERTIFICATE,
      CERTIFICATE_VERIFY,
      FINISHED
    ]
  );
  assert!(calls(&mut server).is_empty());

  client.read_handshake(hello).unwrap();
  assert_eq!(calls(&mut client), [(Vec::new(), true)]);
  client.read_handshake(flight).unwrap();
  let mut finished = Vec::new();
  assert!(client.write_handshake(&mut finished).is_some());
  assert_eq!(types(&finished), [FINISHED]);
  assert!(calls(&mut client).is_empty());

  server.read_handshake(&finished).unwrap();
  assert_eq!(
    calls(&mut server),
    [(vec![NEW_SESSION_TICKET, NEW_SESSION_TICKET], false)]
  );
}

/// Every place where one of the flights can be cut into two packets.
fn a_handshake_cut_anywhere(provider: &CryptoProvider) {
  let mut configs = Configs::new(&only_x25519(provider));
  // Each handshake is a full one.
  configs.client.resumption = Resumption::disabled();
  let expected = {
    let (mut client, mut server) = pair(&configs);
    shake(&mut client, &mut server).unwrap();
    assert_same_keys(&mut client, &mut server);
    outcome(&client, &server)
  };

  // Of each side and at each level there is one flight.
  for (side, level) in [Side::Client, Side::Server]
    .into_iter()
    .flat_map(|side| LEVELS.map(|level| (side, level)))
  {
    let mut cut = 1;
    loop {
      let (mut client, mut server) = pair(&configs);
      let mut len = 0;
      let deliver = &mut |to: &mut Driver, at: Level, flight: &[u8]| {
        // `side` has sent what the other one receives.
        if to.session.side == side || at != level {
          return to.packet(at, &[flight]);
        }
        len = flight.len();
        // A signature is not always of the same length.
        let (one, two) = flight.split_at(cut.min(len - 1));
        to.packet(at, &[one]).and_then(|()| to.packet(at, &[two]))
      };
      shake_with(&mut client, &mut server, deliver).unwrap();
      assert_eq!(
        outcome(&client, &server),
        expected,
        "{side:?} {level:?} {cut}"
      );
      assert_same_keys(&mut client, &mut server);
      cut += 1;
      if cut >= len {
        break;
      }
    }
  }
}

/// What both sides say about a handshake that is over.
fn outcome(client: &Driver, server: &Driver) -> String {
  let side = |driver: &Driver| {
    let session = &driver.session;
    assert!(driver.established);
    assert_eq!(driver.ready, 1);
    assert_eq!(session.input.len(), 0);
    assert_eq!(session.events.len(), 0);
    let data = driver.data();
    (
      data.alpn().map(<[u8]>::to_vec),
      data.server_name().map(str::to_owned),
      data.suite(),
      data.is_resumed(),
      data.may_migrate(),
    )
  };
  format!("{:?} {:?}", side(client), side(server))
}

/// Pieces of 1 octet to 16 KiB, some of them in one packet, over flights that are longer
/// than such a piece.
fn a_handshake_in_pieces(provider: &CryptoProvider) {
  let names: Vec<String> = (0..1_200).map(|n| format!("host-{n:05}.example")).collect();
  let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
  names.push(NAME);
  let mut configs = Configs::with_names(provider, &names);
  configs.client.resumption = Resumption::disabled();
  let expected = {
    let (mut client, mut server) = pair(&configs);
    let mut longest = 0;
    let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
      longest = longest.max(flight.len());
      side.packet(level, &[flight])
    };
    shake_with(&mut client, &mut server, deliver).unwrap();
    assert!((20_000..60_000).contains(&longest), "{longest}");
    outcome(&client, &server)
  };

  let size = prop_oneof![Just(1_usize), 1..100_usize, 1..=16_384_usize];
  // The size of a piece, and whether a packet ends with it.
  let pieces = vec((size, any::<bool>()), 1..40);
  let mut runner = TestRunner::new(Config::with_cases(48));
  runner
    .run(&pieces, |pieces| {
      let mut pieces = pieces.iter().copied().cycle();
      let (mut client, mut server) = pair(&configs);
      let deliver =
        &mut |side: &mut Driver, level: Level, mut flight: &[u8]| -> Result<(), TransportError> {
          let mut frames = Vec::new();
          while !flight.is_empty() {
            let (size, ends) = pieces.next().unwrap();
            let (frame, rest) = flight.split_at(size.min(flight.len()));
            frames.push(frame);
            flight = rest;
            if ends || flight.is_empty() {
              side.packet(level, &frames)?;
              assert!(side.session.input.len() <= MAX_INPUT);
              frames.clear();
            }
          }
          Ok(())
        };
      shake_with(&mut client, &mut server, deliver).unwrap();
      assert_eq!(outcome(&client, &server), expected);
      assert_same_keys(&mut client, &mut server);
      Ok(())
    })
    .unwrap();
}

fn a_message_of_64_kib_and_one_byte(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  // The header of a Certificate message, and of a ClientHello. rustls takes no body of
  // 64 KiB or more, and says so as soon as it knows the length.
  let error = rustls::Error::from(InvalidMessage::HandshakePayloadTooLarge);
  let too_large = error_code(&error);
  assert_eq!(code(too_large), 0x0132, "decode_error");
  for len in [0x01_0000_u32, 0x01_0001, 0xff_ffff] {
    let [_, a, b, c] = len.to_be_bytes();
    let mut server = server_of(&configs);
    let error = server.packet(Level::Initial, &[&[1, a, b, c]]).unwrap_err();
    assert_eq!(error.code, too_large);
    assert_ended(&mut server.session, too_large);

    let (mut client, mut server) = pair(&configs);
    let hello = client.take(Level::Initial);
    server.packet(Level::Initial, &[&hello]).unwrap();
    let hello = server.take(Level::Initial);
    client.packet(Level::Initial, &[&hello]).unwrap();
    let error = client
      .packet(Level::Handshake, &[&[11, a, b, c]])
      .unwrap_err();
    assert_eq!(error.code, too_large);
    assert_ended(&mut client.session, too_large);
  }
  // One octet less waits for its end. Then rustls finds no ClientHello in it.
  let mut server = server_of(&configs);
  let message = [&[1, 0, 0xff, 0xff][..], &[0; 0xffff]].concat();
  let (front, last) = message.split_at(message.len() - 1);
  let mut len = 0;
  for piece in front.chunks(16_384) {
    server.packet(Level::Initial, &[piece]).unwrap();
    len += piece.len();
    assert_eq!(server.session.input.len(), len);
  }
  assert!(len < MAX_INPUT);
  let error = server.packet(Level::Initial, &[last]).unwrap_err();
  assert_eq!(code(error.code) & 0xff00, 0x0100, "an alert");
  assert_ended(&mut server.session, error.code);

  // A flight that is longer than the limit, and never cut where a message ends.
  let ticket = ticket_of(10_000);
  let (mut client, mut server) = pair(&configs);
  shake(&mut client, &mut server).unwrap();
  for piece in ticket.repeat(30).chunks(16_384) {
    client.packet(Level::Data, &[piece]).unwrap();
    assert!(client.session.input.len() < ticket.len());
  }
  assert_eq!(client.session.input.len(), 0);

  // The limit, should a later rustls keep what it has read.
  let exceeded = TransportErrorCode::CRYPTO_BUFFER_EXCEEDED;
  client.session.input = Input(vec![4; MAX_INPUT]);
  let error = client.packet(Level::Data, &[&[4]]).unwrap_err();
  assert_eq!(error.code, exceeded);
  assert_ended(&mut client.session, exceeded);
}

/// The ends of the messages in a stream, wherever it is cut.
#[test]
fn the_end_of_each_message_is_found() {
  let bodies = vec(
    prop_oneof![Just(0_usize), 1..5_usize, 250..600_usize],
    1..12,
  );
  let cuts = vec(1..700_usize, 1..30);
  let mut runner = TestRunner::new(Config::with_cases(500));
  runner
    .run(&(bodies, cuts), |(bodies, cuts)| {
      let mut stream = Vec::new();
      let mut ends = Vec::new();
      for len in bodies {
        let [_, a, b, c] = (len as u32).to_be_bytes();
        stream.extend_from_slice(&[len as u8, a, b, c]);
        stream.resize(stream.len() + len, 0xff);
        ends.push(stream.len());
      }

      let mut framing = Framing::default();
      let mut rest = stream.as_slice();
      let mut at = 0;
      for cut in cuts.iter().cycle() {
        if rest.is_empty() {
          break;
        }
        let mut octets = rest.split_off(..(*cut).min(rest.len())).unwrap();
        while !octets.is_empty() {
          let (piece, behind) = framing.split(octets);
          assert!(!piece.is_empty());
          at += piece.len();
          // It goes up to the end of a message, or to that of the octets.
          assert!(
            ends
              .iter()
              .all(|end| *end <= at - piece.len() || *end >= at)
          );
          assert!(behind.is_empty() || ends.contains(&at));
          octets = behind;
        }
      }
      assert_eq!(at, stream.len());
      assert_eq!((framing.known, framing.left), (0, 0));
      Ok(())
    })
    .unwrap();
}

/// A NewSessionTicket message with a ticket of `len` octets (RFC 8446 section 4.6.1).
fn ticket_of(len: u16) -> Vec<u8> {
  let mut body = Vec::new();
  body.extend_from_slice(&3_600_u32.to_be_bytes()); // ticket_lifetime
  body.extend_from_slice(&[1, 2, 3, 4]); // ticket_age_add
  body.extend_from_slice(&[1, 0]); // ticket_nonce
  body.extend_from_slice(&len.to_be_bytes());
  body.resize(body.len() + usize::from(len), 7);
  body.extend_from_slice(&[0, 0]); // extensions
  let mut message = (body.len() as u32).to_be_bytes();
  message[0] = 4;
  [&message[..], &body].concat()
}

/// A client's error at the start has a place where the engine finds it.
fn contract_s1(provider: &CryptoProvider) {
  let params = parameters(PARAMETERS);
  let mut configs = Configs::new(provider);
  // `check_quic` does not look at this one.
  configs.client.max_fragment_size = Some(1);
  let (client, _) = tls(&configs);

  let attempt = client.attempt();
  assert!(attempt.take_failure().is_none());
  let result = attempt.clone().start_session(1, NAME, &params);
  assert_eq!(result.err(), Some(ConnectError::EndpointStopping));
  let failure = attempt.take_failure();
  assert_eq!(failure, Some(rustls::Error::BadMaxFragmentSize));
  assert!(attempt.take_failure().is_none());

  // The same through quinn-proto. Another attempt has nothing of it.
  let (one, other) = (client.attempt(), client.attempt());
  let mut endpoints = Endpoints::new(&configs, |_| ());
  let result = endpoints.connect(one.clone(), NAME);
  assert_eq!(result, Err(ConnectError::EndpointStopping));
  assert!(one.take_failure().is_some());
  assert!(other.take_failure().is_none());

  // What quinn-proto has an error of its own for is no failure of TLS.
  let attempt = tls(&Configs::new(provider)).0.attempt();
  for name in ["", "no name", "a..b"] {
    let result = attempt.clone().start_session(1, name, &params);
    let expected = ConnectError::InvalidServerName(name.into());
    assert_eq!(result.err(), Some(expected));
    assert!(attempt.take_failure().is_none());
  }
}

/// Whoever has begun a connection hears from TLS why it has ended, on both sides.
fn the_error_of_tls_is_kept(provider: &CryptoProvider) {
  type Failure = Option<rustls::Error>;
  type Ends = (Result<(), (Side, u64)>, [Failure; 2]);
  let play = |client: &Configs, server: &Configs| -> Ends {
    let params = parameters(PARAMETERS);
    let (one, two) = (tls(client).0.attempt(), tls(server).1.attempt());
    let mut client = Driver::new(one.session(1, NAME, &params).unwrap());
    let mut server = Driver::new(two.session(1, &params));
    let end = shake(&mut client, &mut server);
    let failures = [one.take_failure(), two.take_failure()];
    // Once.
    assert_eq!([one.take_failure(), two.take_failure()], [None, None]);
    (
      end.map_err(|(side, error)| (side, code(error.code))),
      failures,
    )
  };
  let certificate = rustls::Error::InvalidCertificate;
  let unknown = || Some(certificate(CertificateError::UnknownIssuer));

  let configs = Configs::new(provider);
  assert_eq!(play(&configs, &configs), (Ok(()), [None, None]));
  // The client trusts somebody else.
  let ends = play(&Configs::new(provider), &configs);
  assert_eq!(ends, (Err((Side::Client, 0x0130)), [unknown(), None]));
  // The server does.
  let refused = Configs::with_unknown_client(provider);
  let ends = play(&refused, &refused);
  assert_eq!(ends, (Err((Side::Server, 0x0130)), [None, unknown()]));
  // No protocol that both know.
  let mut other = configs.clone();
  other.server.alpn_protocols = vec![ApplicationProtocol::Http2];
  let no_protocol = Some(rustls::Error::NoApplicationProtocol);
  let ends = play(&configs, &other);
  assert_eq!(
    ends,
    (Err((Side::Server, 0x0178)), [None, no_protocol.clone()])
  );

  // Through quinn-proto, whose errors have only the number. With a short ClientHello the
  // server's session is gone at once, and with a long one it lives on for a while.
  let mut endpoints = Endpoints::new(&other, |_| ());
  let attempt = tls(&other).0.attempt();
  endpoints.connect(attempt.clone(), NAME).unwrap();
  endpoints.drive();
  assert!(!endpoints.client.is_connected() && !endpoints.server.is_connected());
  assert_eq!(endpoints.server.take_failure(), no_protocol);
  assert_eq!(attempt.take_failure(), None);
}

/// The error of one connection must not be read as that of another.
fn an_attempt_is_for_one_session(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (client, server) = tls(&configs);
  let params = parameters(PARAMETERS);
  let (one, two) = (client.attempt(), server.attempt());
  // There is no session for such a name.
  assert!(one.session(1, "no name", &params).is_err());
  let mut client = Driver::new(one.session(1, NAME, &params).unwrap());
  let mut server = Driver::new(two.session(1, &params));

  let second = one.session(1, NAME, &params).err();
  assert_eq!(second, Some(ConnectError::EndpointStopping));
  let mut second = two.session(1, &params);
  assert_ended(&mut second, TransportErrorCode::INTERNAL_ERROR);
  // The first ones go on, and nothing was left in their name.
  shake(&mut client, &mut server).unwrap();
  assert_same_keys(&mut client, &mut server);
  assert_eq!([one.take_failure(), two.take_failure()], [None, None]);
}

/// In TLS 1.3 a client is done before the server has looked at its certificate.
fn a_client_that_is_refused(provider: &CryptoProvider) {
  let (mut client, mut server) = pair(&Configs::with_unknown_client(provider));
  let (side, error) = shake(&mut client, &mut server).unwrap_err();
  assert_eq!(
    (side, code(error.code)),
    (Side::Server, 0x0130),
    "unknown_ca"
  );

  let session = &mut server.session;
  assert!(!server.established && session.is_handshaking());
  assert!(session.peer_identity().is_none());
  assert!(
    session
      .export_keying_material(&mut [0; 8], b"", b"")
      .is_err()
  );
  assert_ended(session, error.code);
  // No tickets, with which it would get in without a certificate.
  assert!(server.take(Level::Data).is_empty());
  assert!(client.established);
}

/// The keys of the next update are there in the moment in which the 1-RTT keys are, and
/// not before.
fn contract_s2(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (mut client, mut server) = pair(&configs);
  assert!(client.session.next_1rtt_keys().is_none());
  assert!(server.session.next_1rtt_keys().is_none());

  let hello = client.take(Level::Initial);
  server.session.read_handshake(&hello).unwrap();
  // rustls has all keys now, and quinn-proto none.
  assert!(server.session.next_1rtt_keys().is_none());
  let mut out = Vec::new();
  assert!(server.session.write_handshake(&mut out).is_some());
  assert!(server.session.next_1rtt_keys().is_none());
  assert!(server.session.write_handshake(&mut out).is_some());
  assert!(server.session.next_1rtt_keys().is_some());

  // The driver asks in that moment, as quinn-proto does, and panics without an answer.
  let (mut client, mut server) = pair(&configs);
  shake(&mut client, &mut server).unwrap();
  assert_same_keys(&mut client, &mut server);
  for number in 10..40 {
    client.update_keys();
    server.update_keys();
    let (one, other) = (client.keys[2].as_ref(), server.keys[2].as_ref());
    assert_opens(one.unwrap(), other.unwrap(), number);
    assert_opens(other.unwrap(), one.unwrap(), number);
  }
}

/// A client always knows whether its early data was taken.
fn contract_s3(provider: &CryptoProvider) {
  /// The handshake behind one that has left tickets. The early data is `accepted`, or
  /// there is none.
  fn second(configs: &Configs, change: impl FnOnce(&mut Configs), accepted: Option<bool>) {
    let (mut client, mut server) = pair(configs);
    // Without a ticket.
    assert_eq!(client.session.early_data_accepted(), Some(false));
    assert!(client.early.is_none());
    shake(&mut client, &mut server).unwrap();
    assert_eq!(client.session.early_data_accepted(), Some(false));

    let mut configs = configs.clone();
    change(&mut configs);
    let (mut client, mut server) = pair(&configs);
    assert_eq!(client.early.is_some(), accepted.is_some());
    assert_eq!(client.session.early_data_accepted(), Some(false));
    assert_eq!(server.session.early_data_accepted(), None);
    shake(&mut client, &mut server).unwrap();
    assert_eq!(client.accepted, accepted);
    let answer = client.session.early_data_accepted();
    assert_eq!(answer, Some(accepted == Some(true)));
    // The keys for it are not given again.
    assert!(client.session.early_crypto().is_none());
    assert!(server.session.early_crypto().is_none());
    assert_eq!(server.session.early_data_accepted(), None);
    assert_eq!(server.early.is_some(), accepted == Some(true));
    assert_same_keys(&mut client, &mut server);

    if let (Some((header, packet)), Some((unmask, open))) = (&client.early, &server.early) {
      let (header, packet) = (&**header, &**packet);
      let head = [0xd3, 0, 0, 0, 1, 0, 0, 0x40, 0x20, 0, 0, 0, 5];
      let place = (5, 9);
      let sealed = protected(header, packet, place, &head, b"early data");
      assert_unprotects(&**unmask, &**open, place, (&head, b"early data"), sealed);
    }
  }

  let configs = || Configs::with_early_data(provider);
  second(&configs(), |_| (), Some(true));
  // The server resumes the session, and takes no early data any more.
  second(
    &configs(),
    |configs| configs.server.max_early_data_size = 0,
    Some(false),
  );
  // It has forgotten the session.
  second(
    &configs(),
    |configs| configs.server.session_storage = ServerSessionMemoryCache::new(10),
    Some(false),
  );
  // It wants another key share.
  second(
    &configs(),
    |configs| configs.client.kx_selector = &NoShare,
    Some(false),
  );
  // The client wants none, or has no ticket.
  second(
    &configs(),
    |configs| configs.client.enable_early_data = false,
    None,
  );
  second(
    &configs(),
    |configs| configs.client.resumption = Resumption::disabled(),
    None,
  );
}

/// A client with keys for early data has the server's transport parameters too.
fn contract_s4(provider: &CryptoProvider) {
  let configs = Configs::with_early_data(provider);
  let (mut client, mut server) = pair(&configs);
  assert!(client.early.is_none());
  assert!(client.session.transport_parameters().unwrap().is_none());
  shake(&mut client, &mut server).unwrap();

  let session = client_of(&configs).session;
  assert!(session.early_crypto().is_some());
  let params = session.transport_parameters().unwrap().unwrap();
  assert_eq!(params, parameters(PARAMETERS));

  // But for `grease_quic_bit`, which counts when the server itself has said it.
  const GREASE: &[u8] = &[0x6a, 0xb2, 0x00];
  let configs = Configs::with_early_data(provider);
  let said = [PARAMETERS, GREASE].concat();
  let mut client = client_of(&configs);
  shake(&mut client, &mut server_with(&configs, &said)).unwrap();
  let params = client.session.transport_parameters().unwrap().unwrap();
  assert_eq!(params, parameters(&said));
  assert_ne!(params, parameters(PARAMETERS));
  let params = client_of(&configs).session.transport_parameters();
  assert_eq!(params.unwrap().unwrap(), parameters(PARAMETERS));

  // First, last, alone and twice, and one that has a value and so cannot be read.
  let bad = &[0x6a, 0xb2, 0x01, 0x00][..];
  for (parts, kept) in [
    (&[GREASE, PARAMETERS][..], PARAMETERS),
    (&[PARAMETERS, GREASE], PARAMETERS),
    (&[GREASE, GREASE], &[]),
    (&[], &[]),
    (&[bad], bad),
    (&[GREASE, &PARAMETERS[..4]], &PARAMETERS[..4]),
  ] {
    assert_eq!(without_greasing(&parts.concat()), kept, "{parts:x?}");
  }

  // A ticket from a server whose parameters cannot be read gives no early data.
  let configs = Configs::with_early_data(provider);
  let mut server = server_with(&configs, &[0x04, 0x04, 0x80]);
  let mut client = client_of(&configs);
  let bad = TransportErrorCode::TRANSPORT_PARAMETER_ERROR;
  let (side, error) = shake(&mut client, &mut server).unwrap_err();
  assert_eq!((side, error.code), (Side::Client, bad));
  let finished = client.take(Level::Handshake);
  server.packet(Level::Handshake, &[&finished]).unwrap();
  let tickets = server.take(Level::Data);
  client.session.read_handshake(&tickets).unwrap();

  let session = client_of(&configs).session;
  assert!(session.conn.as_ref().unwrap().early_keys().is_some());
  assert!(session.early_crypto().is_none());
  assert_eq!(session.transport_parameters().unwrap_err().code, bad);
}

/// No keys a third time, and the event for the handshake data once.
fn contract_s5(provider: &CryptoProvider) {
  let _counters = counters();
  let mut retried = Configs::new(provider);
  retried.client.kx_selector = &NoShare;
  let mut nameless = Configs::new(provider);
  nameless.client.enable_sni = false;
  let mut without_alpn = Configs::new(provider);
  without_alpn.client.alpn_protocols.clear();
  without_alpn.server.alpn_protocols.clear();
  let mut without_both = without_alpn.clone();
  without_both.client.enable_sni = false;

  for configs in &[
    Configs::new(provider),
    Configs::with_client_auth(provider),
    Configs::with_early_data(provider),
    retried,
    nameless,
    without_alpn,
    without_both,
  ] {
    // The first one leaves a ticket for the second.
    for resumed in [false, true] {
      let (mut client, mut server) = pair(configs);
      for side in [&client, &server] {
        assert!(side.session.handshake_data().is_none());
      }
      let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
        let result = side.packet(level, &[flight]);
        // Whatever it says once stays so.
        let is_there = side.session.handshake_data().is_some();
        assert_eq!(is_there, side.ready == 1);
        if is_there {
          let data = side.data();
          let alpn = configs.server.alpn_protocols.first();
          assert_eq!(data.alpn(), alpn.map(AsRef::as_ref));
          assert_eq!(data.is_resumed(), resumed);
          assert!(data.may_migrate());
          assert_ne!(data.suite(), 0);
          let is_named = side.session.side.is_server() && configs.client.enable_sni;
          assert_eq!(data.server_name(), is_named.then_some(NAME));
        }
        result
      };
      shake_with(&mut client, &mut server, deliver).unwrap();
      assert_eq!((client.ready, server.ready), (1, 1));

      // Asked again and again after the end.
      for side in [&mut client, &mut server] {
        for _ in 0..5 {
          side.write_crypto();
          assert!(LEVELS.iter().all(|level| side.take(*level).is_empty()));
        }
      }
    }
  }

  // rustls does not do this. A server's answer: a ServerHello, the keys of the handshake,
  // the rest of its flight, and the 1-RTT keys.
  let configs = Configs::new(provider);
  let internal = TransportErrorCode::INTERNAL_ERROR;
  let answered = || {
    let (mut client, mut server) = pair(&configs);
    let hello = client.take(Level::Initial);
    server.session.read_handshake(&hello).unwrap();
    assert_eq!(server.session.events.len(), 4);
    let QuicEvent::Message(hello) = &server.session.events[0] else {
      panic!("{:?}", server.session.events)
    };
    (hello.clone(), server)
  };

  // Keys for a third time, in a connection that is open.
  let (mut client, mut server) = pair(&configs);
  shake(&mut client, &mut server).unwrap();
  let before = dropped_keys();
  let (hello, mut other) = answered();
  client.session.events.append(&mut other.session.events);
  let mut out = Vec::new();
  assert!(client.session.write_handshake(&mut out).is_none());
  // What stands in front of them goes out, and nothing behind them.
  assert_eq!(out, hello);
  assert_eq!(dropped_keys(), before + 1);
  assert_ended(&mut client.session, internal);
  // The keys that it has go on.
  assert_same_keys(&mut client, &mut server);

  // The 1-RTT keys first. The flight behind them must not go out without protection.
  let (hello, mut server) = answered();
  server.session.events.swap(1, 3);
  out.clear();
  assert!(server.session.write_handshake(&mut out).is_none());
  assert_eq!(out, hello);
  assert_eq!(dropped_keys(), before + 2);
  assert_eq!(server.session.space, Space::Initial);
  assert!(server.session.next_1rtt_keys().is_none());
  assert_ended(&mut server.session, internal);
}

/// Octets that rustls has not used stay in front of the next ones.
fn contract_s6(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (mut client, mut server) = pair(&configs);
  let hello = client.take(Level::Initial);
  let (last, front) = hello.split_last().unwrap();
  for (n, octet) in front.iter().enumerate() {
    server.packet(Level::Initial, &[&[*octet]]).unwrap();
    assert_eq!(server.session.input.0, hello[..=n]);
    assert!(server.take(Level::Initial).is_empty());
  }
  server.packet(Level::Initial, &[&[*last]]).unwrap();
  assert_eq!(server.session.input.len(), 0);

  // The first message is whole and the second one is not.
  let hello = server.take(Level::Initial);
  client.packet(Level::Initial, &[&hello]).unwrap();
  let flight = server.take(Level::Handshake);
  let (first, rest) = split_message(&flight);
  let (front, end) = flight.split_at(first.len() + rest.len() / 2);
  client.packet(Level::Handshake, &[front]).unwrap();
  assert_eq!(client.session.input.0, front[first.len()..]);
  client.packet(Level::Handshake, &[end]).unwrap();
  assert_eq!(client.session.input.len(), 0);
  shake(&mut client, &mut server).unwrap();
  assert_same_keys(&mut client, &mut server);
}

/// quinn-proto reads as frames whatever `decrypt` leaves.
fn contract_s7(provider: &CryptoProvider) {
  for suite in suites(provider) {
    let secret = OkmBlock::new(&[9; 32]);
    let builder =
      quic::KeyBuilder::new(&secret, Version::V1, suite.quic, suite.inner.hkdf_provider);
    let key = Packet(builder.packet_key());
    for len in [0, 1, 15, 16, 17, 1_200] {
      let plaintext = vec![0x5a; len];
      let mut packet = [&b"header"[..], &plaintext, &[0; 16]].concat();
      key.encrypt(77, &mut packet, 6);
      let (header, rest) = packet.split_at(6);
      assert_eq!(header, b"header");
      assert_eq!(rest.len(), len + 16);
      let mut payload = BytesMut::from(rest);
      key.decrypt(77, header, &mut payload).unwrap();
      assert_eq!(payload, plaintext);

      // Another number, another header, another payload, and one that is cut.
      let refused = |number: u64, header: &[u8], payload: &[u8]| {
        let mut payload = BytesMut::from(payload);
        assert!(key.decrypt(number, header, &mut payload).is_err());
      };
      refused(78, header, rest);
      refused(77, b"Header", rest);
      let mut changed = rest.to_vec();
      changed[len] ^= 1;
      refused(77, header, &changed);
      refused(77, header, &rest[..len + 15]);
      refused(77, header, &[]);
    }
  }
}

/// Not what rustls has emitted before it failed either.
fn nothing_comes_after_an_error(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  // The last octet of the server's Finished message is wrong.
  let (mut client, mut server) = pair(&configs);
  let hello = client.take(Level::Initial);
  server.packet(Level::Initial, &[&hello]).unwrap();
  let hello = server.take(Level::Initial);
  client.packet(Level::Initial, &[&hello]).unwrap();
  let mut flight = server.take(Level::Handshake);
  *flight.last_mut().unwrap() ^= 1;
  let error = client.packet(Level::Handshake, &[&flight]).unwrap_err();
  let wrong = error_code(&PeerMisbehaved::IncorrectFinished.into());
  assert_eq!(error, TransportError::from(wrong));
  assert_ended(&mut client.session, wrong);
  assert!(client.session.next_1rtt_keys().is_none());
  assert!(client.session.is_handshaking());
  assert!(client.session.peer_identity().is_none());
  assert!(client.keys[2].is_none());

  // Keys that wait when the session fails do not come out any more.
  let (mut client, mut server) = pair(&configs);
  let hello = client.take(Level::Initial);
  server.session.read_handshake(&hello).unwrap();
  assert!(!server.session.events.is_empty());
  let violation = TransportErrorCode::PROTOCOL_VIOLATION;
  let error = server.session.read_handshake(&hello).unwrap_err();
  assert_eq!(error.code, violation);
  assert!(server.session.events.is_empty());
  assert_ended(&mut server.session, violation);
  assert!(server.session.next_1rtt_keys().is_none());

  // A connection that was open updates its keys while it closes. quinn-proto panics if
  // it cannot.
  let (mut client, mut server) = pair(&configs);
  shake(&mut client, &mut server).unwrap();
  // RFC 9001 section 6 has this code for a KeyUpdate message.
  let update = &[24, 0, 0, 1, 0];
  let error = client.packet(Level::Data, &[update]).unwrap_err();
  assert_eq!(code(error.code), 0x010a);
  assert_ended(&mut client.session, error.code);
  assert_same_keys(&mut client, &mut server);
  assert!(!client.session.is_handshaking());
  assert!(client.session.peer_identity().is_some());
}

/// `start_session` cannot fail on a server.
fn a_server_that_rustls_refuses(provider: &CryptoProvider) {
  let refusal = |change: &dyn Fn(&mut Configs)| {
    let mut configs = Configs::new(provider);
    change(&mut configs);
    let client = ClientTls::new(Arc::new(configs.client), false).err();
    let server = ServerTls::new(Arc::new(configs.server), true).err();
    (client, server)
  };
  let misuse = |why: ApiMisuse| Some(rustls::Error::from(why));
  assert_eq!(refusal(&|_| ()), (None, None));
  // rustls takes no such number for QUIC. It is not the configuration that decides about it.
  assert_eq!(
    refusal(&|configs| configs.server.max_early_data_size = 1_000),
    (None, None)
  );
  // Without the suite for Initial packets, and without TLS 1.3.
  let mut poor = provider.clone();
  let first = CipherSuite::TLS13_AES_128_GCM_SHA256;
  poor
    .tls13_cipher_suites
    .to_mut()
    .retain(|suite| suite.common.suite != first);
  let none = misuse(ApiMisuse::NoQuicInitialCipherSuite);
  assert_eq!(
    refusal(&|configs| *configs = Configs::new(&poor)),
    (none.clone(), none)
  );
  let mut old = provider.clone();
  old.tls13_cipher_suites.to_mut().clear();
  let none = misuse(ApiMisuse::QuicRequiresTls13Support);
  assert_eq!(
    refusal(&|configs| *configs = Configs::new(&old)),
    (none.clone(), none)
  );

  // `check_quic` does not look at this one, so it comes out late.
  let mut configs = Configs::new(provider);
  configs.server.max_fragment_size = Some(1);
  let internal = TransportErrorCode::INTERNAL_ERROR;
  let attempt = tls(&configs).1.attempt();
  let mut session = attempt.clone().start_session(1, &parameters(PARAMETERS));
  let failure = attempt.take_failure();
  assert_eq!(failure, Some(rustls::Error::BadMaxFragmentSize));
  let cid = ConnectionId::new(&CID);
  let keys = session.initial_keys(&cid, Side::Server);
  assert_opens(&client_of(&configs).keys[0].take().unwrap(), &keys, 0);
  for _ in 0..2 {
    assert!(session.is_handshaking());
    let mut out = Vec::new();
    assert!(session.write_handshake(&mut out).is_none());
    assert!(out.is_empty());
    assert_eq!(session.read_handshake(&[1]).unwrap_err().code, internal);
    assert_eq!(session.transport_parameters().unwrap_err().code, internal);
    assert!(session.handshake_data().is_none());
    assert!(session.peer_identity().is_none());
    assert!(session.early_crypto().is_none());
    assert_eq!(session.early_data_accepted(), None);
    assert!(session.next_1rtt_keys().is_none());
    assert!(
      session
        .export_keying_material(&mut [0; 8], b"", b"")
        .is_err()
    );
  }

  // quinn-proto ends the connection, and the client hears why.
  let mut endpoints = Endpoints::new(&configs, |_| ());
  let attempt = tls(&configs).0.attempt();
  endpoints.connect(attempt, NAME).unwrap();
  endpoints.drive();
  let Some(ConnectionError::TransportError(refused)) = &endpoints.server.refused else {
    panic!("{:?}", endpoints.server.refused);
  };
  assert_eq!(refused.code, internal);
  let failure = endpoints.server.take_failure();
  assert_eq!(failure, Some(rustls::Error::BadMaxFragmentSize));
  let lost = endpoints
    .client
    .events
    .iter()
    .find_map(|event| match event {
      Event::ConnectionLost {
        reason: ConnectionError::ConnectionClosed(close),
      } => Some(close.error_code),
      _ => None,
    });
  assert_eq!(lost, Some(internal));
}

fn the_exporter_outlives_the_handshake(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (mut client, mut server) = pair(&configs);
  let export = |side: &Driver, label: &[u8], context: &[u8]| {
    let mut out = [0; 40];
    let result = side
      .session
      .export_keying_material(&mut out, label, context);
    result.map(|()| out)
  };
  let none = Err(ExportKeyingMaterialError);
  let hello = client.take(Level::Initial);
  server.packet(Level::Initial, &[&hello]).unwrap();
  // The server has its 1-RTT keys, and nobody has proven anything to it.
  assert!(server.keys[2].is_some());
  assert_eq!(export(&client, b"label", b"context"), none);
  assert_eq!(export(&server, b"label", b"context"), none);
  shake(&mut client, &mut server).unwrap();

  let first = export(&client, b"label", b"context").unwrap();
  for _ in 0..2 {
    assert_eq!(export(&client, b"label", b"context"), Ok(first));
    assert_eq!(export(&server, b"label", b"context"), Ok(first));
  }
  assert_ne!(export(&client, b"other", b"context"), Ok(first));
  assert_ne!(export(&client, b"label", b"other"), Ok(first));
  // More than HKDF can give.
  let session = &client.session;
  let mut long = vec![0; 256 * 48];
  let result = session.export_keying_material(&mut long, b"label", b"");
  assert_eq!(result, Err(ExportKeyingMaterialError));
}

/// Neither its drafts nor version 2.
fn version_1_and_no_other(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (client, server) = tls(&configs);
  let cid = ConnectionId::new(&CID);
  let params = parameters(PARAMETERS);
  assert!(server.initial_keys(1, &cid).is_ok());
  for version in quinn_proto::DEFAULT_SUPPORTED_VERSIONS
    .iter()
    .copied()
    .filter(|version| *version != 1)
    .chain([0, 2, 0x6b33_43cf, u32::MAX])
  {
    assert!(server.initial_keys(version, &cid).is_err());
    let attempt = client.attempt();
    let result = attempt.clone().start_session(version, NAME, &params);
    assert_eq!(result.err(), Some(ConnectError::UnsupportedVersion));
    assert!(attempt.take_failure().is_none());
    // quinn-proto does not ask for this one.
    let session = server.clone().start_session(version, &params);
    let error = session.transport_parameters().unwrap_err();
    assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
  }
}

fn who_the_peer_is(provider: &CryptoProvider) {
  let certificates = |side: &Driver| {
    let identity = side.session.peer_identity()?;
    let PeerCertificates(certificates) = *identity.downcast::<PeerCertificates>().unwrap();
    Some(certificates)
  };

  let configs = Configs::with_client_auth(provider);
  for _ in 0..2 {
    let (mut client, mut server) = pair(&configs);
    let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
      assert!(certificates(side).is_none() || level == Level::Data);
      side.packet(level, &[flight])
    };
    shake_with(&mut client, &mut server, deliver).unwrap();
    let of_server = certificates(&client).unwrap();
    let of_client = certificates(&server).unwrap();
    assert_eq!((of_server.len(), of_client.len()), (1, 1));
    assert_ne!(of_server, of_client);
  }

  // A client without a certificate.
  let configs = Configs::new(provider);
  let (mut client, mut server) = pair(&configs);
  shake(&mut client, &mut server).unwrap();
  assert!(certificates(&client).is_some());
  assert!(certificates(&server).is_none());
}

fn a_failed_seal_leaves_no_plaintext(provider: &CryptoProvider) {
  let _counters = counters();
  let header = [0x43, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 9];
  let secret = b"nobody may read this";
  let plain = [&header[..], secret, &[0; 16]].concat();
  let after = |start: usize| [&plain[..start], &vec![0; plain.len() - start]].concat();

  for suite in suites(&faulty(provider)) {
    let okm = OkmBlock::new(&[3; 32]);
    let builder = quic::KeyBuilder::new(&okm, Version::V1, suite.quic, suite.inner.hkdf_provider);
    let packet_key = Packet(builder.packet_key());
    let header_key = Header(builder.header_protection_key());
    let before = failed_seals();

    // The payload, and with it the place of the tag. The header stays.
    let mut packet = plain.clone();
    fail_next(Fault::Payload);
    packet_key.encrypt(9, &mut packet, header.len());
    assert_eq!(packet, after(header.len()));
    assert_eq!(failed_seals(), before + 1);

    // The header's protection: the packet number too. What stands before it stays.
    let mut packet = plain.clone();
    packet_key.encrypt(9, &mut packet, header.len());
    assert_ne!(packet, plain);
    fail_next(Fault::Header);
    header_key.encrypt(9, &mut packet);
    assert_eq!(packet, after(9));
    assert_eq!(failed_seals(), before + 2);

    // The next packet is whole again.
    let place = (10, 9);
    let packet = protected(&header_key, &packet_key, place, &header, secret);
    assert_unprotects(&header_key, &packet_key, place, (&header, secret), packet);
    assert_eq!(failed_seals(), before + 2);
  }
}

fn a_connection_survives_failed_seals(provider: &CryptoProvider) {
  let _counters = counters();
  let configs = Configs::new(&faulty(provider));
  let mut endpoints = Endpoints::connected(&configs, |_| ());
  let data: Vec<u8> = (0..20_000_u32).map(|n| (n % 251) as u8).collect();
  for fault in [Fault::Payload, Fault::Header] {
    let before = failed_seals();
    fail_next(fault);
    assert_eq!(endpoints.send(&data), data);
    assert!(!is_pending());
    assert_eq!(failed_seals(), before + 1, "{fault:?}");
  }
  // And during the handshake.
  for fault in [Fault::Payload, Fault::Header] {
    let before = failed_seals();
    fail_next(fault);
    let mut endpoints = Endpoints::connected(&configs, |_| ());
    assert_eq!(endpoints.send(&data), data);
    assert_eq!(failed_seals(), before + 1, "{fault:?}");
  }
}

/// Packets of 0 to 64 octets, with a header of any length and a packet number anywhere.
fn short_packets_do_not_panic(provider: &CryptoProvider) {
  let _counters = counters();
  let place = prop_oneof![0..80_usize, usize::MAX - 5..=usize::MAX];
  let input = (vec(any::<u8>(), 0..=64), place.clone(), place, any::<u64>());
  for suite in suites(provider) {
    let okm = OkmBlock::new(&[5; 32]);
    let builder = quic::KeyBuilder::new(&okm, Version::V1, suite.quic, suite.inner.hkdf_provider);
    let packet_key = Packet(builder.packet_key());
    let header_key = Header(builder.header_protection_key());
    let mut runner = TestRunner::new(Config::with_cases(2_000));
    runner
      .run(&input, |(packet, pn_offset, header_len, number)| {
        // The sample and the first octet are in the packet, and do not overlap.
        let fits = pn_offset
          .checked_add(4 + 16)
          .is_some_and(|end| pn_offset > 0 && end <= packet.len());
        let zeros_from = |start: usize| {
          let mut zeros = packet.clone();
          if let Some(rest) = zeros.get_mut(start..) {
            rest.fill(0);
          }
          zeros
        };

        let mut masked = packet.clone();
        let before = failed_seals();
        header_key.encrypt(pn_offset, &mut masked);
        if fits {
          assert_eq!(failed_seals(), before);
          assert_eq!(masked[pn_offset + 4..], packet[pn_offset + 4..]);
          header_key.decrypt(pn_offset, &mut masked);
          assert_eq!(masked, packet);
        } else {
          assert_eq!(masked, zeros_from(pn_offset));
          assert_eq!(failed_seals(), before + 1);
          let mut same = packet.clone();
          header_key.decrypt(pn_offset, &mut same);
          assert_eq!(same, packet);
        }

        let mut sealed = packet.clone();
        let before = failed_seals();
        packet_key.encrypt(number, &mut sealed, header_len);
        if header_len
          .checked_add(16)
          .is_some_and(|end| end <= packet.len())
        {
          assert_eq!(failed_seals(), before);
          let (header, rest) = sealed.split_at(header_len);
          let mut payload = BytesMut::from(rest);
          packet_key.decrypt(number, header, &mut payload).unwrap();
          assert_eq!(payload, packet[header_len..packet.len() - 16]);
        } else {
          assert_eq!(sealed, zeros_from(header_len));
          assert_eq!(failed_seals(), before + 1);
        }
        // Whatever a stranger sends.
        let header = &packet[..header_len.min(packet.len())];
        let mut payload = BytesMut::from(&packet[header.len()..]);
        assert!(packet_key.decrypt(number, header, &mut payload).is_err());
        Ok(())
      })
      .unwrap();
  }
}

/// The alerts are those of RFC 8446 section 6.2 and RFC 7301 section 3.2, and RFC 9001
/// section 4.8 adds 0x0100 to them.
#[test]
fn every_error_has_its_code() {
  let certificate = rustls::Error::InvalidCertificate;
  for (error, expected) in [
    (rustls::Error::NoApplicationProtocol, 0x0178),
    (PeerMisbehaved::IncorrectFinished.into(), 0x0133),
    // Octets behind the last message of a level: PROTOCOL_VIOLATION (RFC 9001 section
    // 4.1.3), and not the alert that rustls has for it.
    (PeerMisbehaved::KeyEpochWithPendingFragment.into(), 0x0a),
    (PeerIncompatible::Tls13RequiredForQuic.into(), 0x0146),
    (certificate(CertificateError::Expired), 0x012d),
    (certificate(CertificateError::UnknownIssuer), 0x0130),
    (certificate(CertificateError::NotValidForName), 0x012a),
    (rustls::Error::NoSuitableCertificate, 0x0128),
    // No fault of the peer's.
    (rustls::Error::FailedToGetCurrentTime, 0x01),
    (rustls::Error::FailedToGetRandomBytes, 0x01),
    (ApiMisuse::ExporterNotAvailable.into(), 0x01),
    (rustls::Error::Unreachable("of course"), 0x01),
  ] {
    assert_eq!(code(error_code(&error)), expected, "{error:?}");
  }
}

fn may_migrate_is_read(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  for allowed in [true, false] {
    let mut endpoints = Endpoints::connected(&configs, |config| {
      config.migration(allowed);
    });
    let may_migrate = |party: &mut endpoints::Party| {
      let data = party.conn().crypto_session().handshake_data().unwrap();
      data.downcast::<HandshakeData>().unwrap().may_migrate()
    };
    assert_eq!(may_migrate(&mut endpoints.client), allowed);
    // It is what the peer says about itself. A client of quinn-proto says nothing.
    assert!(may_migrate(&mut endpoints.server));
  }

  // The parameter first, last, alone, and behind some that nobody knows, among them one
  // whose value looks like it, and one with an identifier of eight octets.
  const DISABLE: &[u8] = &[0x0c, 0x00];
  const UNKNOWN: &[u8] = &[
    0x1b, 0x02, 0x0c, 0x00, 0xc0, 0, 0, 0, 0, 0, 0, 0x3a, 0x40, 0x01, 0x0c,
  ];
  const NONE: &[u8] = &[];
  assert!(allow_migration(NONE));
  assert!(allow_migration(PARAMETERS));
  assert!(allow_migration(UNKNOWN));
  assert!(allow_migration(&[UNKNOWN, PARAMETERS].concat()));
  for parts in [
    [DISABLE, PARAMETERS, UNKNOWN],
    [PARAMETERS, UNKNOWN, DISABLE],
    [UNKNOWN, DISABLE, PARAMETERS],
    [NONE, DISABLE, NONE],
  ] {
    assert!(!allow_migration(&parts.concat()), "{parts:x?}");
    // quinn-proto reads it as well, or these octets mean nothing.
    parameters(&parts.concat());
  }
  // An identifier in more octets than it needs is the same one.
  assert!(!allow_migration(&[0x40, 0x0c, 0x00]));

  // Cut at every place: where quinn-proto cannot read them nothing is allowed.
  for (octets, end) in [
    ([PARAMETERS, UNKNOWN].concat(), usize::MAX),
    (
      [UNKNOWN, DISABLE, PARAMETERS].concat(),
      UNKNOWN.len() + DISABLE.len(),
    ),
  ] {
    for cut in 0..octets.len() {
      let octets = &octets[..cut];
      let is_whole = TransportParameters::read(Side::Client, &mut &*octets).is_ok();
      assert_eq!(
        allow_migration(octets),
        is_whole && cut < end,
        "{octets:x?}"
      );
    }
  }
}

fn idle_timeout_is_read(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let limit = Duration::from_secs(10);
  for expected in [Some(limit), None] {
    let mut endpoints = Endpoints::connected(&configs, |config| {
      let mut transport = TransportConfig::default();
      transport.max_idle_timeout(expected.map(|limit| limit.try_into().unwrap()));
      config.transport_config(Arc::new(transport));
    });
    let idle_timeout = |party: &mut endpoints::Party| {
      let data = party.conn().crypto_session().handshake_data().unwrap();
      data.downcast::<HandshakeData>().unwrap().idle_timeout()
    };
    assert_eq!(idle_timeout(&mut endpoints.client), expected);
    // It is the peer's number: here that of a client of quinn-proto, by default.
    let default = Some(Duration::from_secs(30));
    assert_eq!(idle_timeout(&mut endpoints.server), default);
  }

  // 10,000 as RFC 9000 section 16 writes it. The others are one without a value, and one
  // that nobody knows and whose value begins like it.
  const LIMIT: &[u8] = &[0x01, 0x02, 0x67, 0x10];
  const OTHERS: &[u8] = &[0x0c, 0x00, 0x40, 0xb6, 0x03, 0x01, 0x02, 0x03];
  const NONE: &[u8] = &[];
  for (front, behind) in [(NONE, NONE), (OTHERS, NONE), (NONE, OTHERS)] {
    let octets = [front, LIMIT, behind].concat();
    assert_eq!(idle_timeout(&octets), Some(limit), "{octets:x?}");
    // quinn-proto reads it as well, or these octets mean nothing.
    parameters(&octets);
    // Cut at every place. What stands behind it does not matter.
    for cut in 0..octets.len() {
      let is_there = cut >= front.len() + LIMIT.len();
      let expected = is_there.then_some(limit);
      assert_eq!(idle_timeout(&octets[..cut]), expected, "{octets:x?} {cut}");
    }
  }

  // A value of 0 is no limit (RFC 9000 section 18.2). Then a value without octets, and
  // lengths beyond the end.
  for octets in [
    &[0x01, 0x01, 0x00][..],
    &[0x01, 0x00],
    &[0x01, 0x03, 0x67, 0x10],
    &[
      0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x67, 0x10,
    ],
  ] {
    assert_eq!(idle_timeout(octets), None, "{octets:x?}");
  }
}

/// RFC 9000 section 18.2 has parameters that only a server may send. quinn-proto wants
/// to be told who reads.
fn what_only_a_server_may_send(provider: &CryptoProvider) {
  // original_destination_connection_id, stateless_reset_token and
  // retry_source_connection_id.
  let token = [&[0x02, 0x10][..], &[7; 16]].concat();
  for parameter in [&[0x00, 0x01, 0xff][..], &token, &[0x10, 0x00]] {
    let configs = Configs::new(provider);
    let mut client = client_of(&configs);
    let mut server = server_with(&configs, parameter);
    shake(&mut client, &mut server).unwrap();

    let (tls, _) = tls(&configs);
    let session = tls.attempt().session(1, NAME, &parameters(parameter));
    let mut client = Driver::new(session.unwrap());
    let mut server = server_of(&configs);
    let (side, error) = shake(&mut client, &mut server).unwrap_err();
    assert_eq!(side, Side::Server);
    assert_eq!(error.code, TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
  }
}

/// RFC 9001 section 6.6, and Appendix B for packets of up to 2^16 octets.
fn limits_are_passed_through(provider: &CryptoProvider) {
  let mut seen = 0;
  for suite in suites(provider) {
    let name = suite.inner.common.suite;
    let expected = match name {
      CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => (u64::MAX, 1 << 36),
      _ => (1 << 23, 1 << 52),
    };
    let okm = OkmBlock::new(&[1; 32]);
    let builder = quic::KeyBuilder::new(&okm, Version::V1, suite.quic, suite.inner.hkdf_provider);
    let theirs = builder.packet_key();
    let ours = Packet(builder.packet_key());
    let limits = (ours.confidentiality_limit(), ours.integrity_limit());
    assert_eq!(limits, expected, "{name:?}");
    assert_eq!(
      limits,
      (theirs.confidentiality_limit(), theirs.integrity_limit())
    );
    assert_eq!(ours.tag_len(), 16);
    assert_eq!(Header(builder.header_protection_key()).sample_size(), 16);
    seen += 1;
  }
  assert_eq!(seen, 3);
}

/// Through the trait, as quinn-proto calls it.
fn the_reset_key_of_an_endpoint(provider: &CryptoProvider) {
  let configs = Configs::new(provider);
  let (client, server) = tls(&configs);
  let secret = crate::engine::keys::Secret::random(client.random()).unwrap();
  let key = ResetKey::new(&secret, client.hkdf());
  let same = ResetKey::new(&secret, server.hkdf());
  let key: &dyn crypto::HmacKey = &key;

  assert_eq!(key.signature_len(), 32);
  let mut signature = [0; 32];
  key.sign(&CID, &mut signature);
  assert_eq!(signature, same.sign(&CID));
  key.verify(&CID, &signature).unwrap();
  signature[31] ^= 1;
  assert!(key.verify(&CID, &signature).is_err());
  // It writes what there is room for.
  let mut short = [0; 5];
  key.sign(&CID, &mut short);
  assert_eq!(short, same.sign(&CID)[..5]);
  let mut long = [9; 40];
  key.sign(&CID, &mut long);
  assert_eq!(long[..32], same.sign(&CID));
  assert_eq!(long[32..], [9; 8]);
}
