//! A connection has the same outcome whichever TLS runs on each side: quinn-proto's over
//! rustls 0.23, or that of fulmar-h3 over rustls 0.24.

use fulmar_h3::harness;
use fulmar_tls::rustls::pki_types::CertificateDer;
use h3_tls_diff::{
  Provider, Tls,
  link::{LATENCY, Link, Party},
  setup::{NAME, Setup},
  watch::{Shared, WatchedClient, WatchedServer},
};
use quinn_proto::{
  ConnectionError, Dir, StreamId, TransportErrorCode,
  crypto::{ClientConfig, ServerConfig, Session, rustls::HandshakeData},
};
use std::{
  panic::{AssertUnwindSafe, catch_unwind},
  sync::Arc,
  time::Instant,
};

mod ring {
  #[test]
  fn the_same_outcome() {
    super::the_same_outcome(super::Provider::Ring);
  }
}

mod aws_lc_rs {
  #[test]
  fn the_same_outcome() {
    super::the_same_outcome(super::Provider::AwsLcRs);
  }
}

// The types of handshake messages (RFC 8446 section 4).
const CLIENT_HELLO: u8 = 1;
/// Of a HelloRetryRequest too.
const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;

/// What can be seen of a connection.
#[derive(Debug, PartialEq)]
struct Outcome {
  client: End,
  server: End,
  /// Whether the server took the client's early data. `None`: there was none.
  early: Option<bool>,
}

/// One side of it.
#[derive(Debug, PartialEq)]
struct End {
  /// After how many ways of a datagram it was connected.
  connected: Option<u128>,
  /// How often it was told that the handshake data is there.
  ready: usize,
  protocol: Option<Vec<u8>>,
  server_name: Option<String>,
  /// Those of the peer.
  certificates: Option<Vec<Vec<u8>>>,
  /// The types of the handshake messages that it has sent.
  messages: Vec<u8>,
  /// What it has read from streams.
  read: Vec<Vec<u8>>,
  lost: Option<Lost>,
}

#[derive(Debug, PartialEq)]
enum Lost {
  /// This side has ended the connection.
  Here(Class),
  /// The other side has, and this one was told why.
  There(Class),
  Otherwise(String),
}

/// Not which alert it was: rustls 0.24 has changed some.
#[derive(Debug, PartialEq)]
enum Class {
  Alert,
  Internal,
  Other(u64),
}

impl Class {
  fn new(code: TransportErrorCode) -> Self {
    match code.into() {
      0x0100..=0x01ff => Self::Alert,
      0x01 => Self::Internal,
      code => Self::Other(code),
    }
  }
}

impl End {
  fn new(party: &mut Party, tls: Tls, start: Instant, seen: &Shared, read: Vec<Vec<u8>>) -> Self {
    let connected = party
      .connected
      .map(|at| (at - start).as_micros() / LATENCY.as_micros());
    let mut end = Self {
      connected,
      ready: party.ready,
      protocol: None,
      server_name: None,
      certificates: None,
      messages: seen.lock().unwrap().messages.clone(),
      read,
      lost: party.lost.as_ref().map(|error| match error {
        ConnectionError::TransportError(error) => Lost::Here(Class::new(error.code)),
        ConnectionError::ConnectionClosed(close) => Lost::There(Class::new(close.error_code)),
        error => Lost::Otherwise(error.to_string()),
      }),
    };
    if connected.is_some() {
      let session = party.conn().crypto_session();
      (end.protocol, end.server_name) = handshake_data(tls, session);
      end.certificates = certificates(tls, session);
    }
    end
  }
}

fn handshake_data(tls: Tls, session: &dyn Session) -> (Option<Vec<u8>>, Option<String>) {
  let data = session.handshake_data().unwrap();
  match tls {
    Tls::Quinn => {
      let data = data.downcast::<HandshakeData>().unwrap();
      (data.protocol, data.server_name)
    }
    Tls::Fulmar => harness::handshake_data(data).unwrap(),
  }
}

fn certificates(tls: Tls, session: &dyn Session) -> Option<Vec<Vec<u8>>> {
  let identity = session.peer_identity()?;
  let certificates: Vec<CertificateDer<'static>> = match tls {
    Tls::Quinn => *identity.downcast().unwrap(),
    Tls::Fulmar => harness::certificates(identity).unwrap(),
  };
  let octets = certificates.iter().map(|certificate| certificate.to_vec());
  Some(octets.collect())
}

/// Sends `text` on a stream of its own.
fn say(party: &mut Party, text: &[u8]) {
  let conn = party.conn();
  let id = conn.streams().open(Dir::Uni).unwrap();
  assert_eq!(conn.send_stream(id).write(text).unwrap(), text.len());
  conn.send_stream(id).finish().unwrap();
}

/// What has come on new streams.
fn listen(party: &mut Party) -> Vec<Vec<u8>> {
  let conn = party.conn();
  let ids: Vec<StreamId> = core::iter::from_fn(|| conn.streams().accept(Dir::Uni)).collect();
  let mut texts = Vec::new();
  for id in ids {
    let mut stream = conn.recv_stream(id);
    let mut chunks = stream.read(true).unwrap();
    let mut text = Vec::new();
    while let Some(chunk) = chunks.next(usize::MAX).unwrap() {
      text.extend_from_slice(&chunk.bytes);
    }
    let _ = chunks.finalize();
    texts.push(text);
  }
  texts
}

fn export(party: &mut Party) -> [u8; 32] {
  let session = party.conn().crypto_session();
  let mut octets = [0; 32];
  session
    .export_keying_material(&mut octets, b"label", b"context")
    .unwrap();
  octets
}

fn connect(
  name: &str,
  retries: bool,
  (client, config): (Tls, Arc<dyn ClientConfig>),
  (server, server_config): (Tls, Arc<dyn ServerConfig>),
) -> Outcome {
  let seen = [Shared::default(), Shared::default()];
  let config = quinn_proto::ClientConfig::new(Arc::new(WatchedClient {
    config,
    seen: seen[0].clone(),
  }));
  let server_config = quinn_proto::ServerConfig::with_crypto(Arc::new(WatchedServer {
    config: server_config,
    seen: seen[1].clone(),
  }));
  let mut link = Link::new(config, server_config, name);
  link.server.retries = retries;

  let has_early_keys = link.client.conn().has_0rtt();
  if has_early_keys {
    say(&mut link.client, b"early");
  }
  link.settle();
  let early = has_early_keys.then(|| link.client.conn().accepted_0rtt());
  let mut read = [Vec::new(), Vec::new()];
  if link.client.connected.is_some() && link.server.connected.is_some() {
    read[1].extend(listen(&mut link.server));
    say(&mut link.client, b"question");
    link.settle();
    read[1].extend(listen(&mut link.server));
    say(&mut link.server, b"answer");
    link.settle();
    read[0].extend(listen(&mut link.client));
    assert_eq!(export(&mut link.client), export(&mut link.server));
  }

  let [one, two] = read;
  Outcome {
    client: End::new(&mut link.client, client, link.start, &seen[0], one),
    server: End::new(&mut link.server, server, link.start, &seen[1], two),
    early,
  }
}

struct Case {
  name: &'static str,
  /// What it has that others have not.
  change: fn(&mut Setup),
  /// The server answers with a Retry packet.
  retries: bool,
  /// A second connection follows, with a ticket of the first one.
  again: bool,
  /// The server takes no early data in the second one.
  refuses: bool,
  /// Fails unless the outcomes are what the name says.
  check: fn(&Setup, &[Outcome]),
}

const USUAL: Case = Case {
  name: "a full handshake",
  change: |_| (),
  retries: false,
  again: false,
  refuses: false,
  check: |setup, outcomes| {
    let [one] = outcomes else { panic!() };
    is_full(setup, one);
    assert_eq!(
      (one.client.connected, one.server.connected),
      (Some(2), Some(3))
    );
  },
};

/// They have talked to each other after a handshake with a certificate.
fn is_full(setup: &Setup, outcome: &Outcome) {
  has_talked(outcome);
  assert_eq!(outcome.early, None);
  assert_eq!(outcome.client.messages, [CLIENT_HELLO, FINISHED]);
  assert_eq!(
    outcome.server.messages,
    [
      SERVER_HELLO,
      ENCRYPTED_EXTENSIONS,
      CERTIFICATE,
      CERTIFICATE_VERIFY,
      FINISHED,
      NEW_SESSION_TICKET,
      NEW_SESSION_TICKET,
    ]
  );
  let own = setup.server.certificate().to_vec();
  assert_eq!(outcome.client.certificates, Some(vec![own]));
  assert_eq!(outcome.server.certificates, None);
}

fn has_talked(outcome: &Outcome) {
  for end in [&outcome.client, &outcome.server] {
    assert_eq!(end.ready, 1);
    assert_eq!(end.protocol.as_deref(), Some(&b"h3"[..]));
    assert_eq!(end.lost, None);
  }
  assert_eq!(outcome.client.server_name, None);
  assert_eq!(outcome.server.server_name.as_deref(), Some(NAME));
  assert_eq!(outcome.client.read, [b"answer"]);
  assert_eq!(outcome.server.read.last().unwrap(), b"question");
}

/// The second handshake had no certificate.
fn is_resumed(outcome: &Outcome) {
  has_talked(outcome);
  assert_eq!(outcome.client.messages, [CLIENT_HELLO, FINISHED]);
  let messages = &outcome.server.messages;
  assert_eq!(
    messages[..3],
    [SERVER_HELLO, ENCRYPTED_EXTENSIONS, FINISHED]
  );
}

/// The client has ended it with an alert.
fn client_refuses(_: &Setup, outcomes: &[Outcome]) {
  let [one] = outcomes else { panic!() };
  assert_eq!(one.client.lost, Some(Lost::Here(Class::Alert)));
  assert_eq!(one.server.lost, Some(Lost::There(Class::Alert)));
  assert_eq!((one.client.connected, one.server.connected), (None, None));
}

const CASES: &[Case] = &[
  USUAL,
  Case {
    name: "resumption",
    again: true,
    check: |setup, outcomes| {
      let [one, two] = outcomes else { panic!() };
      is_full(setup, one);
      is_resumed(two);
      assert_eq!(two.early, None);
    },
    ..USUAL
  },
  Case {
    name: "early data that is taken",
    change: |setup| setup.early_data = true,
    again: true,
    check: |setup, outcomes| {
      let [one, two] = outcomes else { panic!() };
      is_full(setup, one);
      is_resumed(two);
      assert_eq!(two.early, Some(true));
      assert_eq!(two.server.read, [&b"early"[..], b"question"]);
    },
    ..USUAL
  },
  Case {
    name: "early data that is refused",
    change: |setup| setup.early_data = true,
    again: true,
    refuses: true,
    check: |setup, outcomes| {
      let [one, two] = outcomes else { panic!() };
      is_full(setup, one);
      is_resumed(two);
      assert_eq!(two.early, Some(false));
      assert_eq!(two.server.read, [b"question"]);
    },
    ..USUAL
  },
  Case {
    name: "a HelloRetryRequest",
    change: |setup| setup.retries_hello = true,
    check: |_, outcomes| {
      let [one] = outcomes else { panic!() };
      has_talked(one);
      let hellos = [CLIENT_HELLO, CLIENT_HELLO, FINISHED];
      assert_eq!(one.client.messages, hellos);
      assert_eq!(one.server.messages[..2], [SERVER_HELLO, SERVER_HELLO]);
      assert_eq!(
        (one.client.connected, one.server.connected),
        (Some(4), Some(5))
      );
    },
    ..USUAL
  },
  Case {
    name: "a Retry packet",
    retries: true,
    check: |setup, outcomes| {
      let [one] = outcomes else { panic!() };
      is_full(setup, one);
      assert_eq!(
        (one.client.connected, one.server.connected),
        (Some(4), Some(5))
      );
    },
    ..USUAL
  },
  Case {
    name: "a certificate of the client",
    change: Setup::ask_client,
    check: |setup, outcomes| {
      let [one] = outcomes else { panic!() };
      has_talked(one);
      let messages = [CLIENT_HELLO, CERTIFICATE, CERTIFICATE_VERIFY, FINISHED];
      assert_eq!(one.client.messages, messages);
      assert_eq!(one.server.messages[2], CERTIFICATE_REQUEST);
      let own = setup.client.as_ref().unwrap().certificate().to_vec();
      assert_eq!(one.server.certificates, Some(vec![own]));
    },
    ..USUAL
  },
  Case {
    name: "a certificate of the client that is refused",
    change: Setup::ask_unknown_client,
    check: |_, outcomes| {
      let [one] = outcomes else { panic!() };
      assert_eq!(one.client.lost, Some(Lost::There(Class::Alert)));
      assert_eq!(one.server.lost, Some(Lost::Here(Class::Alert)));
      // In TLS 1.3 a client is done before the server has looked at its certificate.
      assert_eq!(
        (one.client.connected, one.server.connected),
        (Some(2), None)
      );
    },
    ..USUAL
  },
  Case {
    name: "a wrong name",
    change: |setup| setup.name = "other.example",
    check: client_refuses,
    ..USUAL
  },
  Case {
    name: "an expired certificate",
    change: Setup::expire,
    check: client_refuses,
    ..USUAL
  },
  Case {
    name: "an unknown issuer",
    change: Setup::distrust,
    check: client_refuses,
    ..USUAL
  },
  Case {
    name: "no common protocol",
    change: |setup| setup.protocols = [b"h3", b"h2"],
    check: |_, outcomes| {
      let [one] = outcomes else { panic!() };
      assert_eq!(one.client.lost, Some(Lost::There(Class::Alert)));
      assert_eq!(one.server.lost, Some(Lost::Here(Class::Alert)));
      assert_eq!((one.client.connected, one.server.connected), (None, None));
    },
    ..USUAL
  },
];

fn run(case: &Case, setup: &Setup, [client, server]: [Tls; 2]) -> Vec<Outcome> {
  let config = setup.client_config(client);
  let [first, without] = setup.server_configs(server);
  let connect = |server_config: &Arc<dyn ServerConfig>| {
    let (one, two) = ((client, config.clone()), (server, server_config.clone()));
    connect(setup.name, case.retries, one, two)
  };
  let mut outcomes = vec![connect(&first)];
  if case.again {
    outcomes.push(connect(if case.refuses { &without } else { &first }));
  }
  outcomes
}

fn the_same_outcome(provider: Provider) {
  let mut failed = Vec::new();
  for case in CASES {
    // One that fails keeps no other one from running.
    let done = catch_unwind(AssertUnwindSafe(|| {
      let mut setup = Setup::new(provider);
      (case.change)(&mut setup);
      let expected = run(case, &setup, [Tls::Quinn, Tls::Quinn]);
      eprintln!("{}: {expected:#?}", case.name);
      (case.check)(&setup, &expected);
      for tls in [
        [Tls::Fulmar, Tls::Quinn],
        [Tls::Quinn, Tls::Fulmar],
        [Tls::Fulmar, Tls::Fulmar],
      ] {
        assert_eq!(run(case, &setup, tls), expected, "{}, {tls:?}", case.name);
      }
    }));
    if done.is_err() {
      failed.push(case.name);
    }
  }
  assert!(failed.is_empty(), "{failed:?}");
}
