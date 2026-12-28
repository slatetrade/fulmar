//! What `Debug` and the trace say about a connection, and what they must not say.

use super::{
  super::*,
  configs::{Configs, NAME, PARAMETERS, parameters},
  driver::{Driver, Level, shake_with, split_message},
};
use crate::{
  engine::keys::{CidKey, Secret},
  testing::for_each_provider,
};
use fulmar_tls::rustls::{KeyLog, crypto::CryptoProvider};

for_each_provider! {
  nothing_secret_is_printed
}

/// Remembers all that TLS derives its keys from.
#[derive(Debug, Default)]
struct Secrets(Mutex<Vec<Vec<u8>>>);

impl KeyLog for Secrets {
  fn log(&self, _: &str, _: &[u8], secret: &[u8]) {
    self.0.lock().unwrap().push(secret.to_vec());
  }
}

/// Whether `text` has 8 octets of `secret` that follow each other: as they are, in hex,
/// or as a list of numbers.
fn shows(text: &str, secret: &[u8]) -> bool {
  let dense: String = text.split_whitespace().collect::<String>().to_lowercase();
  secret.windows(8).any(|octets| {
    let list = |form: fn(&u8) -> String, between: &str| {
      let numbers: Vec<_> = octets.iter().map(form).collect();
      dense.contains(&numbers.join(between))
    };
    list(|octet| format!("{octet:02x}"), "")
      || list(|octet| format!("{octet:x}"), ",")
      || list(|octet| format!("{octet:02x}"), ",")
      || list(|octet| format!("{octet:#x}"), ",")
      || list(|octet| format!("{octet:#04x}"), ",")
      || list(u8::to_string, ",")
      || text.as_bytes().windows(8).any(|window| window == octets)
  })
}

#[test]
fn the_search_finds_what_is_there() {
  let secret: Vec<u8> = (150..190)
    .map(|n| n * 7 % 251)
    .map(|n: u32| n as u8)
    .collect();
  let hex: String = secret.iter().map(|octet| format!("{octet:02X}")).collect();
  for text in [
    format!("key: {secret:?}"),
    format!("{:#?}", &secret[3..]),
    format!("{secret:x?} {secret:#x?}"),
    format!("{secret:02x?}"),
    format!("ticket {}", &hex[10..]),
  ] {
    assert!(shows(&text, &secret), "{text}");
  }
  assert!(shows("a password", b"password"));
  assert!(!shows(&format!("{:?}", &secret[..7]), &secret));
}

/// The keys that QUIC derives from a secret of TLS (RFC 9001 section 5.1), and the secret
/// for the next key update.
fn derived(suite: quic::Suite, secret: &[u8]) -> Vec<Vec<u8>> {
  let expander = suite
    .inner
    .hkdf_provider
    .expander_for_okm(&OkmBlock::new(secret));
  let key_len = suite.quic.aead_key_len();
  [
    ("quic key", key_len),
    ("quic iv", 12),
    ("quic hp", key_len),
    ("quic ku", secret.len()),
  ]
  .map(|(label, len)| {
    let label = format!("tls13 {label}");
    let mut out = vec![0; len];
    let info = [
      &(len as u16).to_be_bytes()[..],
      &[label.len() as u8],
      label.as_bytes(),
      &[0],
    ];
    assert!(expander.expand_slice(&info, &mut out).is_ok());
    out
  })
  .into()
}

/// The ticket in a NewSessionTicket message (RFC 8446 section 4.6.1).
fn ticket(message: &[u8]) -> Vec<u8> {
  let body = &message[4 + 4 + 4..];
  let body = &body[1 + usize::from(body[0])..];
  let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
  body[2..][..len].to_vec()
}

/// Two connections, the second one with a ticket of the first, and then all that can go
/// wrong. Returns what every type has printed, and the tickets.
fn play(configs: &Configs) -> (String, Vec<Vec<u8>>) {
  let client = ClientTls::new(Arc::new(configs.client.clone())).unwrap();
  let server = ServerTls::new(Arc::new(configs.server.clone())).unwrap();
  let params = parameters(PARAMETERS);
  let mut text = format!("{client:?} {client:#?} {server:?} {server:#?}");
  let mut tickets = Vec::new();

  for _ in 0..2 {
    let (one, two) = (client.attempt(), server.attempt());
    text += &format!("{one:?} {one:#?} {two:?} {two:#?}");
    let mut client = Driver::new(one.session(1, NAME, &params).unwrap());
    let mut server = Driver::new(two.session(1, &params));
    let deliver = &mut |side: &mut Driver, level: Level, flight: &[u8]| {
      if level == Level::Data {
        let (one, two) = split_message(flight);
        tickets.extend([ticket(one), ticket(two)]);
      }
      // In two pieces, so that something waits in between.
      let (one, two) = flight.split_at(flight.len() / 2);
      for piece in [one, two] {
        side.packet(level, &[piece])?;
        text += &format!("{:?} {:#?}", side.session, side.session);
      }
      Ok::<_, TransportError>(())
    };
    shake_with(&mut client, &mut server, deliver).unwrap();

    for side in [&mut client, &mut server] {
      let data = side.data();
      let keys = side.session.write_handshake(&mut Vec::new());
      assert!(keys.is_none());
      text += &format!("{data:?} {data:#?}");
      if let Some(identity) = side.session.peer_identity() {
        let identity: PeerCertificates = *identity.downcast().unwrap();
        text += &format!("{identity:?} {identity:#?}");
      }
      // A KeyUpdate message ends the connection (RFC 9001 section 6).
      let update = &[24, 0, 0, 1, 0];
      let error = side.session.read_handshake(update).unwrap_err();
      text += &format!("{error} {error:?} {:?}", side.session);
    }
  }
  (text, tickets)
}

fn nothing_secret_is_printed(provider: &CryptoProvider) {
  let log = Arc::new(Secrets::default());
  let mut configs = Configs::with_early_data(provider);
  configs.client.key_log = log.clone();
  configs.server.key_log = log.clone();

  let (events, (text, tickets)) = traced(|| play(&configs));
  assert_eq!(tickets.len(), 4);
  assert!(tickets.iter().all(|ticket| ticket.len() >= 32));
  let secrets = log.0.lock().unwrap().clone();
  // Two of the handshake, two of the traffic and one for exports from each side, twice,
  // and those of the early data.
  assert!(secrets.len() >= 20, "{}", secrets.len());

  let suite = |len: usize| {
    let suites = super::configs::suites(provider);
    let mut suites = suites.into_iter();
    suites.find(|suite| suite.inner.common.hash_provider.output_len() == len)
  };
  let mut hidden: Vec<Vec<u8>> = tickets;
  for secret in &secrets {
    hidden.extend(derived(suite(secret.len()).unwrap(), secret));
  }
  hidden.extend(secrets);

  // The endpoint's own keys.
  let secret = Secret::from_bytes(core::array::from_fn(|n| n as u8 * 7 + 3));
  let hkdf = crate::testing::hkdf(provider);
  let (cid_key, reset_key) = (CidKey::new(&secret, hkdf), ResetKey::new(&secret, hkdf));
  let mut text = text;
  text += &format!("{secret:?} {secret:#?} {cid_key:?} {cid_key:#?} {reset_key:?} {reset_key:#?}");
  let octets: [u8; 32] = core::array::from_fn(|n| n as u8 * 7 + 3);
  hidden.push(octets.to_vec());
  let expander = hkdf.expander_for_okm(&OkmBlock::new(&octets));
  for label in ["fulmar-h3 connection id", "fulmar-h3 stateless reset"] {
    let block = expander.expand_block(&[label.as_bytes()]);
    hidden.push(AsRef::<[u8]>::as_ref(&block).to_vec());
  }

  // And those of packets.
  let suite = suite(32).unwrap();
  let okm = OkmBlock::new(&octets);
  let builder = quic::KeyBuilder::new(&okm, Version::V1, suite.quic, suite.inner.hkdf_provider);
  let header_key = Header(builder.header_protection_key());
  let packet_key = Packet(builder.packet_key());
  text += &format!("{header_key:?} {header_key:#?} {packet_key:?} {packet_key:#?}");
  hidden.extend(derived(suite, &octets));

  for secret in &hidden {
    assert!(!shows(&text, secret), "{text}");
    assert!(!shows(&events, secret), "{events}");
  }
  // They have said something, or the test shows nothing.
  for name in ["Session {", "HandshakeData {", "PeerCertificates("] {
    assert!(text.contains(name), "{name}");
  }
  if cfg!(feature = "tracing") {
    assert!(events.contains("TLS ended the connection"), "{events}");
  }
}

#[cfg(not(feature = "tracing"))]
fn traced<T>(play: impl FnOnce() -> T) -> (String, T) {
  (String::new(), play())
}

/// Runs `play`, and returns every event and every span of this crate meanwhile, at every
/// level.
///
/// Those of rustls are its own affair. At its level TRACE it prints whole messages, and
/// tickets with them, so no feature of this crate turns them on.
#[cfg(feature = "tracing")]
fn traced<T>(play: impl FnOnce() -> T) -> (String, T) {
  use core::fmt::Write;
  use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
  };

  #[derive(Clone, Default)]
  struct Recorder(Arc<Mutex<String>>);

  struct Line<'a>(&'a mut String);

  impl Visit for Line<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
      write!(self.0, " {field}={value:?} {value:#?}").unwrap();
    }
  }

  impl Recorder {
    fn line(&self, metadata: &Metadata<'_>, record: impl FnOnce(&mut Line<'_>)) {
      if metadata.target().starts_with("fulmar_h3") {
        let mut text = self.0.lock().unwrap();
        write!(text, "\n{} {}", metadata.level(), metadata.target()).unwrap();
        record(&mut Line(&mut text));
      }
    }
  }

  impl Subscriber for Recorder {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
      true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
      self.line(span.metadata(), |line| span.record(line));
      Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
      self.line(event.metadata(), |line| event.record(line));
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
  }

  let recorder = Recorder::default();
  let result = tracing::subscriber::with_default(recorder.clone(), play);
  let text = recorder.0.lock().unwrap().clone();
  (text, result)
}
