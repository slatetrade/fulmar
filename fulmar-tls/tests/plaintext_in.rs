//! How much of a sealed stream the peer can have read.
//!
//! A request is sent again only when that is nothing, so an answer that is too
//! small makes a server act twice. Here the peer is a real one, and gets the
//! stream byte by byte: what it could open is never more than the answer.
#![cfg(all(
  feature = "test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

mod common;

use common::{Client, Local, Peer, Server, connect, connected_over, data, is_tls13};
use fulmar_tls::{
  harness::peer::{chatty, client_config, server_config},
  rustls::{
    CipherSuiteCommon, ConnectionTrafficSecrets, Error, SideData, Tls13CipherSuite,
    crypto::{
      CipherSuite, CryptoProvider,
      cipher::{
        AeadKey, InboundOpaque, Iv, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
        Tls13AeadAlgorithm, UnsupportedOperationError, encode_record_header,
      },
    },
    enums::ContentType,
  },
};

/// A cipher that hides nothing, with a tag of any length. The first-party
/// providers have only suites whose tags are 16 bytes long.
struct Toy {
  tag: usize,
}

struct ToyKey {
  tag: usize,
  secret: Vec<u8>,
}

impl Toy {
  /// `provider` with this cipher alone, under the suite number `number`.
  fn provider(self, provider: &CryptoProvider, number: u16) -> CryptoProvider {
    let model = provider.tls13_cipher_suites[0];
    let suite: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
      common: CipherSuiteCommon {
        suite: CipherSuite(number),
        hash_provider: model.common.hash_provider,
        confidentiality_limit: u64::MAX,
      },
      protocol_version: model.protocol_version,
      hkdf_provider: model.hkdf_provider,
      aead_alg: Box::leak(Box::new(self)),
      quic: None,
    }));
    CryptoProvider {
      tls12_cipher_suites: vec![].into(),
      tls13_cipher_suites: vec![suite].into(),
      ..provider.clone()
    }
  }

  fn key(&self, key: &AeadKey, iv: &Iv) -> ToyKey {
    ToyKey {
      tag: self.tag,
      secret: [key.as_ref(), iv.as_ref()].concat(),
    }
  }
}

impl ToyKey {
  /// FNV-1a over the key, the record's number and `bytes`.
  fn digest(&self, seq: u64, bytes: &[u8]) -> Vec<u8> {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in self.secret.iter().chain(&seq.to_be_bytes()).chain(bytes) {
      hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    let digest = hash.to_be_bytes();
    digest.iter().copied().cycle().take(self.tag).collect()
  }
}

impl Tls13AeadAlgorithm for Toy {
  fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
    Box::new(self.key(&key, &iv))
  }

  fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
    Box::new(self.key(&key, &iv))
  }

  fn key_len(&self) -> usize {
    16
  }

  fn extract_keys(
    &self,
    _: AeadKey,
    _: Iv,
  ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
    Err(UnsupportedOperationError)
  }
}

impl RecordEncrypter for ToyKey {
  fn encrypt(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    seq: u64,
    out: &mut Vec<u8>,
  ) -> Result<(), Error> {
    let mut sealed = record.payload.to_vec();
    sealed.push(u8::from(record.typ));
    let digest = self.digest(seq, &sealed);
    sealed.extend_from_slice(&digest);
    let typ = ContentType::ApplicationData;
    out.extend_from_slice(&encode_record_header(
      typ,
      record.version,
      sealed.len() as u16,
    ));
    out.extend_from_slice(&sealed);
    Ok(())
  }

  fn encrypted_payload_len(&self, payload_len: usize) -> usize {
    payload_len + 1 + self.tag
  }
}

impl RecordDecrypter for ToyKey {
  fn decrypt<'a>(
    &mut self,
    mut record: Record<InboundOpaque<'a>>,
    seq: u64,
  ) -> Result<Record<&'a [u8]>, Error> {
    let payload = &mut record.payload;
    let len = payload
      .len()
      .checked_sub(self.tag)
      .ok_or(Error::DecryptError)?;
    let (sealed, tag) = payload.split_at(len);
    if self.digest(seq, sealed) != tag {
      return Err(Error::DecryptError);
    }
    payload.truncate(len);
    record.into_tls13_unpadded_record()
  }
}

/// TLS_AES_128_CCM_8_SHA256, whose tag has 8 bytes.
const CCM_8: u16 = 0x1305;

/// A number for private use.
const UNKNOWN: u16 = 0xff01;

/// Every suite of every provider, and the two that nobody has.
fn suites() -> Vec<(String, CryptoProvider)> {
  let mut suites = Vec::new();
  for (suite, provider) in common::suites() {
    suites.push((format!("{suite:?}"), provider));
  }
  for provider in common::providers() {
    let short = Toy { tag: 8 }.provider(&provider, CCM_8);
    suites.push(("a tag of 8 bytes".into(), short));
    let long = Toy { tag: 24 }.provider(&provider, UNKNOWN);
    suites.push(("an unknown number".into(), long));
  }
  suites
}

/// Seals a stream that has everything in it, and returns it with its plaintext:
/// data, a key update in each direction, and a closure alert at its end.
fn stream<S: SideData>(client: &mut Local, server: &mut Peer<S>) -> (Vec<u8>, Vec<u8>) {
  let tls13 = is_tls13(
    client
      .io
      .as_tls()
      .unwrap()
      .outputs()
      .negotiated_cipher_suite()
      .unwrap(),
  );
  assert!(client.out.is_empty());
  let mut plaintext = Vec::new();
  let mut seal = |client: &mut Client, len: usize| {
    let bytes = data(len);
    client.seal(&[&bytes]);
    plaintext.extend_from_slice(&bytes);
  };

  seal(client, 300);
  seal(client, 1);
  if tls13 {
    // Ours.
    client.io.refresh_keys(&mut client.out).unwrap();
  }
  seal(client, 40);
  if tls13 {
    // The peer's. The answer goes out in front of the next record.
    client.read(&server.refresh_keys()).unwrap();
  }
  seal(client, 17_000);
  seal(client, 9);
  client.io.send_close_notify(&mut client.out).unwrap();
  (client.send(), plaintext)
}

#[test]
fn never_less_than_the_peer_could_open() {
  for (name, provider) in suites() {
    let known = client_limit(&provider).is_some();
    let client = client_config(provider.clone()).unwrap();
    let server = server_config(provider.clone(), &[64]).unwrap();
    for noisy in [false, true] {
      // The noisy side puts empty records between the others, and pads.
      let ours = if noisy {
        chatty(&provider)
      } else {
        provider.clone()
      };
      let exact = known && !noisy;
      let local = Local::new(client_config(ours.clone()).unwrap());
      opened(&name, exact, local, Server::new(server.clone()));
      let local = Local::server(server_config(ours, &[64]).unwrap());
      opened(&name, exact, local, Peer::client(client.clone()));
    }
  }
}

fn opened<S: SideData>(name: &str, exact: bool, mut local: Local, mut peer: Peer<S>) {
  connect(&mut local, &mut peer);
  let (sealed, plaintext) = stream(&mut local, &mut peer);

  let mut before = 0;
  for taken in 1..=sealed.len() {
    peer.read(&sealed[taken - 1..taken]).unwrap();
    let opened = peer.plaintext.len();
    let walked = local.io.plaintext_in(&sealed[..taken]);
    assert!(
      walked.plaintext() >= opened,
      "{name}: the peer read {opened} bytes out of {taken}, and not {}",
      walked.plaintext()
    );
    assert!(walked.plaintext() >= before);
    assert!(walked.wire_len() <= taken);
    before = walked.plaintext();
  }
  assert_eq!(peer.plaintext, plaintext, "{name}");

  // Without noise and under a suite that we know, only the key updates and the
  // alert count for more than they carry.
  if exact {
    let tls13 = local.io.record_plaintext_limit() == Some(16_367);
    let others = if tls13 { 5 + 5 + 2 } else { 2 };
    assert_eq!(before, plaintext.len() + others, "{name}");
  }
}

/// The limit of a connection over `provider`. A suite that is not in our table
/// has none.
fn client_limit(provider: &CryptoProvider) -> Option<usize> {
  connected_over(provider).0.io.record_plaintext_limit()
}

#[test]
fn a_suite_that_is_not_in_the_table_counts_its_tags() {
  for provider in common::providers() {
    for (tag, number) in [(8, CCM_8), (24, UNKNOWN)] {
      let provider = Toy { tag }.provider(&provider, number);
      let (mut client, mut server) = connected_over(&provider);
      let suite = client.io.as_tls().unwrap().outputs();
      let suite = suite.negotiated_cipher_suite().unwrap();
      assert_eq!(suite.suite(), CipherSuite(number));
      assert_eq!(client.io.record_plaintext_limit(), None);

      let mut sealed = Vec::new();
      for _ in 0..100 {
        sealed.extend(client.seal_and_send(&[&[7; 50]]));
      }
      let walked = client.io.plaintext_in(&sealed);
      assert_eq!(walked.plaintext(), 100 * (50 + 1 + tag));
      assert_eq!(walked.wire_len(), sealed.len());
      server.read(&sealed).unwrap();
      assert_eq!(server.plaintext.len(), 100 * 50);
    }
  }
}

/// A driver that has sent half a buffer goes on from the last record that went
/// out whole, and comes to the same as a walk over everything.
#[test]
fn a_walk_goes_on_at_a_boundary() {
  for (name, provider) in suites() {
    let (mut client, mut server) = connected_over(&provider);
    let (sealed, _) = stream(&mut client, &mut server);

    let mut taken = 0;
    let mut from = 0;
    let mut exposed = 0;
    // What the socket takes at a time: parts of a header, of a record, and
    // several records at once.
    for step in [3, 2, 100, 250, 1, 90, 60, 4_000, 9_000, 1, 1, 5_000]
      .into_iter()
      .cycle()
    {
      let step = step.min(sealed.len() - taken);
      server.read(&sealed[taken..taken + step]).unwrap();
      taken += step;

      let walked = client.io.plaintext_in(&sealed[from..taken]);
      exposed += walked.plaintext();
      from += walked.wire_len();
      let all = client.io.plaintext_in(&sealed[..taken]);
      assert_eq!(exposed, all.plaintext(), "{name} after {taken}");
      assert_eq!(from, all.wire_len(), "{name} after {taken}");
      assert!(exposed >= server.plaintext.len(), "{name} after {taken}");
      if taken == sealed.len() {
        break;
      }
    }
    assert_eq!(from, sealed.len());
  }
}

/// Why the records of a handshake are left out: they carry no application data,
/// and count as if they did.
#[test]
fn a_handshake_would_count() {
  for (suite, provider) in common::suites() {
    let mut client = Client::new(client_config(provider.clone()).unwrap());
    let hello = client.send();
    let walked = client.io.plaintext_in(&hello);
    assert_eq!(walked.wire_len(), hello.len());
    assert_eq!(walked.plaintext(), hello.len() - 5);

    let mut server = Server::new(server_config(provider, &[64]).unwrap());
    client.read(&server.read(&hello).unwrap()).unwrap();
    let flight = client.send();
    let walked = client.io.plaintext_in(&flight);
    assert!(walked.plaintext() > 0, "{suite:?}");
  }
}
