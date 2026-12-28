//! 200 MB over a link that loses and swaps datagrams, while the keys change again and
//! again: every octet arrives.

use fulmar_h3::harness;
use h3_tls_diff::{
  Provider, Tls,
  link::{Link, Party, Weather},
  setup::{NAME, Setup},
  watch::{Shared, WatchedClient, WatchedServer},
};
use quinn_proto::{Dir, ReadError, StreamId, WriteError};
use std::{sync::Arc, time::Duration};

mod ring {
  #[test]
  fn keys_change_under_load() {
    super::keys_change_under_load(super::Provider::Ring);
  }
}

mod aws_lc_rs {
  #[test]
  fn keys_change_under_load() {
    super::keys_change_under_load(super::Provider::AwsLcRs);
  }
}

/// How many octets each side sends.
const TOTAL: u64 = 100_000_000;
/// A side that changes the keys does so after this many datagrams.
const DATAGRAMS: u64 = 1_000;

/// The octets of a stream. They repeat after a prime number, so that a piece at the wrong
/// place shows.
struct Pattern(Vec<u8>);

impl Pattern {
  const PERIOD: usize = 65_521;

  fn new() -> Self {
    let octets = (0..Self::PERIOD as u32).map(|n| (n.wrapping_mul(0x9e37_79b1) >> 24) as u8);
    let octets: Vec<u8> = octets.collect();
    Self([octets.as_slice(), &octets].concat())
  }

  /// Some of the octets from `offset` on, and no more than `most`.
  fn at(&self, offset: u64, most: usize) -> &[u8] {
    let start = (offset % Self::PERIOD as u64) as usize;
    &self.0[start..][..most.min(Self::PERIOD)]
  }
}

/// What one side has sent and received.
struct Traffic {
  out: StreamId,
  sent: u64,
  into: Option<StreamId>,
  received: u64,
  is_over: bool,
}

impl Traffic {
  fn new(party: &mut Party) -> Self {
    Self {
      out: party.conn().streams().open(Dir::Uni).unwrap(),
      sent: 0,
      into: None,
      received: 0,
      is_over: false,
    }
  }

  fn write(&mut self, party: &mut Party, pattern: &Pattern) {
    while self.sent < TOTAL {
      let left = usize::try_from(TOTAL - self.sent).unwrap();
      let mut stream = party.conn().send_stream(self.out);
      match stream.write(pattern.at(self.sent, left)) {
        Ok(n) => self.sent += n as u64,
        Err(WriteError::Blocked) => return,
        Err(error) => panic!("{error}"),
      }
      if self.sent == TOTAL {
        stream.finish().unwrap();
      }
    }
  }

  fn read(&mut self, party: &mut Party, pattern: &Pattern) {
    if self.into.is_none() {
      self.into = party.conn().streams().accept(Dir::Uni);
    }
    let Some(id) = self.into.filter(|_| !self.is_over) else {
      return;
    };
    let mut stream = party.conn().recv_stream(id);
    let mut chunks = stream.read(true).unwrap();
    loop {
      match chunks.next(usize::MAX) {
        Ok(Some(chunk)) => {
          assert_eq!(chunk.offset, self.received);
          let mut octets = &chunk.bytes[..];
          while !octets.is_empty() {
            let expected = pattern.at(self.received, octets.len());
            let (piece, rest) = octets.split_at(expected.len());
            assert!(piece == expected, "after {} octets", self.received);
            self.received += piece.len() as u64;
            octets = rest;
          }
        }
        Ok(None) => {
          assert_eq!(self.received, TOTAL);
          self.is_over = true;
          break;
        }
        Err(ReadError::Blocked) => break,
        Err(error) => panic!("{error}"),
      }
    }
    let _ = chunks.finalize();
  }
}

fn keys_change_under_load(provider: Provider) {
  let pattern = Pattern::new();
  let setup = Setup::new(provider);
  let mut seed = 0;
  for tls in [[Tls::Fulmar, Tls::Quinn], [Tls::Quinn, Tls::Fulmar]] {
    for changes in [[true, false], [false, true], [true, true]] {
      seed += 1;
      eprintln!("{tls:?}, changes by {changes:?}, seed {seed}");
      transfer(&setup, tls, changes, seed, &pattern);
    }
  }
  assert_eq!(harness::failed_seals(), 0);
}

/// `changes`: who changes the keys, the client and the server. If both do, they do it in
/// the same moment.
fn transfer(setup: &Setup, tls: [Tls; 2], changes: [bool; 2], seed: u64, pattern: &Pattern) {
  let seen = [Shared::default(), Shared::default()];
  let client = quinn_proto::ClientConfig::new(Arc::new(WatchedClient {
    config: setup.client_config(tls[0])(),
    seen: seen[0].clone(),
  }));
  let [config, _] = setup.server_configs(tls[1]);
  let server = quinn_proto::ServerConfig::with_crypto(Arc::new(WatchedServer {
    config,
    seen: seen[1].clone(),
  }));
  let mut link = Link::new(client, server, NAME);
  link.weather = Some(Weather::new(seed));
  while link.client.connected.is_none() || link.server.connected.is_none() {
    assert!(link.step(link.now + Duration::from_secs(60)));
  }

  let mut client = Traffic::new(&mut link.client);
  let mut server = Traffic::new(&mut link.server);
  let mut changed = [link.client.sent, link.server.sent];
  while !(client.is_over && server.is_over) {
    client.write(&mut link.client, pattern);
    server.write(&mut link.server, pattern);
    let sent = [link.client.sent, link.server.sent];
    if (0..2).any(|side| changes[side] && sent[side] >= changed[side] + DATAGRAMS) {
      changed = sent;
      if changes[0] {
        link.client.conn().force_key_update();
      }
      if changes[1] {
        link.server.conn().force_key_update();
      }
    }
    assert!(link.step(link.now + Duration::from_secs(60)), "a silence");
    client.read(&mut link.client, pattern);
    server.read(&mut link.server, pattern);
    assert_eq!(link.client.lost, None);
    assert_eq!(link.server.lost, None);
  }

  // A datagram takes no more than 1,452 octets of a stream.
  let least = TOTAL / 1_452 / DATAGRAMS;
  let updates = seen.map(|seen| seen.lock().unwrap().updates as u64);
  eprintln!("{:?}, {updates:?} changes", link.now - link.start);
  assert!(
    updates.iter().all(|updates| *updates > least / 2),
    "{updates:?}"
  );
}
