use std::{format, string::String, vec, vec::Vec};

use super::*;
use crate::hpack::{Decoder, IndexingPolicy, OwnedEncoder};

type Field = (Vec<u8>, Vec<u8>);

/// How many places a table of 4,096 octets has.
const PLACES: usize = places_for(4_096);

fn key_of(name: &[u8], value: &[u8]) -> Key {
  Key::new(static_table::find_name(name).unwrap_or(0), name, value)
}

/// The first `count` names, and as many values for each, that all lead to the first
/// place.
fn in_one_place(count: usize) -> Vec<(String, Vec<String>)> {
  let leads_there = |hash| place_of(hash, PLACES) == 0;
  let names = (0..)
    .map(|i| format!("x-{i}"))
    .filter(|name| leads_there(key_of(name.as_bytes(), b"").name));
  names
    .take(count)
    .map(|name| {
      let values = (0..)
        .map(|i| format!("{i}"))
        .filter(|value| leads_there(key_of(name.as_bytes(), value.as_bytes()).field))
        .take(count)
        .collect();
      (name, values)
    })
    .collect()
}

/// An encoder, the decoder of its peer, and what the encoder has written.
struct Pair {
  encoder: OwnedEncoder,
  peer: Decoder<'static>,
}

impl Pair {
  fn new() -> Self {
    Self {
      encoder: OwnedEncoder::new_in(4_096, std::alloc::Global),
      peer: Decoder::new(4_096),
    }
  }

  fn encode(&mut self, fields: &[(Field, IndexingPolicy)]) -> Vec<u8> {
    let mut wire = vec![0u8; 8_192];
    let mut at = 0;
    for ((name, value), policy) in fields {
      let written = self
        .encoder
        .encode_field(name, value, *policy, &mut wire[at..], |tag| tag);
      at += written.expect("there is room");
    }
    wire.truncate(at);
    wire
  }

  /// Sends a head, and holds what arrives against it. Returns its octets.
  fn send(&mut self, fields: &[(Field, IndexingPolicy)]) -> Vec<u8> {
    let wire = self.encode(fields);
    let mut arrived = Vec::new();
    let decoded = self.peer.decode(&wire, |field| {
      arrived.push((field.name().to_vec(), field.value().to_vec()));
    });
    decoded.expect("the tables are in step");
    let sent: Vec<Field> = fields.iter().map(|(field, _)| field.clone()).collect();
    assert_eq!(arrived, sent);
    // The encoder may know less than its peer, and nothing else.
    for at in 0..self.encoder.table_len() {
      let entry = self.encoder.table_entry(at);
      assert_eq!(entry, self.peer.dynamic_table().get(at));
    }
    wire
  }

  fn send_one(&mut self, name: &[u8], value: &[u8]) -> Vec<u8> {
    let field = (name.to_vec(), value.to_vec());
    self.send(&[(field, IndexingPolicy::Index)])
  }

  fn resize(&mut self, size: u32) {
    self
      .encoder
      .set_peer_max_table_size(size)
      .expect("there is memory");
    self
      .peer
      .set_protocol_max_size(size)
      .expect("there is memory");
  }
}

#[test]
fn every_octet_counts() {
  let mut octets: Vec<u8> = (0..48).map(|i| b'a' + i % 26).collect();
  for len in 0..=octets.len() {
    let as_value = Key::new(0, b"name", &octets[..len]);
    let as_name = Key::new(0, &octets[..len], b"value");
    assert_eq!(as_value, Key::new(0, b"name", &octets[..len]));
    for at in 0..len {
      octets[at] ^= 0x20;
      let other = Key::new(0, b"name", &octets[..len]);
      assert_eq!(other.name, as_value.name);
      assert_ne!(other.field, as_value.field, "{at} of {len}");
      let other = Key::new(0, &octets[..len], b"value");
      assert_ne!(other.name, as_name.name, "{at} of {len}");
      assert_ne!(other.field, as_name.field, "{at} of {len}");
      octets[at] ^= 0x20;
    }
    if len > 0 {
      let shorter = Key::new(0, b"name", &octets[..len - 1]);
      assert_ne!(shorter.field, as_value.field, "{len}");
    }
  }
}

#[test]
fn fields_with_the_same_hash_are_told_apart() {
  // The hash multiplies the first eight octets with the last ones, after it has mixed
  // in what it knew before. So a value that begins with just that makes it nothing.
  let name = b"x-id";
  let [first, _] = FACTORS;
  let before = fold(key_of(name, b"").name ^ 15, first).to_le_bytes();
  let values: Vec<Vec<u8>> = (0..6)
    .map(|i| [&before[..], format!("value-{i}").as_bytes()].concat())
    .collect();
  for value in &values {
    assert_eq!(key_of(name, value), key_of(name, &values[0]));
  }
  for policy in [IndexingPolicy::Index, IndexingPolicy::Auto] {
    let mut pair = Pair::new();
    for turn in 0..60 {
      let value = &values[turn * turn % values.len()];
      pair.send(&[((name.to_vec(), value.clone()), policy)]);
    }
  }
}

#[test]
fn a_place_forgets_the_oldest_entry_and_the_field_goes_in_again() {
  let fields = in_one_place(3);
  let (name, values) = &fields[0];
  let mut pair = Pair::new();
  let first = pair.send_one(name.as_bytes(), values[0].as_bytes());
  assert_eq!(first[0], 0x40, "a literal with its name, which goes in");
  assert_eq!(pair.send_one(name.as_bytes(), values[0].as_bytes()), [0xbe]);
  // Each of them leaves two numbers in the same place.
  pair.send_one(fields[1].0.as_bytes(), fields[1].1[0].as_bytes());
  assert_eq!(pair.send_one(name.as_bytes(), values[0].as_bytes()), [0xbf]);
  pair.send_one(fields[2].0.as_bytes(), fields[2].1[0].as_bytes());
  assert_eq!(pair.encoder.table_len(), 3);
  let again = pair.send_one(name.as_bytes(), values[0].as_bytes());
  assert_eq!(again, first);
  assert_eq!(pair.encoder.table_len(), 4);
  assert_eq!(pair.send_one(name.as_bytes(), values[0].as_bytes()), [0xbe]);
}

#[test]
fn a_larger_table_still_finds_its_entries() {
  let mut pair = Pair::new();
  pair.resize(256);
  let field = |i: u8| (vec![b'x', b'-', b'a' + i], vec![b'0' + i]);
  for i in 0..5 {
    let (name, value) = field(i);
    pair.send_one(&name, &value);
  }
  pair.resize(4_096);
  // The announcement of the new size goes first, and this entry brings more places.
  pair.send_one(b"x-new", b"value");
  assert_eq!(pair.encoder.table_len(), 6);
  for i in 0..5 {
    let (name, value) = field(i);
    // Index 62 is the newest entry.
    let expected = 0x80 | (62 + 5 - i);
    assert_eq!(pair.send_one(&name, &value), [expected]);
  }
}

#[test]
fn a_number_that_comes_round_again_leads_to_the_right_entry() {
  let field = |i: u32| {
    let name = format!("x-{}", i % 7);
    let value = format!("{}", i % 30);
    (
      (name.into_bytes(), value.into_bytes()),
      IndexingPolicy::Index,
    )
  };
  for start in [u16::MAX as usize - 40, usize::MAX - 40] {
    let mut pair = Pair::new();
    pair.encoder.start_at(start);
    let mut indices = 0;
    for i in 0..200 {
      let wire = pair.send(&[field(i * i)]);
      indices += usize::from(wire.len() == 1);
    }
    assert!(indices > 100, "{indices}");
  }
}

#[cfg(feature = "std")]
mod prop_tests {
  use proptest::prelude::*;

  use super::*;

  #[derive(Debug, Clone)]
  enum Step {
    /// Which names, values and policies the head has, and whether it is sent. If not,
    /// it is taken back.
    Head(Vec<(usize, usize, IndexingPolicy)>, bool),
    /// What the peer allows from now on.
    Resize(u32),
  }

  fn policy() -> impl Strategy<Value = IndexingPolicy> {
    prop_oneof![
      6 => Just(IndexingPolicy::Auto),
      6 => Just(IndexingPolicy::Index),
      1 => Just(IndexingPolicy::WithoutIndexing),
      1 => Just(IndexingPolicy::NeverIndex),
    ]
  }

  fn step() -> impl Strategy<Value = Step> {
    let head = prop::collection::vec((0usize..12, 0usize..6, policy()), 1..=14);
    let sizes = vec![0u32, 40, 200, 256, 1_000, 4_096];
    prop_oneof![
      8 => (head, prop::bool::weighted(0.75)).prop_map(|(head, sent)| Step::Head(head, sent)),
      1 => prop::sample::select(sizes).prop_map(Step::Resize),
    ]
  }

  /// Six names that share a place with all their values, and six that rules know.
  fn fields() -> Vec<(String, Vec<String>)> {
    let mut fields = in_one_place(6);
    for name in [
      ":path",
      ":method",
      "authorization",
      "cookie",
      "etag",
      "user-agent",
    ] {
      let mut values: Vec<String> = (0..4).map(|i| format!("{i}")).collect();
      values.push("GET".into());
      // It pushes others out, or is too large itself.
      values.push("long ".repeat(60));
      fields.push((name.into(), values));
    }
    fields
  }

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 4 } else { 256 },
      ..ProptestConfig::default()
    })]

    // Whatever the places have forgotten or still lead to, the peer reads the head that
    // was meant.
    #[test]
    fn the_peer_reads_the_head_that_was_meant(
      start in prop::sample::select(vec![0usize, 65_500, usize::MAX - 30]),
      steps in prop::collection::vec(step(), 1..=40),
    ) {
      let fields = fields();
      let mut pair = Pair::new();
      pair.encoder.start_at(start);
      for step in steps {
        match step {
          Step::Resize(size) => pair.resize(size),
          Step::Head(head, is_sent) => {
            let head: Vec<(Field, IndexingPolicy)> = head
              .into_iter()
              .map(|(name, value, policy)| {
                let (name, values) = &fields[name];
                let field = (name.as_bytes().to_vec(), values[value].as_bytes().to_vec());
                (field, policy)
              })
              .collect();
            if is_sent {
              pair.send(&head);
            } else {
              let mark = pair.encoder.mark();
              pair.encode(&head);
              pair.encoder.undo(mark);
            }
          }
        }
      }
    }
  }
}
