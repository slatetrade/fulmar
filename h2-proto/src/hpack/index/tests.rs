use std::{format, string::String, vec, vec::Vec};

use super::*;
use crate::hpack::{Decoder, HuffmanMode, IndexingPolicy, OwnedDecoder, OwnedEncoder};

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

/// A head whose fields the encoder may index as it likes.
fn head(fields: &[(&str, &str)]) -> Vec<(Field, IndexingPolicy)> {
  let owned = |&(name, value): &(&str, &str)| (name.as_bytes().to_vec(), value.as_bytes().to_vec());
  fields
    .iter()
    .map(|field| (owned(field), IndexingPolicy::Auto))
    .collect()
}

/// An encoder, the decoder of its peer, and what the encoder has written.
struct Pair {
  encoder: OwnedEncoder,
  peer: Decoder<'static>,
  /// Whether the encoder hears where a head begins.
  says_where: bool,
}

impl Pair {
  fn new() -> Self {
    Self::with_faults(Faults::default())
  }

  fn with_faults(faults: Faults) -> Self {
    let mut encoder = OwnedEncoder::new_in(4_096, std::alloc::Global);
    encoder.set_faults(faults);
    Self {
      encoder,
      peer: Decoder::new(4_096),
      says_where: true,
    }
  }

  fn encode(&mut self, fields: &[(Field, IndexingPolicy)]) -> Vec<u8> {
    let mut wire = vec![0u8; 8_192];
    let mut at = 0;
    if self.says_where {
      self.encoder.begin_block();
    }
    for ((name, value), policy) in fields {
      let written = self
        .encoder
        .encode_field(name, value, *policy, &mut wire[at..], |tag| tag);
      at += written.expect("there is room");
    }
    wire.truncate(at);
    wire
  }

  /// Sends a head, and holds what arrives against it. Returns its octets or the
  /// reason the peer disagreed.
  fn try_send(&mut self, fields: &[(Field, IndexingPolicy)]) -> Result<Vec<u8>, String> {
    let wire = self.encode(fields);
    let mut arrived = Vec::new();
    self
      .peer
      .decode(&wire, |field| {
        arrived.push((field.name().to_vec(), field.value().to_vec()));
      })
      .map_err(|err| format!("peer rejected wire: {err:?}"))?;
    let sent: Vec<Field> = fields.iter().map(|(field, _)| field.clone()).collect();
    if arrived != sent {
      return Err(format!("decoded head mismatch: {arrived:?} != {sent:?}"));
    }
    // The encoder may know less than its peer, and nothing else.
    for at in 0..self.encoder.table_len() {
      let entry = self.encoder.table_entry(at);
      if entry != self.peer.dynamic_table().get(at) {
        return Err(format!("table entry {at} diverged from peer"));
      }
    }
    Ok(wire)
  }

  /// Sends a head, and holds what arrives against it. Returns its octets.
  fn send(&mut self, fields: &[(Field, IndexingPolicy)]) -> Vec<u8> {
    self
      .try_send(fields)
      .unwrap_or_else(|err| panic!("the tables are in step: {err}"))
  }

  fn try_send_one(&mut self, name: &[u8], value: &[u8]) -> Result<Vec<u8>, String> {
    let field = (name.to_vec(), value.to_vec());
    self.try_send(&[(field, IndexingPolicy::Index)])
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

fn check_same_hash(faults: Faults) -> Result<(), String> {
  // The hash multiplies the first eight octets with the last ones, after it has mixed
  // each with a factor. So a value that begins with that factor makes nothing of them.
  let name = b"x-id";
  let before = FACTORS[0].to_le_bytes();
  let values: Vec<Vec<u8>> = (0..6)
    .map(|i| [&before[..], format!("value-{i}").as_bytes()].concat())
    .collect();
  for value in &values {
    assert_eq!(key_of(name, value), key_of(name, &values[0]));
  }
  for policy in [IndexingPolicy::Index, IndexingPolicy::Auto] {
    let mut pair = Pair::with_faults(faults);
    for turn in 0..60 {
      let value = &values[turn * turn % values.len()];
      pair.try_send(&[((name.to_vec(), value.clone()), policy)])?;
    }
  }
  Ok(())
}

/// Inserts an entry, evicts it (and also undoes a second entry) without overwriting
/// their places, then sends those fields again.
fn check_stale_place(faults: Faults) -> Result<(), String> {
  let mut pair = Pair::with_faults(faults);
  let target_name = b"x-gone";
  let target_value = b"old-value";
  let target_key = key_of(target_name, target_value);
  let target_field_place = place_of(target_key.field, PLACES);
  let target_name_place = place_of(target_key.name, PLACES);

  pair.try_send_one(target_name, target_value)?;

  // Fill the 4,096-octet table with entries mapped to other places so the target
  // entry is evicted while its number stays behind in its place.
  let pad = "v".repeat(96);
  let mut evicted = 0usize;
  for i in 0u32.. {
    let name = format!("x-fill-{i}");
    let key = key_of(name.as_bytes(), pad.as_bytes());
    if place_of(key.field, PLACES) == target_field_place
      || place_of(key.name, PLACES) == target_name_place
    {
      continue;
    }
    pair.try_send_one(name.as_bytes(), pad.as_bytes())?;
    evicted += 1;
    if evicted == 40 {
      break;
    }
  }
  pair.try_send_one(target_name, target_value)?;

  // Also test a place left behind by `undo`.
  let mark = pair.encoder.mark();
  let _ = pair.encode(&[(
    (b"x-undone".to_vec(), b"val".to_vec()),
    IndexingPolicy::Index,
  )]);
  pair.encoder.undo(mark);
  pair.try_send_one(b"x-undone", b"val")?;
  Ok(())
}

/// Inserts entries into a 4,096-octet table, shrinks it to evict the oldest ones,
/// checks that evicted entries are not indexed while surviving ones stay indexed,
/// and also exercises shrinking to 0 and growing back.
fn check_after_shrink(faults: Faults) -> Result<(), String> {
  let mut pair = Pair::with_faults(faults);
  let entries: Vec<(Vec<u8>, Vec<u8>)> = (0u8..6)
    .map(|i| (format!("x-s-{i}").into_bytes(), vec![b'a' + i; 32]))
    .collect();
  for (name, value) in &entries {
    pair.try_send_one(name, value)?;
  }
  // Each entry is 5 + 32 + 32 = 69 octets; 6 entries = 414 octets.
  // Shrinking to 160 keeps only the two newest entries (indices 4 and 5).
  pair.resize(160);
  // Surviving newest entry must still be sent and decoded cleanly.
  pair.try_send_one(&entries[5].0, &entries[5].1)?;
  // Evicted oldest entry must not be emitted as an indexed reference.
  pair.try_send_one(&entries[0].0, &entries[0].1)?;
  // Shrink to 0 (releases places) and grow back to 4,096.
  pair.resize(0);
  pair.try_send_one(&entries[5].0, &entries[5].1)?;
  pair.resize(4_096);
  pair.try_send_one(&entries[5].0, &entries[5].1)?;
  let indexed = pair.try_send_one(&entries[5].0, &entries[5].1)?;
  if indexed != [0xbe] {
    return Err(format!(
      "expected 1-octet indexed entry [0xbe], got {indexed:x?}"
    ));
  }
  Ok(())
}

/// Sends heads whose second field has another value than the field in its position of the
/// head before it.
fn check_guess(faults: Faults) -> Result<(), String> {
  let mut pair = Pair::with_faults(faults);
  for value in ["1", "1", "2", "3", "1"] {
    pair.try_send(&head(&[("x-first", "same"), ("x-second", value)]))?;
  }
  Ok(())
}

#[test]
fn a_field_with_another_value_is_no_longer_what_its_position_says() {
  check_guess(Faults::default()).expect("a guess is compared");
}

#[test]
fn fields_with_the_same_hash_are_told_apart() {
  check_same_hash(Faults::default()).expect("same hash entries are told apart");
}

#[test]
fn a_place_for_a_gone_entry_is_ignored() {
  check_stale_place(Faults::default()).expect("stale place is ignored");
}

#[test]
fn a_smaller_table_drops_evicted_entries() {
  check_after_shrink(Faults::default()).expect("shrunk table drops evicted entries");
}

#[test]
fn each_planted_fault_turns_its_index_test_red() {
  let stale = check_stale_place(Faults {
    stale_place: true,
    ..Faults::default()
  });
  assert!(stale.is_err(), "stale_place fault must turn the test red");

  let same_hash = check_same_hash(Faults {
    same_hash: true,
    ..Faults::default()
  });
  assert!(same_hash.is_err(), "same_hash fault must turn the test red");

  let shrink = check_after_shrink(Faults {
    after_shrink: true,
    ..Faults::default()
  });
  assert!(shrink.is_err(), "after_shrink fault must turn the test red");

  let guess = check_guess(Faults {
    any_guess: true,
    ..Faults::default()
  });
  assert!(guess.is_err(), "any_guess fault must turn the test red");
}

#[test]
fn a_new_date_is_all_that_an_answer_searches_for() {
  let mut pair = Pair::new();
  // The first head searches for three fields, and the first one of each second for one.
  for (second, searched) in [(0, 3), (1, 4), (2, 5), (3, 6)] {
    let date = format!("Sat, 02 Jan 2027 10:00:0{second} GMT");
    let answer = head(&[
      (":status", "200"),
      ("date", date.as_str()),
      ("content-length", "400"),
      ("content-type", "text/plain"),
    ]);
    for _ in 0..10 {
      pair.send(&answer);
    }
    assert_eq!(pair.encoder.searched(), searched, "second {second}");
  }
}

#[test]
fn trailers_do_not_take_the_positions_of_a_head() {
  let mut pair = Pair::new();
  for _ in 0..10 {
    pair.send(&head(&[
      (":status", "200"),
      ("content-type", "application/grpc"),
      ("server", "a"),
    ]));
    pair.send(&head(&[("grpc-status", "0")]));
  }
  assert_eq!(pair.encoder.searched(), 3, "each field once");
}

#[test]
fn a_field_behind_the_last_position_is_behind_the_field_before_it() {
  let mut pair = Pair::new();
  let names: Vec<String> = (0..20).map(|i| format!("x-{i}")).collect();
  let fields: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "v")).collect();
  for _ in 0..10 {
    pair.send(&head(&fields));
  }
  assert_eq!(pair.encoder.searched(), 20, "each field once");
}

#[test]
fn a_head_that_is_taken_back_leaves_the_positions_alone() {
  let mut pair = Pair::new();
  let answer = head(&[("x-first", "1"), ("x-second", "2")]);
  pair.send(&answer);
  let mark = pair.encoder.mark();
  pair.encode(&head(&[("x-third", "3"), ("x-fourth", "4")]));
  pair.encoder.undo(mark);
  pair.send(&answer);
  assert_eq!(pair.encoder.searched(), 2, "each field once");
}

#[test]
fn a_status_arrives_whatever_waits_in_front_of_it() {
  for policy in [
    IndexingPolicy::Auto,
    IndexingPolicy::Index,
    IndexingPolicy::WithoutIndexing,
    IndexingPolicy::NeverIndex,
  ] {
    let mut pair = Pair::new();
    for status in 100..600 {
      let has_update = status % 2 == 0;
      if has_update {
        pair.resize(if status % 4 == 0 { 4_096 } else { 256 });
      }
      let value = format!("{status}").into_bytes();
      let wire = pair.send(&[((b":status".to_vec(), value), policy)]);
      if policy == IndexingPolicy::NeverIndex && !has_update {
        assert_eq!(wire[0], 0x18, "a literal that nobody may index");
      }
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

#[test]
fn shrink_to_fit_preserves_entries_and_reclaims_memory() {
  for huffman in [HuffmanMode::Always, HuffmanMode::Never, HuffmanMode::Auto] {
    for table_size in [0u32, 64, 4_096] {
      let mut encoder = OwnedEncoder::new_in(table_size, std::alloc::Global);
      encoder.set_huffman_mode(huffman);
      encoder
        .set_peer_max_table_size(table_size)
        .expect("peer max");
      let mut decoder = OwnedDecoder::new_in(table_size, 65_536, std::alloc::Global);
      decoder
        .set_protocol_max_size(table_size)
        .expect("protocol max");

      let heads: Vec<Vec<(Field, IndexingPolicy)>> = vec![
        vec![
          (
            (b"x-a".to_vec(), b"alpha-value".to_vec()),
            IndexingPolicy::Index,
          ),
          (
            (b"x-b".to_vec(), b"~~~~raw~~~~".to_vec()),
            IndexingPolicy::Index,
          ),
          ((b"".to_vec(), b"".to_vec()), IndexingPolicy::Index),
        ],
        vec![
          (
            (b"x-a".to_vec(), b"alpha-value".to_vec()),
            IndexingPolicy::Auto,
          ),
          (
            (b"x-c".to_vec(), b"third-header-val".to_vec()),
            IndexingPolicy::Index,
          ),
          (
            (b"x-d".to_vec(), b"fourth-val".to_vec()),
            IndexingPolicy::Index,
          ),
        ],
        vec![
          (
            (b"x-b".to_vec(), b"~~~~raw~~~~".to_vec()),
            IndexingPolicy::Auto,
          ),
          (
            (b"x-e".to_vec(), b"evict-and-wrap-ring-around".to_vec()),
            IndexingPolicy::Index,
          ),
        ],
        vec![
          (
            (b"x-c".to_vec(), b"third-header-val".to_vec()),
            IndexingPolicy::Auto,
          ),
          (
            (b"x-a".to_vec(), b"alpha-value".to_vec()),
            IndexingPolicy::Auto,
          ),
          (
            (b"x-f".to_vec(), b"after-wakeup".to_vec()),
            IndexingPolicy::Index,
          ),
        ],
      ];

      for head in &heads {
        encoder.ensure_places();
        let mut wire = vec![0u8; 8_192];
        let mut at = 0;
        for ((name, value), policy) in head {
          let n = encoder
            .encode_field(name, value, *policy, &mut wire[at..], |tag| tag)
            .expect("encode");
          at += n;
        }
        let mut decoded = Vec::new();
        decoder
          .decode(&wire[..at], |field, tag| {
            decoded.push((field.name().to_vec(), field.value().to_vec()));
            tag
          })
          .expect("decode");
        let sent: Vec<Field> = head.iter().map(|(f, _)| f.clone()).collect();
        assert_eq!(decoded, sent);

        let before_enc: Vec<_> = (0..encoder.table_len())
          .map(|i| {
            let (n, v) = encoder.table_entry(i).expect("enc entry");
            (n.to_vec(), v.to_vec())
          })
          .collect();
        let before_dec: Vec<_> = (0..decoder.table_len())
          .map(|i| {
            let (n, v) = decoder.table_entry(i).expect("dec entry");
            (n.to_vec(), v.to_vec())
          })
          .collect();
        assert_eq!(before_enc, before_dec);

        encoder.shrink_to_fit();
        decoder.shrink_to_fit();

        assert_eq!(
          encoder.capacities(),
          (encoder.live_octets(), encoder.table_len(), 0),
          "huffman={huffman:?} table_size={table_size}"
        );
        assert_eq!(
          decoder.capacities(),
          (decoder.live_octets(), decoder.table_len(), 0),
          "huffman={huffman:?} table_size={table_size}"
        );
        let after_enc: Vec<_> = (0..encoder.table_len())
          .map(|i| {
            let (n, v) = encoder.table_entry(i).expect("enc entry after shrink");
            (n.to_vec(), v.to_vec())
          })
          .collect();
        let after_dec: Vec<_> = (0..decoder.table_len())
          .map(|i| {
            let (n, v) = decoder.table_entry(i).expect("dec entry after shrink");
            (n.to_vec(), v.to_vec())
          })
          .collect();
        assert_eq!(after_enc, before_enc);
        assert_eq!(after_dec, before_dec);
      }

      // After waking up with live entries, `ensure_places` brings places back once.
      if table_size >= 64 && encoder.table_len() > 0 {
        encoder.ensure_places();
        assert_eq!(encoder.capacities().2, places_for(table_size));
        let mut wire = vec![0u8; 256];
        let n = encoder
          .encode_field(
            b"x-lookup-miss",
            b"val",
            IndexingPolicy::WithoutIndexing,
            &mut wire,
            |tag| tag,
          )
          .expect("encode");
        assert!(n > 0);
        assert_eq!(encoder.capacities().2, places_for(table_size));
      }
    }
  }

  // A table whose only live entry is empty `("", "")` releases octets to 0
  // while keeping the 1 metadata slot intact and usable on the next insert.
  let mut enc = OwnedEncoder::new_in(64, std::alloc::Global);
  enc.set_peer_max_table_size(64).expect("peer max");
  let mut dec = OwnedDecoder::new_in(64, 65_536, std::alloc::Global);
  dec.set_protocol_max_size(64).expect("protocol max");
  let mut wire = [0u8; 64];
  let n = enc
    .encode_field(b"", b"", IndexingPolicy::Index, &mut wire, |tag| tag)
    .expect("empty entry");
  dec.decode(&wire[..n], |_, tag| tag).expect("decode empty");
  enc.shrink_to_fit();
  dec.shrink_to_fit();
  assert_eq!(enc.capacities(), (0, 1, 0));
  assert_eq!(dec.capacities(), (0, 1, 0));
  assert_eq!(enc.table_entry(0), Some((&b""[..], &b""[..])));
  assert_eq!(dec.table_entry(0), Some((&b""[..], &b""[..])));
  let n = enc
    .encode_field(b"x-after", b"ok", IndexingPolicy::Index, &mut wire, |tag| {
      tag
    })
    .expect("after empty");
  let mut got = Vec::new();
  dec
    .decode(&wire[..n], |f, tag| {
      got.push((f.name().to_vec(), f.value().to_vec()));
      tag
    })
    .expect("decode after empty");
  assert_eq!(got, vec![(b"x-after".to_vec(), b"ok".to_vec())]);

  // Fixed-memory tables (`take_all`) ignore `shrink_to_fit`.
  let mut enc = OwnedEncoder::new_in(4_096, std::alloc::Global);
  let mut dec = OwnedDecoder::new_in(4_096, 65_536, std::alloc::Global);
  enc.take_all().expect("enc take_all");
  dec.take_all().expect("dec take_all");
  let enc_before = enc.capacities();
  let dec_before = dec.capacities();
  enc.shrink_to_fit();
  dec.shrink_to_fit();
  assert_eq!(enc.capacities(), enc_before);
  assert_eq!(dec.capacities(), dec_before);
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

  const MAX_HEAD_FIELDS: usize = if cfg!(miri) { 6 } else { 14 };
  const MAX_STEPS: usize = if cfg!(miri) { 10 } else { 40 };

  fn step() -> impl Strategy<Value = Step> {
    let head = prop::collection::vec((0usize..13, 0usize..6, policy()), 1..=MAX_HEAD_FIELDS);
    let sizes = vec![0u32, 40, 200, 256, 1_000, 4_096];
    prop_oneof![
      8 => (head, prop::bool::weighted(0.75)).prop_map(|(head, sent)| Step::Head(head, sent)),
      1 => prop::sample::select(sizes).prop_map(Step::Resize),
    ]
  }

  /// Six names that share a place with all their values, and seven that rules know.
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
    let statuses = ["200", "404", "201", "20", "2000", ""].map(String::from);
    fields.push((":status".into(), statuses.into()));
    fields
  }

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 1 } else { 256 },
      ..ProptestConfig::default()
    })]

    // Whatever the places have forgotten or still lead to, the peer reads the head that
    // was meant.
    #[test]
    fn the_peer_reads_the_head_that_was_meant(
      start in prop::sample::select(vec![0usize, 65_500, usize::MAX - 30]),
      says_where in prop::bool::weighted(0.75),
      steps in prop::collection::vec(step(), 1..=MAX_STEPS),
    ) {
      let fields = fields();
      let mut pair = Pair::new();
      pair.says_where = says_where;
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

    // Calling `shrink_to_fit` between any two heads preserves every entry,
    // keeps encoder and decoder synchronized with Huffman and without, and
    // leaves both tables holding only their live content.
    #[test]
    fn shrink_to_fit_between_any_two_heads_keeps_tables_in_step(
      table_size in prop::sample::select(vec![0u32, 64, 4_096]),
      huffman in prop::sample::select(vec![
        HuffmanMode::Always,
        HuffmanMode::Never,
        HuffmanMode::Auto,
      ]),
      steps in prop::collection::vec(
        (
          prop::collection::vec((0usize..12, 0usize..6, policy()), 1..=MAX_HEAD_FIELDS),
          any::<bool>(),
          any::<bool>(),
        ),
        1..=MAX_STEPS,
      ),
    ) {
      let fields = fields();
      let mut encoder = OwnedEncoder::new_in(table_size, std::alloc::Global);
      encoder.set_huffman_mode(huffman);
      encoder.set_peer_max_table_size(table_size).expect("peer max");
      let mut decoder = OwnedDecoder::new_in(table_size, 65_536, std::alloc::Global);
      decoder.set_protocol_max_size(table_size).expect("protocol max");

      for (head, shrink_enc, shrink_dec) in steps {
        encoder.ensure_places();
        let head: Vec<(Field, IndexingPolicy)> = head
          .into_iter()
          .map(|(name, value, policy)| {
            let (name, values) = &fields[name];
            let field = (name.as_bytes().to_vec(), values[value].as_bytes().to_vec());
            (field, policy)
          })
          .collect();
        let mut wire = vec![0u8; 8_192];
        let mut at = 0;
        for ((name, value), policy) in &head {
          let written = encoder
            .encode_field(name, value, *policy, &mut wire[at..], |tag| tag)
            .expect("encode");
          at += written;
        }
        let mut arrived = Vec::new();
        decoder
          .decode(&wire[..at], |field, tag| {
            arrived.push((field.name().to_vec(), field.value().to_vec()));
            tag
          })
          .expect("decode");
        let sent: Vec<Field> = head.iter().map(|(field, _)| field.clone()).collect();
        prop_assert_eq!(arrived, sent);
        prop_assert_eq!(encoder.table_len(), decoder.table_len());

        if shrink_enc {
          encoder.shrink_to_fit();
          prop_assert_eq!(
            encoder.capacities(),
            (encoder.live_octets(), encoder.table_len(), 0)
          );
        }
        if shrink_dec {
          decoder.shrink_to_fit();
          prop_assert_eq!(
            decoder.capacities(),
            (decoder.live_octets(), decoder.table_len(), 0)
          );
        }
        for i in 0..encoder.table_len() {
          prop_assert_eq!(encoder.table_entry(i), decoder.table_entry(i));
        }
      }
    }
  }
}
