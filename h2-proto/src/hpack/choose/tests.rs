use super::*;

#[test]
fn the_names_are_those_of_the_static_table() {
  let secret: &[&[u8]] = &[b"authorization", b"proxy-authorization"];
  let always: &[&[u8]] = &[b"cookie"];
  let never: &[&[u8]] = &[
    b"age",
    b"etag",
    b"if-modified-since",
    b"if-none-match",
    b"last-modified",
    b"location",
    b"set-cookie",
  ];
  for index in 1..=static_table::STATIC_TABLE_LEN {
    let (name, _) = static_table::entry(index).expect("it is there");
    let expected = if secret.contains(&name) {
      Choice::Secret
    } else if always.contains(&name) {
      Choice::Always
    } else if never.contains(&name) {
      Choice::Never
    } else {
      Choice::ByUse
    };
    assert_eq!(Choice::by_name(index), expected, "{index}");
    assert_eq!(Choice::is_secret(name), expected == Choice::Secret);
  }
  assert_eq!(Choice::by_name(0), Choice::ByUse);
}

#[test]
fn a_value_that_comes_back_within_thirteen_others_goes_in() {
  // The lower bits of a hash are not looked at.
  let hash = |value: u64| value << 4 | 0xf;
  assert_eq!(Seen::USED.admits(hash(1)), Ok(()));
  for others in 0..=20u64 {
    let mut seen = Seen::default().admits(hash(1)).expect_err("a new one");
    for other in 0..others {
      seen = seen.admits(hash(100 + other)).expect_err("another one");
    }
    let is_known = seen.admits(hash(1)).is_ok();
    assert_eq!(is_known, others <= 13, "{others}");
    assert_ne!(seen, Seen::USED);
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
mod heads {
  use std::{format, string::String, vec, vec::Vec};

  use crate::hpack::{Decoder, Encoder, EntryMeta, IndexingPolicy};

  /// Sends the same heads through a table on the heap and one in slices, and holds what
  /// arrives against them. Returns how many octets each head took, which is the same for
  /// both, and how many entries there are at the end.
  fn octets_of(heads: &[Vec<(&str, String)>]) -> (Vec<usize>, usize) {
    let mut octets = [0u8; 4_096];
    let mut entries = [EntryMeta::default(); 128];
    let slices = Encoder::from_buffers(4_096, &mut octets, &mut entries).expect("they are enough");
    let results = [Encoder::new(4_096), slices].map(|mut encoder| {
      let mut peer = Decoder::new(4_096);
      let mut sizes = Vec::new();
      for head in heads {
        let mut wire = Vec::new();
        let fields = head
          .iter()
          .map(|(name, value)| (name.as_bytes(), value.as_bytes(), IndexingPolicy::Auto));
        encoder
          .encode_block(fields, &mut wire)
          .expect("it goes out");
        let mut arrived = Vec::new();
        let decoded = peer.decode(&wire, |field| {
          let is_secret = matches!(field.name(), b"authorization" | b"proxy-authorization");
          assert_eq!(field.never_index(), is_secret);
          arrived.push((field.name().to_vec(), field.value().to_vec()));
        });
        decoded.expect("it is valid");
        assert_eq!(arrived.len(), head.len());
        for ((name, value), (got_name, got_value)) in head.iter().zip(&arrived) {
          assert_eq!(
            (name.as_bytes(), value.as_bytes()),
            (&got_name[..], &got_value[..])
          );
        }
        sizes.push(wire.len());
      }
      (sizes, encoder.dynamic_table().len())
    });
    let [first, second] = results;
    assert_eq!(first, second);
    first
  }

  #[test]
  fn what_changes_with_each_request_goes_in_once() {
    let count = if cfg!(miri) { 150u64 } else { 300u64 };
    let heads: Vec<_> = (0..count)
      .map(|i| {
        let token = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        vec![
          (":method", "GET".into()),
          (":authority", "api.example.com".into()),
          (":path", format!("/orders?seq={i}")),
          ("authorization", format!("Bearer {token:x}")),
          ("user-agent", "agent/1.0".into()),
          ("x-nonce", format!("{token:016x}")),
          ("x-timestamp", format!("{}", 1_800_000_000 + i)),
          ("content-length", format!("{}", 100 + i)),
          ("etag", format!("\"{token:x}\"")),
        ]
      })
      .collect();
    let (_, entries) = octets_of(&heads);
    // `:authority`, `user-agent`, and the first of `:path`, the two of `x-` and
    // `content-length`. Another one may look as if it came back, once in some thousand.
    assert!((6..=8).contains(&entries), "{entries}");
  }

  #[test]
  fn what_stays_the_same_is_an_index_from_the_second_time_on() {
    let head = || {
      let mut head = vec![
        (":path", "/pkg.Service/Method".into()),
        ("x-id", "the same".into()),
        ("content-length", "42".into()),
      ];
      // A client may cut its cookies into pieces, and all of them go in at once.
      head.extend((0..9).map(|i| ("cookie", format!("name{i}=value"))));
      head
    };
    let (sizes, entries) = octets_of(&[head(), head(), head()]);
    assert_eq!(entries, 12);
    assert_eq!(sizes[1..], [12, 12]);
  }

  #[test]
  fn values_that_take_turns_go_in_after_one_that_never_came_back() {
    let path = |i: usize| vec![(":path", format!("/{i}"))];
    let mut heads = vec![path(100)];
    heads.extend((0..30).map(|i| path(i % 3)));
    let (sizes, entries) = octets_of(&heads);
    assert_eq!(entries, 4);
    assert_eq!(sizes[13..], [1; 18]);
  }

  #[test]
  fn what_takes_more_than_three_quarters_of_the_table_stays_out() {
    let head = |len: usize| vec![("x-large", "a".repeat(len))];
    // The name has seven octets, and an entry takes 32 more.
    let (_, entries) = octets_of(&[head(3_072 - 39)]);
    assert_eq!(entries, 1);
    let (_, entries) = octets_of(&[head(3_072 - 38)]);
    assert_eq!(entries, 0);
  }
}
