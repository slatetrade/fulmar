use std::{collections::BTreeMap, vec::Vec};

use proptest::prelude::*;

use super::*;

fn sid(n: u32) -> StreamId {
  StreamId::new(n).expect("valid stream id")
}

/// Asks for a place and takes it, as a connection does.
fn open(store: &mut StreamStore<u32>, id: u32, stream: u32) -> bool {
  store.has_place() && store.insert(sid(id), stream)
}

#[test]
fn a_stream_keeps_its_slot_until_it_ends() {
  let mut store = StreamStore::new_in(100, Global);
  assert!(store.is_empty());
  assert_eq!(store.get(sid(1)), None);
  assert_eq!(store.remove(sid(1)), None);
  for id in (1..=21).step_by(2) {
    assert!(open(&mut store, id, id * 10));
  }
  assert_eq!(store.len(), 11);
  assert_eq!(store.get(sid(5)), Some(&50));
  *store.get_mut(sid(5)).expect("stream 5") += 5;
  assert_eq!(store.remove(sid(5)), Some(55));
  assert_eq!(store.remove(sid(5)), None);
  assert_eq!(store.get(sid(5)), None);
  assert_eq!(store.get_mut(sid(5)), None);
  // Between two that are there, and behind the last.
  assert_eq!(store.get(sid(4)), None);
  assert_eq!(store.get(sid(23)), None);

  let slots = store.slots.len();
  assert!(open(&mut store, 23, 230));
  assert_eq!(store.slots.len(), slots);
  let mut all: Vec<(u32, u32)> = store.iter_mut().map(|(id, s)| (id.get(), *s)).collect();
  all.sort_unstable();
  let want: Vec<(u32, u32)> = (1..=23)
    .step_by(2)
    .filter(|&id| id != 5)
    .map(|id| (id, id * 10))
    .collect();
  assert_eq!(all, want);
}

#[test]
fn an_identifier_that_does_not_rise_is_not_taken() {
  let mut store = StreamStore::new_in(4, Global);
  assert!(open(&mut store, 5, 0));
  assert!(!open(&mut store, 5, 1));
  assert!(!open(&mut store, 3, 1));
  assert_eq!(store.len(), 1);
  assert_eq!(store.get(sid(5)), Some(&0));
  assert_eq!(store.get(sid(3)), None);
}

#[test]
fn a_store_holds_no_more_than_its_bound() {
  let mut none = StreamStore::<u32>::new_in(0, Global);
  assert!(!none.has_place());
  assert!(!none.insert(sid(1), 0));

  let mut store = StreamStore::new_in(3, Global);
  for id in [1, 3, 5] {
    assert!(open(&mut store, id, id));
  }
  assert!(!store.has_place());
  assert!(!store.insert(sid(7), 7));
  assert_eq!(store.len(), 3);
  assert_eq!(store.remove(sid(3)), Some(3));
  assert!(open(&mut store, 7, 7));
  assert!(!store.has_place());
}

#[test]
fn a_stream_that_stays_does_not_make_the_list_grow() {
  // The first stream lives on while many come and go behind it, so the front of
  // the list never moves.
  let mut store = StreamStore::new_in(1_000, Global);
  assert!(open(&mut store, 1, 0));
  let many = if cfg!(miri) { 60 } else { 10_000 };
  for id in (3..).step_by(2).take(many) {
    assert!(open(&mut store, id, id));
    assert_eq!(store.get(sid(1)), Some(&0));
    assert_eq!(store.remove(sid(id)), Some(id));
  }
  assert_eq!(store.list.len(), FIRST);
  assert_eq!(store.slots.len(), FIRST);
  assert!(store.listed() <= FIRST);
}

#[test]
fn draining_goes_in_the_order_of_the_identifiers() {
  let mut store = StreamStore::new_in(100, Global);
  for id in (1..=41).step_by(2) {
    assert!(open(&mut store, id, id));
  }
  // The slots of these are used again by the last ones.
  for id in [9, 1, 33] {
    assert_eq!(store.remove(sid(id)), Some(id));
  }
  for id in [43, 45, 47] {
    assert!(open(&mut store, id, id));
  }
  let mut gone = Vec::new();
  store.drain_where(
    |id, _| id.get() > 30,
    |id, stream| {
      assert_eq!(id.get(), stream);
      gone.push(stream);
    },
  );
  assert_eq!(gone, [31, 35, 37, 39, 41, 43, 45, 47]);
  assert_eq!(store.len(), 13);
  store.drain_where(|_, _| true, |_, _| {});
  assert!(store.is_empty());
  assert_eq!(store.listed(), 0);
}

#[derive(Debug, Clone)]
enum Step {
  /// Opens a stream that many identifiers on.
  Open(u32),
  /// Ends one of those that live.
  End(prop::sample::Index),
  /// Ends those above one that lives.
  EndAbove(prop::sample::Index),
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 8 } else { 128 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn a_store_does_what_a_map_does(
    most in 1usize..=20,
    steps in prop::collection::vec(
      prop_oneof![
        8 => (0u32..=3).prop_map(Step::Open),
        6 => any::<prop::sample::Index>().prop_map(Step::End),
        1 => any::<prop::sample::Index>().prop_map(Step::EndAbove),
      ],
      1..=200,
    ),
  ) {
    let mut store = StreamStore::new_in(most, Global);
    let mut map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut next = 1;
    for (number, step) in (0u32..).zip(steps) {
      match step {
        Step::Open(skipped) => {
          next += 2 * skipped;
          let opened = open(&mut store, next, number);
          prop_assert_eq!(opened, map.len() < most);
          if opened {
            map.insert(next, number);
            next += 2;
          }
        }
        Step::End(which) if !map.is_empty() => {
          let id = *which.get(&map.keys().copied().collect::<Vec<_>>());
          prop_assert_eq!(store.remove(sid(id)), map.remove(&id));
        }
        Step::EndAbove(which) if !map.is_empty() => {
          let last = *which.get(&map.keys().copied().collect::<Vec<_>>());
          let mut gone = Vec::new();
          store.drain_where(|id, _| id.get() > last, |id, stream| gone.push((id.get(), stream)));
          let above: Vec<(u32, u32)> = map.split_off(&(last + 1)).into_iter().collect();
          prop_assert_eq!(gone, above);
        }
        Step::End(_) | Step::EndAbove(_) => {}
      }
      prop_assert_eq!(store.len(), map.len());
      prop_assert_eq!(store.is_empty(), map.is_empty());
      prop_assert!(store.slots.len() <= most);
      prop_assert!(store.list.len() <= 2 * most);
      let mut all: Vec<(u32, u32)> = store.iter_mut().map(|(id, s)| (id.get(), *s)).collect();
      all.sort_unstable();
      prop_assert_eq!(all, map.iter().map(|(&id, &s)| (id, s)).collect::<Vec<_>>());
      for (&id, stream) in &map {
        prop_assert_eq!(store.get(sid(id)), Some(stream));
      }
    }
    for id in (1..next + 4).step_by(2) {
      prop_assert_eq!(store.get(sid(id)), map.get(&id));
    }
  }
}
