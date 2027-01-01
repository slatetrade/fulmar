use super::*;
use proptest::{collection::vec, prelude::*};
use std::collections::{HashMap, HashSet};

fn sid(raw: u32) -> StreamId {
  StreamId::new(raw).expect("valid stream id")
}

#[test]
fn an_old_key_finds_nothing() {
  let mut table = Streams::new();
  let k1 = table.insert(10u32).unwrap();
  table.bind(k1, sid(1));
  assert_eq!(table.id(k1), Some(sid(1)));
  assert_eq!(table.find(sid(1)), Some(k1));
  assert_eq!(table.at(k1.index()), Some(k1));

  assert_eq!(table.remove(k1), Some(10));
  assert_eq!(table.find(sid(1)), None);
  assert_eq!(table.at(k1.index()), None);

  let k2 = table.insert(20u32).unwrap();
  assert_eq!(k2.index(), k1.index());
  assert_ne!(k2, k1);
  table.bind(k2, sid(3));

  // Every call on the old key `k1`, a fabricated future generation, and an out-of-range index
  // finds nothing and never panics or disturbs `k2`.
  for stale in [k1, StreamKey::new(k1.index(), 99), StreamKey::new(999, 0)] {
    assert_eq!(table.get(stale), None);
    assert_eq!(table.get_mut(stale), None);
    assert_eq!(table.id(stale), None);
    assert_eq!(table.remove(stale), None);
    assert!(!table.vacate(stale));
    table.unbind(stale);
    table.bind(stale, sid(5));
    assert_eq!(table.find(sid(5)), None);
  }
  assert_eq!(table.at(k1.index()), Some(k2));
  assert_eq!(table.get(k2), Some(&20));
  assert_eq!(table.id(k2), Some(sid(3)));
  assert_eq!(table.find(sid(3)), Some(k2));

  // Stale keys also stay dead after emptying, shrinking, and inserting at index 0 again.
  assert_eq!(table.remove(k2), Some(20));
  table.shrink();
  assert_eq!(table.capacities(), (0, 0));
  let k3 = table.insert(30u32).unwrap();
  assert_eq!(k3.index(), 0);
  assert_ne!(k3, k1);
  assert_ne!(k3, k2);
  assert_eq!(table.get(k1), None);
  assert_eq!(table.get(k2), None);
  assert_eq!(table.get(k3), Some(&30));
}

#[derive(Debug, Clone)]
enum TableOp {
  Insert(u64),
  Bind(usize, u32),
  BindStale(usize, u32),
  Unbind(usize),
  Remove(usize),
  Vacate(usize),
  Mutate(usize, u64),
  Shrink,
}

fn table_op_strategy() -> impl Strategy<Value = TableOp> {
  prop_oneof![
    4 => any::<u64>().prop_map(TableOp::Insert),
    5 => (0usize..=40, (0u32..=24).prop_map(|k| k * 2 + 1)).prop_map(|(k, id)| TableOp::Bind(k, id)),
    1 => (0usize..=20, (0u32..=24).prop_map(|k| k * 2 + 1)).prop_map(|(k, id)| TableOp::BindStale(k, id)),
    3 => (0usize..=40).prop_map(TableOp::Unbind),
    3 => (0usize..=40).prop_map(TableOp::Remove),
    3 => (0usize..=40).prop_map(TableOp::Vacate),
    2 => (0usize..=40, any::<u64>()).prop_map(|(k, v)| TableOp::Mutate(k, v)),
    1 => Just(TableOp::Shrink),
  ]
}

proptest! {
  #[test]
  fn ids_and_keys_agree(ops in vec(table_op_strategy(), 1..=160)) {
    let mut table = Streams::new();
    let mut slots: HashMap<StreamKey, u64> = HashMap::new();
    let mut key_to_id: HashMap<StreamKey, StreamId> = HashMap::new();
    let mut id_to_key: HashMap<StreamId, StreamKey> = HashMap::new();
    let mut live_keys: Vec<StreamKey> = Vec::new();
    let mut stale_keys: Vec<StreamKey> = Vec::new();
    let mut seen_ids: HashSet<StreamId> = HashSet::new();

    for op in ops {
      match op {
        TableOp::Insert(val) => {
          let key = table.insert(val).unwrap();
          prop_assert!(!slots.contains_key(&key));
          slots.insert(key, val);
          live_keys.push(key);
        }
        TableOp::Bind(pick, raw_id) => {
          if !live_keys.is_empty() {
            let key = live_keys[pick % live_keys.len()];
            let id = sid(raw_id);
            seen_ids.insert(id);
            table.bind(key, id);

            if let Some(old_id) = key_to_id.remove(&key) {
              id_to_key.remove(&old_id);
            }
            if let Some(prev_key) = id_to_key.insert(id, key) {
              key_to_id.remove(&prev_key);
            }
            key_to_id.insert(key, id);
          }
        }
        TableOp::BindStale(pick, raw_id) => {
          if !stale_keys.is_empty() {
            let key = stale_keys[pick % stale_keys.len()];
            let id = sid(raw_id);
            seen_ids.insert(id);
            table.bind(key, id);
          }
        }
        TableOp::Unbind(pick) => {
          if !live_keys.is_empty() {
            let key = live_keys[pick % live_keys.len()];
            table.unbind(key);
            if let Some(old_id) = key_to_id.remove(&key) {
              id_to_key.remove(&old_id);
            }
          }
        }
        TableOp::Remove(pick) | TableOp::Vacate(pick) => {
          if !live_keys.is_empty() {
            let idx = pick % live_keys.len();
            let key = live_keys.swap_remove(idx);
            let want = slots.remove(&key);
            if matches!(op, TableOp::Vacate(_)) {
              prop_assert!(table.vacate(key));
            } else {
              prop_assert_eq!(table.remove(key), want);
            }
            if let Some(old_id) = key_to_id.remove(&key) {
              id_to_key.remove(&old_id);
            }
            stale_keys.push(key);
          }
        }
        TableOp::Mutate(pick, val) => {
          if !live_keys.is_empty() {
            let key = live_keys[pick % live_keys.len()];
            if let Some(slot) = table.get_mut(key) {
              *slot = val;
            }
            slots.insert(key, val);
          }
        }
        TableOp::Shrink => {
          table.shrink();
          if slots.is_empty() {
            prop_assert_eq!(table.capacities(), (0, 0));
          }
        }
      }

      // Check complete agreement between `Streams` and the two plain reference maps.
      prop_assert_eq!(table.len(), slots.len());
      prop_assert_eq!(table.is_empty(), slots.is_empty());
      for (&key, &val) in &slots {
        prop_assert_eq!(table.get(key), Some(&val));
        prop_assert_eq!(table.id(key), key_to_id.get(&key).copied());
        prop_assert_eq!(table.at(key.index()), Some(key));
      }
      for &id in &seen_ids {
        prop_assert_eq!(table.find(id), id_to_key.get(&id).copied());
      }
      for &old in &stale_keys {
        prop_assert_eq!(table.get(old), None);
        prop_assert_eq!(table.id(old), None);
      }

      // Verify `iter` and `iter_mut` yield the exact live set, and `by_id` stays sorted without
      // stale entries.
      let iterated: HashMap<StreamKey, u64> = table.iter().map(|(k, &v)| (k, v)).collect();
      prop_assert_eq!(&iterated, &slots);
      let iterated_mut: HashMap<StreamKey, u64> =
        table.iter_mut().map(|(k, &mut v)| (k, v)).collect();
      prop_assert_eq!(&iterated_mut, &slots);

      let by_id = table.by_id_items();
      prop_assert_eq!(by_id.len(), id_to_key.len());
      for pair in by_id.windows(2) {
        prop_assert!(pair[0].0 < pair[1].0);
      }
    }
  }
}
