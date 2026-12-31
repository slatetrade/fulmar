use super::*;

#[test]
fn insert_lookup_remove() {
  let mut store: SlabStore<u32> = SlabStore::new();
  let a = StreamId::new(0);
  let b = StreamId::new(400);
  store.insert(a, 1);
  store.insert(b, 2);
  assert_eq!(store.len(), 2);
  assert_eq!(store.get(a), Some(&1));
  *store.get_mut(b).unwrap() = 20;
  assert_eq!(store.get(b), Some(&20));
  assert_eq!(store.remove(a), Some(1));
  assert_eq!(store.get(a), None);
  assert_eq!(store.remove(a), None);
  assert_eq!(store.len(), 1);
  for i in 0..1000u64 {
    store.insert(StreamId::new(1000 + i), i as u32);
  }
  assert_eq!(store.len(), 1001);
}

#[test]
fn an_id_that_is_stored_keeps_its_slot() {
  let mut store: SlabStore<u32> = SlabStore::new();
  let a = StreamId::new(0);
  let b = StreamId::new(4);
  store.insert(a, 10);
  store.insert(b, 20);
  let (slot, _) = store.get_mut_indexed(a).unwrap();
  assert_eq!(store.insert(a, 99), Some(10));
  assert_eq!(store.len(), 2);
  assert_eq!(store.get_at_mut(slot), Some((a, &mut 99)));
  assert_eq!(store.get(b), Some(&20));
}

#[test]
fn a_slot_is_removed_with_its_id() {
  let mut store: SlabStore<u32> = SlabStore::new();
  let a = StreamId::new(0);
  let b = StreamId::new(4);
  store.insert(a, 1);
  store.insert(b, 2);
  let (slot, _) = store.get_mut_indexed(a).unwrap();
  assert_eq!(store.remove_at(slot), Some((a, 1)));
  assert_eq!(store.remove_at(slot), None);
  assert_eq!(store.get(a), None);
  assert_eq!(store.get(b), Some(&2));
}
