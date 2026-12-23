use super::*;

fn sid(n: u32) -> StreamId {
  StreamId::new(n).expect("valid stream id")
}

#[test]
fn array_store_inline_and_borrowed_crud_and_reuse() {
  let mut store: ArrayStore<'_, u32, 2> = ArrayStore::new();
  assert_eq!(store.capacity(), Some(2));
  assert!(store.is_empty());

  assert_eq!(store.insert(sid(1), 10), Ok(()));
  assert_eq!(store.insert(sid(3), 30), Ok(()));
  assert_eq!(store.len(), 2);
  // Full -> returns value back.
  assert_eq!(store.insert(sid(5), 50), Err(50));
  // Idempotent re-bind replaces in place.
  assert_eq!(store.insert(sid(1), 11), Ok(()));
  assert_eq!(store.get(sid(1)), Some(&11));
  assert_eq!(store.len(), 2);

  // Mutate via iter_mut and get_mut.
  for (_, v) in store.iter_mut() {
    *v += 1;
  }
  assert_eq!(store.get_mut(sid(1)).copied(), Some(12));
  assert_eq!(store.get(sid(1)), Some(&12));
  assert_eq!(store.get(sid(3)), Some(&31));

  // Remove frees slot for reuse.
  assert_eq!(store.remove(sid(1)), Some(12));
  assert_eq!(store.len(), 1);
  assert_eq!(store.insert(sid(5), 50), Ok(()));
  assert_eq!(store.get(sid(5)), Some(&50));

  // Borrowed slices work for non-Copy types and clear dirty input slots.
  struct NonCopy(u32);
  let mut raw = [
    ArraySlot {
      entry: Some((sid(99), NonCopy(99))),
    },
    ArraySlot::EMPTY,
  ];
  let mut borrowed = ArrayStore::with_slots(&mut raw);
  assert!(borrowed.is_empty());
  assert_eq!(borrowed.get(sid(99)).map(|v| v.0), None);
  assert!(borrowed.insert(sid(1), NonCopy(7)).is_ok());
  assert_eq!(borrowed.get(sid(1)).map(|v| v.0), Some(7));
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn slab_store_crud_and_indexed_access() {
  let mut store = SlabStore::new();
  assert_eq!(store.capacity(), None);
  assert!(store.is_empty());

  for i in (1u32..=21).step_by(2) {
    assert_eq!(store.insert(sid(i), i * 10), Ok(()));
  }
  assert_eq!(store.len(), 11);
  assert_eq!(store.insert(sid(5), 555), Ok(()));
  assert_eq!(store.get(sid(5)), Some(&555));
  assert_eq!(store.len(), 11);

  assert_eq!(store.remove(sid(5)), Some(555));
  assert_eq!(store.get(sid(5)), None);
  assert_eq!(store.len(), 10);

  let mut sum = 0u32;
  for (_, v) in store.iter() {
    sum += *v;
  }
  assert_eq!(sum, (1 + 3 + 7 + 9 + 11 + 13 + 15 + 17 + 19 + 21) * 10);
}
