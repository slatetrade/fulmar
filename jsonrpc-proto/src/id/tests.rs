use super::*;

#[test]
fn the_first_three_ids() {
  let mut ids = IdAllocator::new();
  assert_eq!(ids.next(), Some(1));
  assert_eq!(ids.next(), Some(2));
  assert_eq!(ids.next(), Some(3));
}

#[test]
fn default_starts_at_one() {
  assert_eq!(IdAllocator::default().next(), Some(1));
}

#[test]
fn exhaustion_is_final() {
  let mut ids = IdAllocator { next: u64::MAX - 1 };
  assert_eq!(ids.next(), Some(u64::MAX - 1));
  assert_eq!(ids.next(), Some(u64::MAX));
  assert_eq!(ids.next(), None);
  assert_eq!(ids.next(), None);
}
