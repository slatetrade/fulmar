use super::*;

#[test]
fn a_block_grows_to_twice_and_never_past_its_bound() {
  let mut block = Block::<u8>::new(100);
  assert_eq!((block.len(), block.as_slice()), (0, &[][..]));
  block.ensure(0).expect("nothing");
  assert_eq!(block.len(), 0);
  block.ensure(10).expect("10");
  assert_eq!(block.as_slice(), [0; 10]);
  block.as_mut().fill(7);
  block.ensure(10).expect("there already");
  assert_eq!(block.len(), 10);
  block.ensure(11).expect("11");
  assert_eq!(block.len(), 20);
  assert_eq!(block.as_slice()[..10], [7; 10]);
  assert_eq!(block.as_slice()[10..], [0; 10]);
  block.ensure(70).expect("70");
  assert_eq!(block.len(), 70);
  // Twice that is past the bound, so it takes the bound.
  block.ensure(71).expect("71");
  assert_eq!(block.len(), 100);
  assert_eq!(block.ensure(101), Err(NoMemory));
  assert_eq!(block.grow(usize::MAX, usize::MAX), Err(NoMemory));
  assert_eq!(block.len(), 100);
  assert_eq!(block.as_slice()[..10], [7; 10]);
}

#[test]
fn a_block_gives_back_what_is_large() {
  let mut block = Block::<u32>::new(10_000);
  block.ensure(MOST_IDLE).expect("as much as it may keep");
  block.idle();
  assert_eq!(block.len(), MOST_IDLE);
  block.ensure(MOST_IDLE + 1).expect("more");
  block.idle();
  assert_eq!(block.len(), 0);
  // It is as good as new.
  block.as_mut().fill(1);
  block.ensure(3).expect("3");
  assert_eq!(block.as_slice(), [0; 3]);
}

#[test]
fn a_block_that_has_all_keeps_all() {
  let mut block = Block::<u8>::new(MOST_IDLE + 1);
  block.ensure(1).expect("1");
  block.as_mut().fill(3);
  block.take_all().expect("all");
  assert_eq!(block.len(), block.most());
  assert_eq!(block.as_slice()[..2], [3, 0]);
  block.idle();
  block.release();
  assert_eq!(block.len(), MOST_IDLE + 1);
  assert_eq!(block.ensure(MOST_IDLE + 2), Err(NoMemory));

  let mut none = Block::<u8>::new(0);
  none.take_all().expect("nothing");
  assert_eq!(none.len(), 0);
}

#[test]
fn a_reserve_counts_pieces_and_rounds_them_up() {
  let some = Reserved::NOTHING.and::<u8>(1).and::<u32>(4).and::<u64>(3);
  assert_eq!((some.octets(), some.pieces()), (16 + 16 + 32, 3));
  // Nothing is asked for a piece without items.
  assert_eq!(some.and::<u64>(0), some);
  let too_much = some.and::<u64>(usize::MAX);
  assert_eq!((too_much.octets(), too_much.pieces()), (usize::MAX, 4));
  assert_eq!(some.and::<u8>(usize::MAX).octets(), usize::MAX);
}

#[test]
fn a_block_takes_what_there_is_when_twice_is_too_much() {
  // Asked for more than its bound as a reserve, it takes the bound, and with a
  // reserve that is less than the need it takes the need.
  let mut block = Block::<u8>::new(50);
  block.grow(30, 1_000).expect("30");
  assert_eq!(block.len(), 50);
  let mut block = Block::<u8>::new(50);
  block.grow(30, 0).expect("30");
  assert_eq!(block.len(), 30);
  // There is no way to have so many.
  let mut block = Block::<u64>::new(usize::MAX);
  assert_eq!(block.grow(usize::MAX, usize::MAX), Err(NoMemory));
  assert_eq!(block.len(), 0);
}

#[test]
fn a_block_shrinks_to_live_items_and_keeps_reserved() {
  let mut block = Block::<u8>::new(128);
  block.ensure(64).expect("64");
  for (i, slot) in block.as_mut().iter_mut().take(10).enumerate() {
    *slot = i as u8 + 1;
  }
  block.shrink_to(10);
  assert_eq!(block.len(), 10);
  assert_eq!(block.as_slice(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  // Shrinking again to the same or a larger length leaves it untouched.
  block.shrink_to(10);
  block.shrink_to(20);
  assert_eq!(block.len(), 10);
  assert_eq!(block.as_slice(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  // Shrinking to zero releases the block and lets it grow again.
  block.shrink_to(0);
  assert_eq!(block.len(), 0);
  block.ensure(4).expect("4");
  assert_eq!(block.as_slice(), [0; 4]);

  // A kept block ignores `shrink_to`.
  let mut kept = Block::<u8>::new(32);
  kept.take_all().expect("all");
  kept.as_mut()[0] = 9;
  kept.shrink_to(1);
  kept.shrink_to(0);
  assert_eq!(kept.len(), 32);
  assert_eq!(kept.as_slice()[0], 9);
}
