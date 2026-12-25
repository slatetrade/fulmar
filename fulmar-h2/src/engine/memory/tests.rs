use super::*;
use proptest::{collection::vec, prelude::*};
use std::collections::VecDeque;

#[derive(Debug, Clone)]
enum BeltOp {
  Append(Vec<u32>),
  Insert(usize, u32),
  Remove(usize),
  DropFront(usize),
  MutateFirst(u32),
  Shrink,
}

fn belt_op_strategy() -> impl Strategy<Value = BeltOp> {
  prop_oneof![
    4 => vec(any::<u32>(), 0..=8).prop_map(BeltOp::Append),
    3 => (0usize..=20, any::<u32>()).prop_map(|(at, v)| BeltOp::Insert(at, v)),
    3 => (0usize..=20).prop_map(BeltOp::Remove),
    3 => (0usize..=10).prop_map(BeltOp::DropFront),
    1 => any::<u32>().prop_map(BeltOp::MutateFirst),
    1 => Just(BeltOp::Shrink),
  ]
}

proptest! {
  #[test]
  fn a_belt_is_a_deque(
    ops in vec(belt_op_strategy(), 1..=120),
    bound in 1usize..=32,
    bounded_ops in vec(belt_op_strategy(), 1..=200),
  ) {
    let _guard = AllowOnDrop;

    // Part 1: arbitrary operations match VecDeque<u32> after every step.
    let mut belt = Belt::new();
    let mut model = VecDeque::new();
    for op in ops {
      match op {
        BeltOp::Append(slice) => {
          belt.append(&slice).unwrap();
          model.extend(slice);
        }
        BeltOp::Insert(at, val) => {
          belt.insert(at, val).unwrap();
          let clamped = at.min(model.len());
          model.insert(clamped, val);
        }
        BeltOp::Remove(at) => {
          let got = belt.remove(at);
          let want = if at < model.len() { model.remove(at) } else { None };
          prop_assert_eq!(got, want);
        }
        BeltOp::DropFront(n) => {
          belt.drop_front(n);
          let take = n.min(model.len());
          model.drain(..take);
        }
        BeltOp::MutateFirst(val) => {
          if let Some(first) = belt.items_mut().first_mut() {
            *first = val;
          }
          if let Some(first) = model.front_mut() {
            *first = val;
          }
        }
        BeltOp::Shrink => {
          belt.shrink();
          if model.is_empty() {
            prop_assert_eq!(belt.capacity(), 0);
          }
        }
      }
      prop_assert_eq!(belt.items(), model.make_contiguous());
      if model.is_empty() {
        prop_assert_eq!(belt.head(), 0);
      }
    }

    // Part 2: after reserve(bound), staying within `bound` live items never allocates or changes
    // capacity, even when churning continuously without ever becoming empty.
    let mut reserved = Belt::new();
    reserved.reserve(bound).unwrap();
    let cap = reserved.capacity();
    prop_assert!(cap >= bound * 2);
    let mut model = VecDeque::new();

    // Seed with `bound` items, then churn while never becoming empty so mid-belt compaction is
    // guaranteed to fire under `refuse_after(0)` before the random bounded operations run.
    refuse_after(0);
    for i in 0..bound {
      reserved.push(i as u32).unwrap();
      model.push_back(i as u32);
    }
    prop_assert_eq!(reserved.capacity(), cap);
    if bound >= 2 {
      let half = bound / 2;
      let fill: Vec<u32> = (0..half as u32).collect();
      for _ in 0..6 {
        reserved.drop_front(half);
        model.drain(..half);
        prop_assert!(!reserved.is_empty());
        reserved.append(&fill).unwrap();
        model.extend(&fill);
        prop_assert_eq!(reserved.items(), model.make_contiguous());
        prop_assert_eq!(reserved.capacity(), cap);
      }
    }
    for op in bounded_ops {
      match op {
        BeltOp::Append(mut slice) => {
          let room = bound.saturating_sub(model.len());
          slice.truncate(room);
          reserved.append(&slice).unwrap();
          model.extend(slice);
        }
        BeltOp::Insert(at, val) => {
          if model.len() < bound {
            reserved.insert(at, val).unwrap();
            let clamped = at.min(model.len());
            model.insert(clamped, val);
          }
        }
        BeltOp::Remove(at) => {
          let got = reserved.remove(at);
          let want = if at < model.len() { model.remove(at) } else { None };
          prop_assert_eq!(got, want);
        }
        BeltOp::DropFront(n) => {
          // Keep at least one item when non-empty on half the drops to exercise mid-belt
          // compaction rather than only empty resets.
          let take = if model.len() > 1 && n >= model.len() {
            model.len() - 1
          } else {
            n.min(model.len())
          };
          reserved.drop_front(take);
          model.drain(..take);
        }
        BeltOp::MutateFirst(val) => {
          if let Some(first) = reserved.items_mut().first_mut() {
            *first = val;
          }
          if let Some(first) = model.front_mut() {
            *first = val;
          }
        }
        BeltOp::Shrink => {}
      }
      prop_assert_eq!(reserved.items(), model.make_contiguous());
      prop_assert_eq!(reserved.capacity(), cap);
    }
    allow_all();
  }
}
