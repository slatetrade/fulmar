use super::*;
use crate::engine::{
  key::StreamKey,
  out::{Outbound, Queue},
  sched::Scheduler,
  streams::Streams,
};
use h2_proto::StreamId;
use proptest::{collection::vec, prelude::*};
use std::{cell::RefCell, collections::VecDeque, io::IoSlice, rc::Rc};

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

// --- Fault-injection tests for Rule 1 (`a_refused_call_changes_nothing`) ---

fn sid(raw: u32) -> StreamId {
  StreamId::new(raw).expect("valid stream id")
}

fn arm_limit(limit: Option<usize>) {
  match limit {
    Some(n) => refuse_after(n),
    None => allow_all(),
  }
}

fn run_belt_script(limit: Option<usize>) -> (bool, Vec<u32>) {
  arm_limit(limit);
  let mut refused = false;
  let mut belt = Belt::<u32>::new();

  let retry_reserve = |b: &mut Belt<u32>, n: usize, refused: &mut bool| {
    let before = b.items().to_vec();
    if b.reserve(n).is_err() {
      *refused = true;
      assert_eq!(b.items(), before);
      allow_all();
      b.reserve(n).unwrap();
    }
  };
  let retry_append = |b: &mut Belt<u32>, items: &[u32], refused: &mut bool| {
    let before = b.items().to_vec();
    if b.append(items).is_err() {
      *refused = true;
      assert_eq!(b.items(), before);
      allow_all();
      b.append(items).unwrap();
    }
  };
  let retry_insert = |b: &mut Belt<u32>, at: usize, item: u32, refused: &mut bool| {
    let before = b.items().to_vec();
    if b.insert(at, item).is_err() {
      *refused = true;
      assert_eq!(b.items(), before);
      allow_all();
      b.insert(at, item).unwrap();
    }
  };

  retry_append(&mut belt, &[1, 2, 3], &mut refused);
  retry_insert(&mut belt, 0, 10, &mut refused);
  retry_insert(&mut belt, 2, 20, &mut refused);
  retry_insert(&mut belt, 99, 30, &mut refused);
  belt.drop_front(2);
  retry_append(&mut belt, &[4, 5, 6, 7, 8, 9, 11, 12], &mut refused);
  assert_eq!(belt.remove(1), Some(2));
  if let Some(first) = belt.items_mut().first_mut() {
    *first = 99;
  }
  belt.drop_front(100);
  belt.shrink();
  retry_reserve(&mut belt, 6, &mut refused);
  retry_append(&mut belt, &[41, 42, 43], &mut refused);
  retry_insert(&mut belt, 1, 44, &mut refused);

  allow_all();
  (refused, belt.items().to_vec())
}

type StreamsSnap = (
  Vec<(StreamKey, Option<StreamId>, u64)>,
  Vec<(StreamId, u32)>,
);

fn snapshot_streams(table: &Streams<u64>) -> StreamsSnap {
  let mut items: Vec<_> = table.iter().map(|(k, &v)| (k, table.id(k), v)).collect();
  items.sort_by_key(|(k, _, _)| (k.index(), k.generation()));
  (items, table.by_id_items().to_vec())
}

fn run_streams_script(limit: Option<usize>) -> (bool, StreamsSnap) {
  arm_limit(limit);
  let mut refused = false;
  let mut table = Streams::<u64>::new();

  let retry_reserve = |t: &mut Streams<u64>, n: usize, refused: &mut bool| {
    let before = snapshot_streams(t);
    if t.reserve(n).is_err() {
      *refused = true;
      assert_eq!(snapshot_streams(t), before);
      allow_all();
      t.reserve(n).unwrap();
    }
  };
  let retry_insert = |t: &mut Streams<u64>, val: u64, refused: &mut bool| -> StreamKey {
    let before = snapshot_streams(t);
    match t.insert(val) {
      Ok(k) => k,
      Err(returned) => {
        *refused = true;
        assert_eq!(returned, val);
        assert_eq!(snapshot_streams(t), before);
        allow_all();
        t.insert(returned).unwrap()
      }
    }
  };

  let mut keys = Vec::new();
  for i in 0..10u64 {
    let k = retry_insert(&mut table, i * 10, &mut refused);
    table.bind(k, sid((i as u32) * 2 + 1));
    keys.push(k);
  }
  assert_eq!(table.find(sid(5)), Some(keys[2]));
  assert_eq!(table.at(keys[2].index()), Some(keys[2]));
  if let Some(slot) = table.get_mut(keys[1]) {
    *slot = 777;
  }
  table.unbind(keys[0]);
  table.bind(keys[1], sid(5)); // steals sid(5) from keys[2]
  assert_eq!(table.remove(keys[3]), Some(30));
  let reused = retry_insert(&mut table, 300, &mut refused);
  table.bind(reused, sid(99));

  // Clear all, shrink, reserve, and re-insert to cover post-shrink growth too.
  for k in keys {
    let _ = table.remove(k);
  }
  assert_eq!(table.remove(reused), Some(300));
  assert!(table.is_empty());
  table.shrink();
  retry_reserve(&mut table, 5, &mut refused);
  for i in 0..5u64 {
    let k = retry_insert(&mut table, 1_000 + i, &mut refused);
    table.bind(k, sid(201 + (i as u32) * 2));
  }

  allow_all();
  (refused, snapshot_streams(&table))
}

fn snapshot_sched(sched: &Scheduler) -> (bool, Option<u32>, usize, usize) {
  (
    sched.is_empty(),
    sched.next(),
    sched.open_count(),
    sched.sequence_len(),
  )
}

fn run_sched_script(limit: Option<usize>) -> (bool, Vec<Option<u32>>) {
  arm_limit(limit);
  let mut refused = false;
  let mut sched = Scheduler::new(false);
  let mut trace = Vec::new();

  let retry_reserve = |s: &mut Scheduler, n: usize, refused: &mut bool| {
    let before = snapshot_sched(s);
    if s.reserve(n).is_err() {
      *refused = true;
      assert_eq!(snapshot_sched(s), before);
      allow_all();
      s.reserve(n).unwrap();
    }
  };
  let retry_open =
    |s: &mut Scheduler, at: u32, id: StreamId, u: u8, shares: bool, refused: &mut bool| {
      let before = snapshot_sched(s);
      if s.open(at, id, u, shares).is_err() {
        *refused = true;
        assert_eq!(snapshot_sched(s), before);
        allow_all();
        s.open(at, id, u, shares).unwrap();
      }
    };

  for i in 0..12u32 {
    let at = (i * 3) + 1;
    retry_open(
      &mut sched,
      at,
      sid(i * 2 + 1),
      (i % 8) as u8,
      i.is_multiple_of(2),
      &mut refused,
    );
    sched.wake(at);
  }
  sched.signal();
  for _ in 0..20 {
    let n = sched.next();
    trace.push(n);
    if let Some(at) = n {
      sched.sent(at, 16_384, true);
    }
  }
  sched.priority(4, 0, false);
  sched.sleep(7);
  trace.push(sched.next());
  for i in 0..12u32 {
    sched.close((i * 3) + 1);
  }
  sched.shrink();
  retry_reserve(&mut sched, 8, &mut refused);
  retry_open(&mut sched, 5, sid(101), 2, false, &mut refused);
  sched.wake(5);
  trace.push(sched.next());

  allow_all();
  (refused, trace)
}

struct CountChunk {
  id: usize,
  data: Vec<u8>,
  drops: Rc<RefCell<Vec<usize>>>,
}

impl CountChunk {
  fn new(drops: &Rc<RefCell<Vec<usize>>>, data: Vec<u8>) -> Self {
    let mut g = drops.borrow_mut();
    let id = g.len();
    g.push(0);
    drop(g);
    Self {
      id,
      data,
      drops: Rc::clone(drops),
    }
  }
}

impl AsRef<[u8]> for CountChunk {
  fn as_ref(&self) -> &[u8] {
    &self.data
  }
}

impl Drop for CountChunk {
  fn drop(&mut self) {
    self.drops.borrow_mut()[self.id] += 1;
  }
}

fn read_wire<B: AsRef<[u8]>>(out: &Outbound<B>) -> Vec<u8> {
  let mut slices = [IoSlice::new(&[]); 64];
  let n = out.slices(&mut slices);
  let mut wire = Vec::new();
  for s in &slices[..n] {
    wire.extend_from_slice(s);
  }
  wire
}

fn snapshot_out<B: AsRef<[u8]>>(
  out: &Outbound<B>,
  q: &Queue,
) -> (usize, u64, u64, Vec<u8>, usize, usize) {
  (
    out.len(),
    out.taken(),
    out.end(),
    read_wire(out),
    q.octets(),
    out.live_chunks(),
  )
}

fn run_outbound_script(limit: Option<usize>) -> (bool, (Vec<u8>, u64, u64)) {
  arm_limit(limit);
  let mut refused = false;
  let drops = Rc::new(RefCell::new(Vec::new()));
  let mut out = Outbound::<CountChunk>::new();
  let mut q = Queue::default();

  let retry_reserve =
    |o: &mut Outbound<CountChunk>, q: &Queue, b: usize, c: usize, ch: usize, refused: &mut bool| {
      let before = snapshot_out(o, q);
      if o.reserve(b, c, ch).is_err() {
        *refused = true;
        assert_eq!(snapshot_out(o, q), before);
        allow_all();
        o.reserve(b, c, ch).unwrap();
      }
    };
  let retry_push =
    |o: &mut Outbound<CountChunk>, q: &mut Queue, chunk: CountChunk, refused: &mut bool| {
      let before = snapshot_out(o, q);
      let expect_id = chunk.id;
      let expect_data = chunk.data.clone();
      if let Err(back) = o.push(q, chunk) {
        *refused = true;
        assert_eq!(back.id, expect_id);
        assert_eq!(back.data, expect_data);
        assert_eq!(drops.borrow()[expect_id], 0);
        assert_eq!(snapshot_out(o, q), before);
        allow_all();
        o.push(q, back).ok().expect("push succeeds after allow_all");
      }
    };
  let retry_copy = |o: &mut Outbound<CountChunk>, q: &Queue, bytes: &[u8], refused: &mut bool| {
    let before = snapshot_out(o, q);
    if o.copy(bytes).is_err() {
      *refused = true;
      assert_eq!(snapshot_out(o, q), before);
      allow_all();
      o.copy(bytes).unwrap();
    }
  };
  let retry_make_room =
    |o: &mut Outbound<CountChunk>, q: &Queue, hdr: usize, len: usize, refused: &mut bool| {
      let before = snapshot_out(o, q);
      if o.make_room(hdr, q, len).is_err() {
        *refused = true;
        assert_eq!(snapshot_out(o, q), before);
        allow_all();
        o.make_room(hdr, q, len).unwrap();
      }
    };
  let retry_frame =
    |o: &mut Outbound<CountChunk>, q: &mut Queue, hdr: &[u8], len: usize, refused: &mut bool| {
      let before = snapshot_out(o, q);
      if o.frame(hdr, q, len).is_err() {
        *refused = true;
        assert_eq!(snapshot_out(o, q), before);
        allow_all();
        o.frame(hdr, q, len).unwrap();
      }
    };

  retry_copy(&mut out, &q, b"preface", &mut refused);
  retry_push(
    &mut out,
    &mut q,
    CountChunk::new(&drops, vec![]),
    &mut refused,
  );
  retry_push(
    &mut out,
    &mut q,
    CountChunk::new(&drops, vec![0x11; 3_000]),
    &mut refused,
  );
  retry_push(
    &mut out,
    &mut q,
    CountChunk::new(&drops, vec![0x22; 500]),
    &mut refused,
  );
  retry_push(
    &mut out,
    &mut q,
    CountChunk::new(&drops, vec![0x33; 2_500]),
    &mut refused,
  );
  retry_frame(&mut out, &mut q, &[0xAA; 9], 3_500, &mut refused);
  retry_make_room(&mut out, &q, 9, 2_500, &mut refused);
  retry_frame(&mut out, &mut q, &[0xBB; 9], 1_500, &mut refused);
  out.advance(1_000).unwrap();
  out.set_vectored(false);
  retry_push(
    &mut out,
    &mut q,
    CountChunk::new(&drops, vec![0x44; 2_200]),
    &mut refused,
  );
  retry_frame(&mut out, &mut q, &[0xCC; 9], 3_200, &mut refused);
  out.clear(&mut q);
  out.drop_batch();
  out.shrink();
  out.set_vectored(true);
  retry_reserve(&mut out, &q, 8_192, 4_096, 4, &mut refused);
  retry_push(
    &mut out,
    &mut q,
    CountChunk::new(&drops, vec![0x55; 2_048]),
    &mut refused,
  );
  retry_frame(&mut out, &mut q, &[0xDD; 9], 2_048, &mut refused);

  let end_state = (read_wire(&out), out.taken(), out.end());
  out.clear(&mut q);
  out.drop_batch();
  allow_all();
  for (id, &count) in drops.borrow().iter().enumerate() {
    assert_eq!(count, 1, "chunk {id} drop count was {count}");
  }
  (refused, end_state)
}

#[test]
fn a_refused_call_changes_nothing() {
  let _guard = AllowOnDrop;

  let (refused, want_belt) = run_belt_script(None);
  assert!(!refused);
  let mut hits = 0usize;
  for limit in 0usize.. {
    let (did_refuse, got) = run_belt_script(Some(limit));
    assert_eq!(got, want_belt, "belt diverged at refuse_after({limit})");
    if did_refuse {
      hits += 1;
    } else {
      break;
    }
  }
  assert!(
    hits > 0,
    "belt script must exercise at least one growth refusal"
  );

  let (refused, want_streams) = run_streams_script(None);
  assert!(!refused);
  let mut hits = 0usize;
  for limit in 0usize.. {
    let (did_refuse, got) = run_streams_script(Some(limit));
    assert_eq!(
      got, want_streams,
      "streams diverged at refuse_after({limit})"
    );
    if did_refuse {
      hits += 1;
    } else {
      break;
    }
  }
  assert!(
    hits > 0,
    "streams script must exercise at least one growth refusal"
  );

  let (refused, want_sched) = run_sched_script(None);
  assert!(!refused);
  let mut hits = 0usize;
  for limit in 0usize.. {
    let (did_refuse, got) = run_sched_script(Some(limit));
    assert_eq!(
      got, want_sched,
      "scheduler diverged at refuse_after({limit})"
    );
    if did_refuse {
      hits += 1;
    } else {
      break;
    }
  }
  assert!(
    hits > 0,
    "scheduler script must exercise at least one growth refusal"
  );

  let (refused, want_out) = run_outbound_script(None);
  assert!(!refused);
  let mut hits = 0usize;
  for limit in 0usize.. {
    let (did_refuse, got) = run_outbound_script(Some(limit));
    assert_eq!(got, want_out, "outbound diverged at refuse_after({limit})");
    if did_refuse {
      hits += 1;
    } else {
      break;
    }
  }
  assert!(
    hits > 0,
    "outbound script must exercise at least one growth refusal"
  );
}

// --- Zero-allocation-after-reserve tests (`nothing_allocates_after_reserve`) ---

struct Rng(u64);

impl Rng {
  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }
}

#[test]
fn nothing_allocates_after_reserve() {
  let _guard = AllowOnDrop;
  let mut rng = Rng(0x9E37_79B9_7F4A_7C15);

  // 1. Streams: 100,000 operations over 128 streams, reaching 128 occupied and 128 bound.
  {
    let mut table = Streams::<u64>::new();
    table.reserve(128).unwrap();
    let caps_before = table.capacities();
    let mut keys: Vec<StreamKey> = Vec::with_capacity(128);
    let mut next_id = 1u32;
    let mut reached_full = 0usize;
    let mut reached_all_bound = 0usize;

    refuse_after(0);
    for i in 0..128u64 {
      let k = table.insert(i).unwrap();
      table.bind(k, sid(next_id));
      next_id += 2;
      keys.push(k);
    }
    if table.len() == 128 {
      reached_full += 1;
    }
    if table.by_id_items().len() == 128 {
      reached_all_bound += 1;
    }

    for step in 0..100_000u64 {
      match rng.next() % 5 {
        0 | 1 if keys.len() < 128 => {
          let k = table.insert(step).unwrap();
          table.bind(k, sid(next_id));
          next_id += 2;
          keys.push(k);
        }
        2 if !keys.is_empty() => {
          let idx = (rng.next() as usize) % keys.len();
          let k = keys.swap_remove(idx);
          assert!(table.remove(k).is_some());
        }
        3 if !keys.is_empty() => {
          let k = keys[(rng.next() as usize) % keys.len()];
          table.unbind(k);
        }
        _ if !keys.is_empty() => {
          let k = keys[(rng.next() as usize) % keys.len()];
          table.bind(k, sid(next_id));
          next_id += 2;
        }
        _ => {}
      }
      if table.len() == 128 {
        reached_full += 1;
      }
      if table.by_id_items().len() == 128 {
        reached_all_bound += 1;
      }
    }
    allow_all();
    assert!(reached_full > 0, "never reached 128 streams");
    assert!(reached_all_bound > 0, "never reached 128 bound IDs");
    assert_eq!(table.capacities(), caps_before);
  }

  // 2. Scheduler: 100,000 operations over 128 streams, reaching 128 open and 128 in `sequence`.
  {
    let mut sched = Scheduler::new(true);
    sched.reserve(128).unwrap();
    let caps_before = sched.capacities();
    let mut open = [false; 128];
    let mut next_id = 1u32;
    let mut reached_open = 0usize;
    let mut reached_seq = 0usize;

    refuse_after(0);
    // Fill all 128 slots and push all 128 past `FIRST_SHARE` into `sequence`.
    for (i, flag) in open.iter_mut().enumerate() {
      let at = i as u32;
      sched.open(at, sid(next_id), (i % 8) as u8, false).unwrap();
      next_id += 2;
      sched.wake(at);
      sched.sent(at, 32_768, true);
      *flag = true;
    }
    assert_eq!(sched.open_count(), 128);
    assert_eq!(sched.sequence_len(), 128);
    reached_open += 1;
    reached_seq += 1;

    for _ in 0..100_000 {
      let slot = (rng.next() % 128) as usize;
      let at = slot as u32;
      match rng.next() % 7 {
        0 => {
          if !open[slot] {
            sched
              .open(
                at,
                sid(next_id),
                (rng.next() % 8) as u8,
                rng.next().is_multiple_of(2),
              )
              .unwrap();
            next_id += 2;
            open[slot] = true;
          }
        }
        1 => {
          if open[slot] {
            sched.close(at);
            open[slot] = false;
          }
        }
        2 => sched.wake(at),
        3 => sched.sleep(at),
        4 => sched.priority(at, (rng.next() % 8) as u8, rng.next().is_multiple_of(2)),
        _ => {
          if let Some(pick) = sched.next() {
            let octets = ((rng.next() % 16_384) as u32) + 1;
            sched.sent(pick, octets, !rng.next().is_multiple_of(5));
          }
        }
      }
      if sched.open_count() == 128 {
        reached_open += 1;
      }
      if sched.sequence_len() == 128 {
        reached_seq += 1;
      }
    }
    allow_all();
    assert!(
      reached_open > 0,
      "never reached 128 open streams in scheduler"
    );
    assert!(reached_seq > 0, "never reached 128 streams in sequence");
    assert_eq!(sched.capacities(), caps_before);
  }

  // 3. Outbound (vectored): reach max chunk+small alternating parts (65), max chunks (128), max
  // small octets (16,384), and max batch (65,600), then churn for 100,000 operations.
  {
    static CHUNK_2048: [u8; 2_048] = [0x11; 2_048];
    static CHUNK_3000: [u8; 3_000] = [0x22; 3_000];
    static CHUNK_512: [u8; 512] = [0x33; 512];

    const BATCH: usize = 65_600;
    const COPIED: usize = 16_384;
    const CHUNKS: usize = 128;

    let mut out = Outbound::<&'static [u8]>::new();
    out.reserve(BATCH, COPIED, CHUNKS).unwrap();
    let caps_before = out.capacities();
    let mut queues: [Queue; 4] = std::array::from_fn(|_| Queue::default());

    let mut reached_parts = 0usize;
    let mut reached_chunks = 0usize;
    let mut reached_copied = 0usize;
    let mut reached_batch = 0usize;

    refuse_after(0);

    // Hit all 32 chunk parts interleaved with 33 runs of small octets (65 parts total).
    for _ in 0..32 {
      out.push(&mut queues[0], &CHUNK_2048[..]).unwrap();
      out.frame(&[0x01], &mut queues[0], 2_048).unwrap();
    }
    out.copy(&[0x02]).unwrap();
    assert_eq!(out.parts_len(), 65);
    assert!(out.len() <= BATCH);
    reached_parts += 1;
    out.advance(out.len()).unwrap();

    // Also hit the 66-part edge case: a leading chunk shortened to 1 byte by `advance`, followed
    // by 32 full chunk parts and 33 small runs (still <= BATCH).
    out.push(&mut queues[0], &CHUNK_2048[..]).unwrap();
    out.frame(&[], &mut queues[0], 2_048).unwrap();
    out.advance(2_047).unwrap();
    for _ in 0..32 {
      out.push(&mut queues[0], &CHUNK_2048[..]).unwrap();
      out.frame(&[0x01], &mut queues[0], 2_048).unwrap();
    }
    out.copy(&[0x02]).unwrap();
    assert_eq!(out.parts_len(), 66);
    assert!(out.len() <= BATCH);
    out.advance(out.len()).unwrap();

    // Hit all 128 chunks live simultaneously.
    for i in 0..CHUNKS {
      out.push(&mut queues[i % 4], &CHUNK_512[..]).unwrap();
    }
    assert_eq!(out.live_chunks(), CHUNKS);
    reached_chunks += 1;
    for q in &mut queues {
      out.clear(q);
    }

    // Hit `COPIED` small octets.
    for _ in 0..32 {
      out.copy(&CHUNK_512[..]).unwrap();
    }
    assert_eq!(out.small_len(), COPIED);
    reached_copied += 1;
    out.advance(out.len()).unwrap();

    // Hit `BATCH` total octets.
    out.copy(&[0x03; 64]).unwrap();
    for _ in 0..32 {
      out.push(&mut queues[0], &CHUNK_2048[..]).unwrap();
      out.frame(&[], &mut queues[0], 2_048).unwrap();
    }
    assert_eq!(out.len(), BATCH);
    reached_batch += 1;
    out.advance(out.len()).unwrap();

    // Churn for 100,000 operations while staying within the reserved bounds.
    for _ in 0..100_000 {
      let qi = (rng.next() % 4) as usize;
      match rng.next() % 6 {
        0 | 1 => {
          if out.live_chunks() < CHUNKS {
            let buf: &'static [u8] = match rng.next() % 3 {
              0 => &CHUNK_512[..],
              1 => &CHUNK_2048[..],
              _ => &CHUNK_3000[..],
            };
            out.push(&mut queues[qi], buf).unwrap();
          }
        }
        2 => {
          let n = ((rng.next() % 128) as usize) + 1;
          if out.len() + n <= BATCH && out.small_len() + n <= COPIED {
            out.copy(&CHUNK_512[..n]).unwrap();
          }
        }
        3 | 4 => {
          if !queues[qi].is_empty() {
            let max_take = queues[qi].octets().min(3_000);
            let want = ((rng.next() as usize) % max_take) + 1;
            let hdr = [0x09u8; 9];
            // Bound both total batch size and worst-case small copy (9 + want <= remaining).
            if out.len() + hdr.len() + want <= BATCH && out.small_len() + hdr.len() + want <= COPIED
            {
              out.make_room(hdr.len(), &queues[qi], want).unwrap();
              let granted = ((rng.next() as usize) % want) + 1;
              out.frame(&hdr, &mut queues[qi], granted).unwrap();
            }
          }
        }
        _ => {
          if !out.is_empty() {
            let step = ((rng.next() as usize) % out.len()) + 1;
            out.advance(step).unwrap();
          } else if !queues[qi].is_empty() {
            out.clear(&mut queues[qi]);
          }
        }
      }
      if out.parts_len() == 65 {
        reached_parts += 1;
      }
      if out.live_chunks() == CHUNKS {
        reached_chunks += 1;
      }
      if out.small_len() == COPIED {
        reached_copied += 1;
      }
      if out.len() == BATCH {
        reached_batch += 1;
      }
    }
    for q in &mut queues {
      out.clear(q);
    }
    out.advance(out.len()).unwrap();
    allow_all();
    assert!(reached_parts > 0);
    assert!(reached_chunks > 0);
    assert!(reached_copied > 0);
    assert!(reached_batch > 0);
    assert_eq!(out.capacities(), caps_before);
  }

  // 4. Outbound (non-vectored): every octet is small (`copied == batch`), 100,000 operations.
  {
    static CHUNK_2048: [u8; 2_048] = [0x44; 2_048];
    static CHUNK_512: [u8; 512] = [0x55; 512];

    const BATCH: usize = 65_536;
    const CHUNKS: usize = 128;

    let mut out = Outbound::<&'static [u8]>::new();
    out.set_vectored(false);
    out.reserve(BATCH, BATCH, CHUNKS).unwrap();
    let caps_before = out.capacities();
    let mut queues: [Queue; 4] = std::array::from_fn(|_| Queue::default());

    let mut reached_chunks = 0usize;
    let mut reached_batch = 0usize;

    refuse_after(0);

    for i in 0..CHUNKS {
      out.push(&mut queues[i % 4], &CHUNK_512[..]).unwrap();
    }
    assert_eq!(out.live_chunks(), CHUNKS);
    reached_chunks += 1;
    for q in &mut queues {
      out.clear(q);
    }

    for _ in 0..32 {
      out.push(&mut queues[0], &CHUNK_2048[..]).unwrap();
      out.frame(&[], &mut queues[0], 2_048).unwrap();
    }
    assert_eq!(out.len(), BATCH);
    assert_eq!(out.small_len(), BATCH);
    reached_batch += 1;
    out.advance(out.len()).unwrap();

    for _ in 0..100_000 {
      let qi = (rng.next() % 4) as usize;
      match rng.next() % 5 {
        0 | 1 => {
          if out.live_chunks() < CHUNKS {
            let buf: &'static [u8] = if rng.next().is_multiple_of(2) {
              &CHUNK_512[..]
            } else {
              &CHUNK_2048[..]
            };
            out.push(&mut queues[qi], buf).unwrap();
          }
        }
        2 => {
          let n = ((rng.next() % 256) as usize) + 1;
          if out.len() + n <= BATCH {
            out.copy(&CHUNK_512[..n]).unwrap();
          }
        }
        3 => {
          if !queues[qi].is_empty() {
            let max_take = queues[qi].octets().min(2_048);
            let want = ((rng.next() as usize) % max_take) + 1;
            let hdr = [0x09u8; 9];
            if out.len() + hdr.len() + want <= BATCH {
              out.make_room(hdr.len(), &queues[qi], want).unwrap();
              let granted = ((rng.next() as usize) % want) + 1;
              out.frame(&hdr, &mut queues[qi], granted).unwrap();
            }
          }
        }
        _ => {
          if !out.is_empty() {
            let step = ((rng.next() as usize) % out.len()) + 1;
            out.advance(step).unwrap();
          } else if !queues[qi].is_empty() {
            out.clear(&mut queues[qi]);
          }
        }
      }
    }
    for q in &mut queues {
      out.clear(q);
    }
    out.advance(out.len()).unwrap();
    allow_all();
    assert!(reached_chunks > 0);
    assert!(reached_batch > 0);
    assert_eq!(out.capacities(), caps_before);
  }
}
