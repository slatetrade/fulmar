use super::*;
use proptest::{collection::vec, prelude::*};
use std::collections::{HashMap, HashSet};

const VECTORS: &str = include_str!("vectors.txt");

fn sid(raw: u32) -> StreamId {
  StreamId::new(raw).expect("valid stream id")
}

/// Scrambled slot index generator (`gcd(131, 1024) == 1`) so slot indices never match stream IDs.
fn scrambled_index(step: u32) -> u32 {
  (step.wrapping_mul(131).wrapping_add(73)) % 1024
}

#[test]
fn the_vectors() {
  let mut cases = 0usize;
  let mut next_checks = 0usize;
  let mut cur_case = "";
  let mut sched: Option<Scheduler> = None;
  let mut id_to_idx: HashMap<u32, u32> = HashMap::new();
  let mut idx_to_id: HashMap<u32, u32> = HashMap::new();
  let mut step = 0u32;

  for (zero_based, raw) in VECTORS.lines().enumerate() {
    let lineno = zero_based + 1;
    let line = raw.trim();
    if line.is_empty() {
      continue;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
      ["case", name] => {
        cases += 1;
        cur_case = name;
        sched = None;
        id_to_idx.clear();
        idx_to_id.clear();
        step = 0;
      }
      ["new", mode] => {
        let rfc9218 = match *mode {
          "share" => false,
          "rfc9218" => true,
          other => panic!("case {cur_case} line {lineno}: unknown mode {other}"),
        };
        sched = Some(Scheduler::new(rfc9218));
      }
      ["open", id_s, u_s, kind] => {
        let id: u32 = id_s.parse().unwrap();
        let urgency: u8 = u_s.parse().unwrap();
        let shares = match *kind {
          "shares" => true,
          "whole" => false,
          other => panic!("case {cur_case} line {lineno}: unknown shares flag {other}"),
        };
        let at = scrambled_index(step);
        step += 1;
        assert!(
          !idx_to_id.contains_key(&at),
          "case {cur_case} line {lineno}: index collision at {at}"
        );
        id_to_idx.insert(id, at);
        idx_to_id.insert(at, id);
        sched
          .as_mut()
          .expect("scheduler created")
          .open(at, sid(id), urgency, shares)
          .unwrap();
      }
      ["wake", id_s] => {
        let id: u32 = id_s.parse().unwrap();
        let at = id_to_idx[&id];
        sched.as_mut().expect("scheduler created").wake(at);
      }
      ["sleep", id_s] => {
        let id: u32 = id_s.parse().unwrap();
        let at = id_to_idx[&id];
        sched.as_mut().expect("scheduler created").sleep(at);
      }
      ["close", id_s] => {
        let id: u32 = id_s.parse().unwrap();
        let at = id_to_idx.remove(&id).expect("open stream");
        idx_to_id.remove(&at);
        sched.as_mut().expect("scheduler created").close(at);
      }
      ["priority", id_s, u_s, kind] => {
        let id: u32 = id_s.parse().unwrap();
        let urgency: u8 = u_s.parse().unwrap();
        let shares = match *kind {
          "shares" => true,
          "whole" => false,
          other => panic!("case {cur_case} line {lineno}: unknown shares flag {other}"),
        };
        let at = id_to_idx[&id];
        sched
          .as_mut()
          .expect("scheduler created")
          .priority(at, urgency, shares);
      }
      ["signal"] => {
        sched.as_mut().expect("scheduler created").signal();
      }
      ["next", expected] => {
        next_checks += 1;
        let s = sched.as_ref().expect("scheduler created");
        let got = s.next().map(|at| idx_to_id[&at]);
        let want = if *expected == "-" {
          None
        } else {
          Some(expected.parse::<u32>().unwrap())
        };
        assert_eq!(
          got, want,
          "case {cur_case} line {lineno}: expected {want:?}, got {got:?}"
        );
        assert_eq!(s.is_empty(), want.is_none());
      }
      ["sent", id_s, octets_s, more_s] => {
        let id: u32 = id_s.parse().unwrap();
        let octets: u32 = octets_s.parse().unwrap();
        let more = match *more_s {
          "more" => true,
          "done" => false,
          other => panic!("case {cur_case} line {lineno}: unknown more flag {other}"),
        };
        let at = id_to_idx[&id];
        sched
          .as_mut()
          .expect("scheduler created")
          .sent(at, octets, more);
      }
      ["end"] => {
        assert!(
          sched.is_some(),
          "case {cur_case} line {lineno}: end without new"
        );
        sched = None;
      }
      _ => panic!("case {cur_case} line {lineno}: unexpected vector line `{raw}`"),
    }
  }

  assert_eq!(cases, 34);
  assert_eq!(next_checks, 4_106);
}

// --- Plain-Rust function-for-function port of the reference scheduler model ---

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefPlace {
  First,
  Ring,
  Sequence,
}

struct RefStream {
  id: u32,
  urgency: usize,
  shares: bool,
  given: u64,
  renewed: u64,
  place: Option<RefPlace>,
}

struct RefScheduler {
  rfc9218: bool,
  streams: HashMap<u32, RefStream>,
  first: [Vec<u32>; 8],
  ring: [Vec<u32>; 8],
  sequence: [Vec<u32>; 8],
  ring_next: [bool; 8],
  total: u64,
  passed: u64,
  turn: usize,
}

impl RefScheduler {
  fn new(rfc9218: bool) -> Self {
    Self {
      rfc9218,
      streams: HashMap::new(),
      first: std::array::from_fn(|_| Vec::new()),
      ring: std::array::from_fn(|_| Vec::new()),
      sequence: std::array::from_fn(|_| Vec::new()),
      ring_next: [false; 8],
      total: 0,
      passed: 0,
      turn: 0,
    }
  }

  fn open(&mut self, id: u32, urgency: usize, shares: bool) {
    let total = self.total;
    self.streams.insert(
      id,
      RefStream {
        id,
        urgency,
        shares,
        given: 0,
        renewed: total,
        place: None,
      },
    );
  }

  fn close(&mut self, id: u32) {
    self.sleep(id);
    self.streams.remove(&id);
  }

  fn signal(&mut self) {
    self.rfc9218 = true;
  }

  fn wake(&mut self, id: u32) {
    let total = self.total;
    let st = self.streams.get_mut(&id).unwrap();
    if st.place.is_some() {
      return;
    }
    if total - st.renewed >= RENEW_AFTER {
      st.given = 0;
      st.renewed = total;
    }
    self.put(id);
  }

  fn sleep(&mut self, id: u32) {
    let (place, u) = {
      let st = self.streams.get_mut(&id).unwrap();
      let Some(p) = st.place.take() else {
        return;
      };
      (p, st.urgency)
    };
    let list = match place {
      RefPlace::First => &mut self.first[u],
      RefPlace::Ring => &mut self.ring[u],
      RefPlace::Sequence => &mut self.sequence[u],
    };
    let pos = list.iter().position(|&x| x == id).unwrap();
    list.remove(pos);
  }

  fn priority(&mut self, id: u32, urgency: usize, shares: bool) {
    let ready = {
      let st = &self.streams[&id];
      if (st.urgency, st.shares) == (urgency, shares) {
        return;
      }
      st.place.is_some()
    };
    self.sleep(id);
    let st = self.streams.get_mut(&id).unwrap();
    st.urgency = urgency;
    st.shares = shares;
    if ready {
      self.put(id);
    }
  }

  fn sent(&mut self, id: u32, octets: u32, more: bool) {
    let classes = self.classes();
    let (u, place) = {
      let st = &self.streams[&id];
      (st.urgency, st.place.unwrap())
    };
    let mine = 2 * u + usize::from(place != RefPlace::First);
    if mine != classes[0] {
      self.passed = 0;
      self.turn = mine;
    } else if classes.len() > 1 {
      self.passed += u64::from(octets);
    } else {
      self.passed = 0;
    }
    if place != RefPlace::First && !self.sequence[u].is_empty() && !self.ring[u].is_empty() {
      self.ring_next[u] = place == RefPlace::Sequence;
    }
    self.total += u64::from(octets);
    let given = {
      let st = self.streams.get_mut(&id).unwrap();
      st.given += u64::from(octets);
      st.given
    };
    if !more {
      self.sleep(id);
    } else if place == RefPlace::Ring || (place == RefPlace::First && given >= FIRST_SHARE) {
      self.sleep(id);
      self.put(id);
    }
  }

  fn next(&self) -> Option<u32> {
    let classes = self.classes();
    if classes.is_empty() {
      return None;
    }
    let mut c = classes[0];
    if classes.len() > 1 && self.passed >= FLOOR_AFTER {
      c = classes[1..]
        .iter()
        .copied()
        .find(|&x| x > self.turn)
        .unwrap_or(classes[1]);
    }
    let u = c / 2;
    if c.is_multiple_of(2) {
      return Some(self.first[u][0]);
    }
    if !self.sequence[u].is_empty() && !self.ring[u].is_empty() {
      return Some(if self.ring_next[u] {
        self.ring[u][0]
      } else {
        self.sequence[u][0]
      });
    }
    if !self.sequence[u].is_empty() {
      Some(self.sequence[u][0])
    } else {
      Some(self.ring[u][0])
    }
  }

  fn classes(&self) -> Vec<usize> {
    (0usize..16)
      .filter(|&c| {
        if c.is_multiple_of(2) {
          !self.first[c / 2].is_empty()
        } else {
          !self.sequence[c / 2].is_empty() || !self.ring[c / 2].is_empty()
        }
      })
      .collect()
  }

  fn put(&mut self, id: u32) {
    let (stream_id, place, u) = {
      let st = self.streams.get_mut(&id).unwrap();
      let place = if st.given < FIRST_SHARE {
        RefPlace::First
      } else if self.rfc9218 && !st.shares {
        RefPlace::Sequence
      } else {
        RefPlace::Ring
      };
      st.place = Some(place);
      (st.id, place, st.urgency)
    };
    match place {
      RefPlace::First => self.first[u].push(stream_id),
      RefPlace::Ring => self.ring[u].push(stream_id),
      RefPlace::Sequence => {
        self.sequence[u].push(stream_id);
        self.sequence[u].sort_unstable();
      }
    }
  }
}

#[derive(Debug, Clone)]
enum RefOp {
  Open {
    urgency: u8,
    shares: bool,
  },
  Close(usize),
  Wake(usize),
  Sleep(usize),
  Priority {
    pick: usize,
    urgency: u8,
    shares: bool,
  },
  Signal,
  Send {
    octets: u32,
    more: bool,
  },
}

fn ref_op_strategy() -> impl Strategy<Value = RefOp> {
  prop_oneof![
    6 => (0u8..=10, any::<bool>()).prop_map(|(urgency, shares)| RefOp::Open { urgency, shares }),
    2 => (0usize..60).prop_map(RefOp::Close),
    10 => (0usize..60).prop_map(RefOp::Wake),
    3 => (0usize..60).prop_map(RefOp::Sleep),
    4 => (0usize..60, 0u8..=10, any::<bool>()).prop_map(|(pick, urgency, shares)| RefOp::Priority {
      pick,
      urgency,
      shares,
    }),
    1 => Just(RefOp::Signal),
    24 => (
      prop_oneof![Just(16_384u32), Just(16_358u32), 1u32..=16_384],
      any::<bool>(),
    ).prop_map(|(octets, more)| RefOp::Send { octets, more }),
  ]
}

proptest! {
  #[test]
  fn the_scheduler_is_the_reference(
    rfc9218 in any::<bool>(),
    ops in vec(ref_op_strategy(), 1..=180),
  ) {
    let mut sched = Scheduler::new(rfc9218);
    let mut reference = RefScheduler::new(rfc9218);
    let mut live: Vec<(u32, u32)> = Vec::new(); // (id, slot_index)
    let mut idx_to_id: HashMap<u32, u32> = HashMap::new();
    let mut next_id = 1u32;
    let mut step = 0u32;

    for op in ops {
      match op {
        RefOp::Open { urgency, shares } => {
          if live.len() < 60 {
            let id = next_id;
            next_id += 2;
            let at = scrambled_index(step);
            step += 1;
            idx_to_id.entry(at).or_insert_with(|| {
              sched.open(at, sid(id), urgency, shares).unwrap();
              reference.open(id, usize::from(urgency.min(7)), shares);
              live.push((id, at));
              id
            });
          }
        }
        RefOp::Close(pick) => {
          if !live.is_empty() {
            let (id, at) = live.swap_remove(pick % live.len());
            idx_to_id.remove(&at);
            sched.close(at);
            reference.close(id);
          }
        }
        RefOp::Wake(pick) => {
          if !live.is_empty() {
            let (id, at) = live[pick % live.len()];
            sched.wake(at);
            reference.wake(id);
          }
        }
        RefOp::Sleep(pick) => {
          if !live.is_empty() {
            let (id, at) = live[pick % live.len()];
            sched.sleep(at);
            reference.sleep(id);
          }
        }
        RefOp::Priority { pick, urgency, shares } => {
          if !live.is_empty() {
            let (id, at) = live[pick % live.len()];
            sched.priority(at, urgency, shares);
            reference.priority(id, usize::from(urgency.min(7)), shares);
          }
        }
        RefOp::Signal => {
          sched.signal();
          reference.signal();
        }
        RefOp::Send { octets, more } => {
          if let Some(at) = sched.next() {
            let id = idx_to_id[&at];
            prop_assert_eq!(reference.next(), Some(id));
            sched.sent(at, octets, more);
            reference.sent(id, octets, more);
          }
        }
      }

      // Ask `next` twice on both models after every step so a `next` that mutates floor or
      // alternation state fails immediately.
      let a1 = sched.next().map(|at| idx_to_id[&at]);
      let a2 = sched.next().map(|at| idx_to_id[&at]);
      let r1 = reference.next();
      let r2 = reference.next();
      prop_assert_eq!(a1, r1);
      prop_assert_eq!(a2, r1);
      prop_assert_eq!(a1, a2);
      prop_assert_eq!(r1, r2);
      prop_assert_eq!(sched.is_empty(), r1.is_none());
    }
  }
}

#[test]
fn the_counters_go_beyond_32_bits() {
  let mut sched = Scheduler::new(false);
  let bulk = 7u32;
  let bursty = 2u32;
  sched.open(bulk, sid(1), 3, false).unwrap();
  sched.open(bursty, sid(3), 3, false).unwrap();
  sched.wake(bulk);

  // Send 327,680 frames of 16,384 octets (5 GiB, well beyond 2^32) on `bulk`.
  for _ in 0..327_680 {
    assert_eq!(sched.next(), Some(bulk));
    sched.sent(bulk, 16_384, true);
  }
  assert!(sched.total > u64::from(u32::MAX));

  // Three times in a row, `bursty` wakes with 64 frames (1 MiB) of `bulk` in between; each time
  // its initial share of two frames must renew and preempt `bulk` immediately.
  for round in 0..3 {
    sched.wake(bursty);
    assert_eq!(sched.next(), Some(bursty), "round {round} first frame");
    sched.sent(bursty, 16_384, true);
    assert_eq!(sched.next(), Some(bursty), "round {round} second frame");
    sched.sent(bursty, 16_384, false);
    for _ in 0..64 {
      assert_eq!(sched.next(), Some(bulk));
      sched.sent(bulk, 16_384, true);
    }
  }
}

proptest! {
  #[test]
  fn nobody_starves(
    rfc9218 in any::<bool>(),
    ops in vec(ref_op_strategy(), 1..=350),
  ) {
    let mut sched = Scheduler::new(rfc9218);
    let mut live: Vec<u32> = Vec::new();
    let mut next_id = 1u32;
    let mut step = 0u32;
    let mut waited = [0u64; 16];

    // Seed persistent streams across urgencies so multiple classes always contend.
    for u in [0u8, 2, 4, 7] {
      let at = scrambled_index(step);
      step += 1;
      sched.open(at, sid(next_id), u, u.is_multiple_of(2)).unwrap();
      next_id += 2;
      sched.wake(at);
      live.push(at);
    }

    for op in ops {
      match op {
        RefOp::Open { urgency, shares } => {
          if live.len() < 40 {
            let at = scrambled_index(step);
            step += 1;
            if !live.contains(&at) {
              sched.open(at, sid(next_id), urgency, shares).unwrap();
              next_id += 2;
              sched.wake(at);
              live.push(at);
            }
          }
        }
        RefOp::Close(pick) => {
          if live.len() > 4 {
            let at = live.swap_remove(4 + (pick % (live.len() - 4)));
            sched.close(at);
          }
        }
        RefOp::Wake(pick) => {
          let at = live[pick % live.len()];
          sched.wake(at);
        }
        RefOp::Sleep(pick) => {
          if live.len() > 4 {
            let at = live[4 + (pick % (live.len() - 4))];
            sched.sleep(at);
          }
        }
        RefOp::Priority { pick, urgency, shares } => {
          let at = live[pick % live.len()];
          sched.priority(at, urgency, shares);
        }
        RefOp::Signal => {
          sched.signal();
        }
        RefOp::Send { octets, more } => {
          if let Some(at) = sched.next() {
            let active_before = sched.mask;
            let node = sched.nodes[at as usize];
            let mine = usize::from(node.urgency) * 2 + usize::from(node.place != Place::First);
            for (c, wait) in waited.iter_mut().enumerate() {
              if (active_before & (1u16 << c)) == 0 || c == mine {
                *wait = 0;
              } else {
                *wait += u64::from(octets);
                prop_assert!(
                  *wait < 4_400_000,
                  "class {} starved after waiting {} octets",
                  c,
                  *wait
                );
              }
            }
            // Keep the four seeded streams always coming back (`more = true`).
            let keep_going = live[..4].contains(&at) || more;
            sched.sent(at, octets, keep_going);
          }
        }
      }

      // Reset counters for any class that became empty (had a break).
      for (c, wait) in waited.iter_mut().enumerate() {
        if (sched.mask & (1u16 << c)) == 0 {
          *wait = 0;
        }
      }
    }
  }
}

/// A frame that goes out past the lists is accounted for like one of a stream alone in them.
#[test]
fn a_stream_past_the_lists_counts_like_a_lone_one() {
  let [mut listed, mut past] = std::array::from_fn(|_| {
    let mut sched = Scheduler::new(true);
    for (at, id, urgency) in [(0, 1, 3), (1, 3, 4)] {
      sched.open(at, sid(id), urgency, false).unwrap();
      sched.wake(at);
    }
    // The less urgent stream waits while the other one sends.
    sched.sent(0, 16_384, true);
    sched.sent(0, 16_384, false);
    sched.sleep(1);
    sched
  });
  assert!(listed.passed > 0 && listed.is_empty());

  for sched in [&mut listed, &mut past] {
    sched.open(2, sid(5), 3, false).unwrap();
  }
  listed.wake(2);
  assert_eq!(listed.next(), Some(2));
  listed.sent(2, 1_000, false);
  past.sent_alone(1_000);
  for sched in [&mut listed, &mut past] {
    sched.close(2);
    assert!(sched.is_empty());
  }

  let counters = |sched: &Scheduler| (sched.total, sched.passed, sched.turn, sched.ring_next);
  assert_eq!(counters(&listed), counters(&past));
  assert_eq!(past.passed, 0);
}

#[derive(Debug, Clone)]
enum InvariantOp {
  Open {
    slot: u32,
    urgency: u8,
    shares: bool,
  },
  Close(u32),
  Wake(u32),
  Sleep(u32),
  Priority {
    slot: u32,
    urgency: u8,
    shares: bool,
  },
  Signal,
  SendNext {
    octets: u32,
    more: bool,
  },
  SendArbitrary {
    slot: u32,
    octets: u32,
    more: bool,
  },
  Shrink,
}

fn invariant_op_strategy() -> impl Strategy<Value = InvariantOp> {
  prop_oneof![
    5 => (0u32..24, 0u8..=10, any::<bool>()).prop_map(|(slot, urgency, shares)| InvariantOp::Open {
      slot,
      urgency,
      shares,
    }),
    3 => (0u32..28).prop_map(InvariantOp::Close),
    6 => (0u32..28).prop_map(InvariantOp::Wake),
    4 => (0u32..28).prop_map(InvariantOp::Sleep),
    4 => (0u32..28, 0u8..=10, any::<bool>()).prop_map(|(slot, urgency, shares)| {
      InvariantOp::Priority {
        slot,
        urgency,
        shares,
      }
    }),
    1 => Just(InvariantOp::Signal),
    10 => (1u32..=16_384, any::<bool>()).prop_map(|(octets, more)| InvariantOp::SendNext {
      octets,
      more,
    }),
    4 => (0u32..28, 1u32..=16_384, any::<bool>()).prop_map(|(slot, octets, more)| {
      InvariantOp::SendArbitrary { slot, octets, more }
    }),
    1 => Just(InvariantOp::Shrink),
  ]
}

fn check_chain(
  nodes: &[Node],
  chain: Chain,
  expected_place: Place,
  expected_urgency: u8,
  seen: &mut HashSet<u32>,
) -> Result<bool, TestCaseError> {
  if chain.head == NONE {
    prop_assert_eq!(chain.tail, NONE);
    return Ok(false);
  }
  prop_assert_ne!(chain.tail, NONE);
  let mut cur = chain.head;
  let mut prev = NONE;
  let mut steps = 0usize;
  while cur != NONE {
    steps += 1;
    prop_assert!(steps <= nodes.len(), "cycle in chain");
    let node = nodes[cur as usize];
    prop_assert!(node.open);
    prop_assert_eq!(node.place, expected_place);
    prop_assert_eq!(node.urgency, expected_urgency);
    prop_assert_eq!(node.prev, prev);
    prop_assert!(
      seen.insert(cur),
      "stream {} appeared in more than one list",
      cur
    );
    prev = cur;
    cur = node.next;
  }
  prop_assert_eq!(prev, chain.tail);
  Ok(true)
}

fn verify_scheduler_invariants(
  sched: &Scheduler,
  expected_open: &HashSet<u32>,
  expected_ready: &HashSet<u32>,
) -> Result<(), TestCaseError> {
  let mut seen: HashSet<u32> = HashSet::new();
  let mut expected_mask = 0u16;
  let mut walked_seq_counts = [0u32; URGENCIES];

  for u in 0..URGENCIES {
    if check_chain(
      &sched.nodes,
      sched.first[u],
      Place::First,
      u as u8,
      &mut seen,
    )? {
      expected_mask |= 1u16 << (u * 2);
    }
    if check_chain(&sched.nodes, sched.ring[u], Place::Ring, u as u8, &mut seen)? {
      expected_mask |= 1u16 << (u * 2 + 1);
    }
  }

  let seq = sched.sequence.items();
  for pair in seq.windows(2) {
    prop_assert!(pair[0] < pair[1], "sequence not strictly sorted");
  }
  for &(u, id, at) in seq {
    prop_assert!(u <= MAX_URGENCY);
    let node = sched.nodes[at as usize];
    prop_assert!(node.open);
    prop_assert_eq!(node.place, Place::Sequence);
    prop_assert_eq!(node.urgency, u);
    prop_assert_eq!(node.id, id);
    prop_assert_eq!(node.prev, NONE);
    prop_assert_eq!(node.next, NONE);
    prop_assert!(
      seen.insert(at),
      "stream {} appeared in more than one list",
      at
    );
    walked_seq_counts[usize::from(u)] += 1;
    expected_mask |= 1u16 << (usize::from(u) * 2 + 1);
  }

  prop_assert_eq!(sched.seq_counts, walked_seq_counts);
  prop_assert_eq!(sched.mask, expected_mask);
  prop_assert_eq!(sched.open_count, expected_open.len());
  prop_assert_eq!(sched.is_empty(), expected_ready.is_empty());
  prop_assert_eq!(&seen, expected_ready);

  let mut open_by_urgency = [0u32; URGENCIES];
  for node in sched.nodes.iter().filter(|node| node.open) {
    open_by_urgency[usize::from(node.urgency)] += 1;
  }
  prop_assert_eq!(sched.open_by_urgency, open_by_urgency);
  prop_assert_eq!(
    sched.most_urgent_open().map(usize::from),
    open_by_urgency.iter().position(|&count| count > 0)
  );

  for (idx, node) in sched.nodes.iter().enumerate() {
    let at = idx as u32;
    prop_assert_eq!(node.open, expected_open.contains(&at));
    if !node.open || node.place == Place::None {
      prop_assert!(!seen.contains(&at));
      prop_assert_eq!(node.prev, NONE);
      prop_assert_eq!(node.next, NONE);
    }
  }
  Ok(())
}

proptest! {
  #[test]
  fn a_stream_is_in_one_list(
    rfc9218 in any::<bool>(),
    ops in vec(invariant_op_strategy(), 1..=160),
  ) {
    let mut sched = Scheduler::new(rfc9218);
    let mut open: HashSet<u32> = HashSet::new();
    let mut ready: HashSet<u32> = HashSet::new();
    let mut next_id = 1u32;

    for op in ops {
      match op {
        InvariantOp::Open { slot, urgency, shares } => {
          sched.open(slot, sid(next_id), urgency, shares).unwrap();
          next_id += 2;
          // Re-opening an open slot closes the old stream first, leaving the new one unlisted.
          open.insert(slot);
          ready.remove(&slot);
        }
        InvariantOp::Close(slot) => {
          sched.close(slot);
          open.remove(&slot);
          ready.remove(&slot);
        }
        InvariantOp::Wake(slot) => {
          sched.wake(slot);
          if open.contains(&slot) {
            ready.insert(slot);
          }
        }
        InvariantOp::Sleep(slot) => {
          sched.sleep(slot);
          ready.remove(&slot);
        }
        InvariantOp::Priority { slot, urgency, shares } => {
          sched.priority(slot, urgency, shares);
        }
        InvariantOp::Signal => {
          sched.signal();
        }
        InvariantOp::SendNext { octets, more } => {
          if let Some(at) = sched.next() {
            prop_assert!(ready.contains(&at));
            sched.sent(at, octets, more);
            if !more {
              ready.remove(&at);
            }
          }
        }
        InvariantOp::SendArbitrary { slot, octets, more } => {
          // Exercises `sent` on closed slots and on open streams currently in no list: neither may
          // add the stream to any list.
          sched.sent(slot, octets, more);
          if !more {
            ready.remove(&slot);
          }
        }
        InvariantOp::Shrink => {
          sched.shrink();
          if open.is_empty() {
            prop_assert_eq!(sched.capacities(), (0, 0));
          }
        }
      }

      verify_scheduler_invariants(&sched, &open, &ready)?;
    }
  }
}
