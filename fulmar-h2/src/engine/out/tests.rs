use super::*;
use crate::{
  Options,
  engine::memory::{AllowOnDrop, allow_all, refuse_after},
};
use proptest::{collection::vec, prelude::*};
use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  marker::PhantomData,
  rc::Rc,
};

fn read_all_slices<B: AsRef<[u8]>>(out: &Outbound<B>) -> (Vec<usize>, Vec<u8>) {
  let mut buf = [IoSlice::new(&[]); 64];
  let n = out.slices(&mut buf);
  assert!(n < buf.len(), "test expects fewer than 64 slices at once");
  let mut lengths = Vec::with_capacity(n);
  let mut bytes = Vec::new();
  for slice in &buf[..n] {
    lengths.push(slice.len());
    bytes.extend_from_slice(slice);
  }
  (lengths, bytes)
}

/// Makes the room for a whole chunk, and appends it.
fn push_whole<B: AsRef<[u8]>>(out: &mut Outbound<B>, front: &[u8], chunk: B) -> Result<(), B> {
  let len = chunk.as_ref().len();
  if out.make_room_for_whole(front.len(), len).is_err() {
    return Err(chunk);
  }
  out.push_whole(front, chunk, len)
}

#[derive(Default, Debug)]
struct DropLog {
  drops: Vec<usize>,
}

#[derive(Debug)]
struct TrackedChunk {
  id: usize,
  bytes: Vec<u8>,
  log: Rc<RefCell<DropLog>>,
}

impl TrackedChunk {
  fn new(log: &Rc<RefCell<DropLog>>, bytes: Vec<u8>) -> (usize, Self) {
    let mut guard = log.borrow_mut();
    let id = guard.drops.len();
    guard.drops.push(0);
    drop(guard);
    (
      id,
      Self {
        id,
        bytes,
        log: Rc::clone(log),
      },
    )
  }
}

impl AsRef<[u8]> for TrackedChunk {
  fn as_ref(&self) -> &[u8] {
    assert_eq!(
      self.log.borrow().drops[self.id],
      0,
      "chunk {} accessed after drop",
      self.id
    );
    &self.bytes
  }
}

impl Drop for TrackedChunk {
  fn drop(&mut self) {
    self.log.borrow_mut().drops[self.id] += 1;
  }
}

/// Chunk whose `as_ref()` shrinks after `push`, to prove nothing panics on a buggy `B`.
#[derive(Debug)]
struct ShrinkingChunk {
  bytes: Vec<u8>,
  calls: Cell<usize>,
}

impl AsRef<[u8]> for ShrinkingChunk {
  fn as_ref(&self) -> &[u8] {
    let c = self.calls.get();
    self.calls.set(c + 1);
    if c == 0 {
      &self.bytes
    } else {
      &self.bytes[..self.bytes.len().min(3)]
    }
  }
}

proptest! {
  #[test]
  fn a_frame_fits_after_make_room(
    vectored in any::<bool>(),
    prefix in vec(any::<u8>(), 0..=40),
    chunks in vec(
      prop_oneof![
        Just(1usize),
        Just(100),
        Just(2_047),
        Just(2_048),
        Just(2_049),
        Just(3_000),
        1usize..=5_000,
      ],
      0..=8,
    ),
    header_max in 0usize..=32,
    header_actual_ratio in 0usize..=32,
    len_seed in 0usize..=40_000,
    grant_seed in 0usize..=40_000,
  ) {
    let _guard = AllowOnDrop;
    let mut out = Outbound::<Vec<u8>>::new();
    out.set_vectored(vectored);
    out.copy(&prefix).unwrap();

    let mut q = Queue::default();
    let mut queued_bytes = Vec::new();
    for (i, size) in chunks.into_iter().enumerate() {
      let data = vec![(i as u8).wrapping_mul(37).wrapping_add(1); size];
      queued_bytes.extend_from_slice(&data);
      out.push(&mut q, data).unwrap();
    }

    let req_len = if q.is_empty() { 0 } else { len_seed % (q.octets() + 1) };
    let granted = if req_len == 0 { 0 } else { grant_seed % (req_len + 1) };
    let header_len = if header_max == 0 { 0 } else { header_actual_ratio % (header_max + 1) };
    let header = vec![0x5Au8; header_len];

    out.make_room(header_max, &q, req_len).unwrap();

    // Refuse every subsequent allocation: `frame` MUST fit for any grant <= req_len and any
    // header <= header_max.
    refuse_after(0);
    out.frame(&header, &mut q, granted).unwrap();
    allow_all();

    let (_, wire) = read_all_slices(&out);
    let mut expected = prefix;
    expected.extend_from_slice(&header);
    expected.extend_from_slice(&queued_bytes[..granted]);
    prop_assert_eq!(wire, expected);
    prop_assert_eq!(q.octets(), queued_bytes.len() - granted);
    out.clear(&mut q);

    // Explicitly verify a single 3,000-byte chunk granted only 1,500 bytes fits without growing.
    let mut single = Outbound::<Vec<u8>>::new();
    let mut sq = Queue::default();
    single.push(&mut sq, vec![0x33; 3_000]).unwrap();
    single.make_room(9, &sq, 3_000).unwrap();
    refuse_after(0);
    single.frame(&[0x09; 9], &mut sq, 1_500).unwrap();
    allow_all();
    prop_assert_eq!(single.len(), 1_509);
    single.clear(&mut sq);
  }
}

#[test]
fn a_batch_that_is_never_empty_stays_small() {
  static TWO_KIB: [u8; 2_048] = [0xCC; 2_048];

  let mut out = Outbound::<&'static [u8]>::new();
  let mut q = Queue::default();
  out.copy(&[0xAA; 40]).unwrap();
  assert_eq!(out.len(), 40);

  for i in 0..1_000_000usize {
    out.copy(&[0xBB; 17]).unwrap();
    let mut added = 17usize;
    if i.is_multiple_of(10) {
      out.push(&mut q, &TWO_KIB[..]).unwrap();
      out.frame(&[0xDD; 9], &mut q, 2_048).unwrap();
      added += 9 + 2_048;
    }
    out.advance(added).unwrap();
    assert_eq!(out.len(), 40);
  }

  let (small_bytes, parts_bytes, places_bytes) = out.memory_bytes();
  assert!(
    small_bytes < 1_024,
    "small buffer grew to {small_bytes} bytes"
  );
  assert!(
    parts_bytes < 1_024,
    "parts buffer grew to {parts_bytes} bytes"
  );
  assert!(
    places_bytes < 1_024,
    "places buffer grew to {places_bytes} bytes"
  );
  assert!(q.is_empty());
}

#[derive(Debug, Clone)]
enum WireOp {
  Push {
    q: usize,
    len: usize,
    byte: u8,
  },
  PushWhole {
    front: Vec<u8>,
    len: usize,
    byte: u8,
  },
  Copy(Vec<u8>),
  Frame {
    q: usize,
    hdr: Vec<u8>,
    take: usize,
  },
  Clear(usize),
  SetVectored(bool),
  Advance {
    step: usize,
    slice_cap: usize,
  },
}

fn wire_op_strategy() -> impl Strategy<Value = WireOp> {
  prop_oneof![
    6 => (
      0usize..4,
      prop_oneof![Just(0usize), Just(1), Just(2_047), Just(2_048), Just(2_049), 1usize..=4_096],
      any::<u8>(),
    ).prop_map(|(q, len, byte)| WireOp::Push { q, len, byte }),
    4 => (
      vec(any::<u8>(), 0..=40),
      prop_oneof![Just(0usize), Just(1), Just(2_047), Just(2_048), Just(2_049), 1usize..=4_096],
      any::<u8>(),
    ).prop_map(|(front, len, byte)| WireOp::PushWhole { front, len, byte }),
    4 => vec(any::<u8>(), 0..=40).prop_map(WireOp::Copy),
    6 => (0usize..4, vec(any::<u8>(), 0..=16), 0usize..=6_000)
      .prop_map(|(q, hdr, take)| WireOp::Frame { q, hdr, take }),
    2 => (0usize..4).prop_map(WireOp::Clear),
    2 => any::<bool>().prop_map(WireOp::SetVectored),
    6 => (0usize..=4_096, 1usize..=16).prop_map(|(step, slice_cap)| WireOp::Advance {
      step,
      slice_cap,
    }),
  ]
}

proptest! {
  #[test]
  fn the_wire_does_not_depend_on_the_cuts(ops in vec(wire_op_strategy(), 1..=120)) {
    let mut out = Outbound::<Vec<u8>>::new();
    let mut queues: [Queue; 4] = std::array::from_fn(|_| Queue::default());
    let mut model_queues: [VecDeque<u8>; 4] = std::array::from_fn(|_| VecDeque::new());
    let mut expected_wire = Vec::new();
    let mut observed_wire = Vec::new();

    for op in ops {
      match op {
        WireOp::Push { q, len, byte } => {
          let chunk = vec![byte; len];
          out.push(&mut queues[q], chunk.clone()).unwrap();
          model_queues[q].extend(chunk);
        }
        WireOp::PushWhole { front, len, byte } => {
          push_whole(&mut out, &front, vec![byte; len]).unwrap();
          expected_wire.extend_from_slice(&front);
          expected_wire.extend(std::iter::repeat_n(byte, len));
        }
        WireOp::Copy(bytes) => {
          out.copy(&bytes).unwrap();
          expected_wire.extend_from_slice(&bytes);
        }
        WireOp::Frame { q, hdr, take } => {
          let n = take.min(queues[q].octets());
          out.make_room(hdr.len(), &queues[q], n).unwrap();
          out.frame(&hdr, &mut queues[q], n).unwrap();
          expected_wire.extend_from_slice(&hdr);
          for _ in 0..n {
            expected_wire.push(model_queues[q].pop_front().unwrap());
          }
        }
        WireOp::Clear(q) => {
          out.clear(&mut queues[q]);
          model_queues[q].clear();
        }
        WireOp::SetVectored(yes) => {
          out.set_vectored(yes);
        }
        WireOp::Advance { step, slice_cap } => {
          let mut slices = vec![IoSlice::new(&[]); slice_cap];
          let used = out.slices(&mut slices);
          let available: usize = slices[..used].iter().map(|s| s.len()).sum();
          let want = step.min(available);
          let mut rem = want;
          for s in &slices[..used] {
            if rem == 0 {
              break;
            }
            let take = rem.min(s.len());
            observed_wire.extend_from_slice(&s[..take]);
            rem -= take;
          }
          out.advance(want).unwrap();
        }
      }
      prop_assert_eq!(out.end(), expected_wire.len() as u64);
      prop_assert_eq!(out.taken(), observed_wire.len() as u64);
      for (queue, model) in queues.iter().zip(&model_queues) {
        prop_assert_eq!(queue.octets(), model.len());
      }
    }

    // Drain any remaining octets from the batch.
    while !out.is_empty() {
      let mut slices = [IoSlice::new(&[]); 8];
      let used = out.slices(&mut slices);
      prop_assert!(used > 0);
      let mut took = 0usize;
      for s in &slices[..used] {
        observed_wire.extend_from_slice(s);
        took += s.len();
      }
      out.advance(took).unwrap();
    }
    for q in &mut queues {
      out.clear(q);
    }
    prop_assert_eq!(observed_wire, expected_wire);
    prop_assert_eq!(out.taken(), out.end());
  }
}

#[test]
fn a_reset_keeps_what_was_promised() {
  let log = Rc::new(RefCell::new(DropLog::default()));
  let mut out = Outbound::<TrackedChunk>::new();
  let mut q = Queue::default();

  let (id0, c0) = TrackedChunk::new(&log, vec![0x11; 3_000]);
  let (id1, c1) = TrackedChunk::new(&log, vec![0x22; 5_000]);
  let (id2, c2) = TrackedChunk::new(&log, vec![0x33; 4_000]);
  out.push(&mut q, c0).unwrap();
  out.push(&mut q, c1).unwrap();
  out.push(&mut q, c2).unwrap();

  // Promise 3,000 from c0 and 3,000 from c1 (both >= 2 KiB, so held by reference).
  let hdr = [0xAA; 9];
  out.frame(&hdr, &mut q, 6_000).unwrap();
  assert_eq!(q.octets(), 6_000);

  // Reset the stream: c2 is dropped immediately, while c0 and c1 stay alive for the batch.
  out.clear(&mut q);
  assert!(q.is_empty());
  assert_eq!(log.borrow().drops[id0], 0);
  assert_eq!(log.borrow().drops[id1], 0);
  assert_eq!(log.borrow().drops[id2], 1);

  let (lens, wire) = read_all_slices(&out);
  assert_eq!(lens, [9, 3_000, 3_000]);
  let mut expected = Vec::new();
  expected.extend_from_slice(&hdr);
  expected.extend_from_slice(&[0x11; 3_000]);
  expected.extend_from_slice(&[0x22; 3_000]);
  assert_eq!(wire, expected);

  out.advance(out.len()).unwrap();
  assert_eq!(log.borrow().drops[id0], 1);
  assert_eq!(log.borrow().drops[id1], 1);
  assert_eq!(log.borrow().drops[id2], 1);
}

#[derive(Debug, Clone)]
enum DropOp {
  Push { q: usize, len: usize },
  PushWhole(usize),
  Frame { q: usize, take: usize },
  Clear(usize),
  Advance(usize),
  DropBatch,
  SetVectored(bool),
  Shrink,
}

fn drop_op_strategy() -> impl Strategy<Value = DropOp> {
  prop_oneof![
    6 => (0usize..3, prop_oneof![Just(0usize), Just(500), Just(2_048), Just(3_500)])
      .prop_map(|(q, len)| DropOp::Push { q, len }),
    4 => prop_oneof![Just(0usize), Just(500), Just(2_048), Just(3_500)]
      .prop_map(DropOp::PushWhole),
    6 => (0usize..3, 0usize..=5_000).prop_map(|(q, take)| DropOp::Frame { q, take }),
    3 => (0usize..3).prop_map(DropOp::Clear),
    5 => (0usize..=5_000).prop_map(DropOp::Advance),
    1 => Just(DropOp::DropBatch),
    2 => any::<bool>().prop_map(DropOp::SetVectored),
    1 => Just(DropOp::Shrink),
  ]
}

proptest! {
  #[test]
  fn every_chunk_is_dropped_once(ops in vec(drop_op_strategy(), 1..=100)) {
    let log = Rc::new(RefCell::new(DropLog::default()));
    let mut out = Outbound::<TrackedChunk>::new();
    let mut queues: [Queue; 3] = std::array::from_fn(|_| Queue::default());

    for op in ops {
      match op {
        DropOp::Push { q, len } => {
          let (id, chunk) = TrackedChunk::new(&log, vec![0x42; len]);
          out.push(&mut queues[q], chunk).unwrap();
          if len == 0 {
            prop_assert_eq!(log.borrow().drops[id], 1);
          }
        }
        DropOp::PushWhole(len) => {
          let (_, chunk) = TrackedChunk::new(&log, vec![0x42; len]);
          push_whole(&mut out, &[0u8; 9], chunk).unwrap();
        }
        DropOp::Frame { q, take } => {
          let n = take.min(queues[q].octets());
          out.frame(&[0u8; 9], &mut queues[q], n).unwrap();
        }
        DropOp::Clear(q) => out.clear(&mut queues[q]),
        DropOp::Advance(n) => {
          let step = n.min(out.len());
          out.advance(step).unwrap();
        }
        DropOp::DropBatch => out.drop_batch(),
        DropOp::SetVectored(yes) => out.set_vectored(yes),
        DropOp::Shrink => out.shrink(),
      }

      // Reading slices accesses every chunk named by the batch; `TrackedChunk::as_ref` asserts
      // that none of them was dropped early.
      let mut slices = [IoSlice::new(&[]); 32];
      let used = out.slices(&mut slices);
      for s in &slices[..used] {
        let _ = s.len();
      }
      for &count in &log.borrow().drops {
        prop_assert!(count <= 1, "chunk dropped more than once: {}", count);
      }
    }

    for q in &mut queues {
      out.clear(q);
    }
    out.drop_batch();
    for (id, &count) in log.borrow().drops.iter().enumerate() {
      prop_assert_eq!(count, 1, "chunk {} drop count was {}", id, count);
    }

    // A misbehaving `AsRef` whose length shrinks after `push` must never panic.
    let mut buggy_out = Outbound::<ShrinkingChunk>::new();
    let mut bq = Queue::default();
    buggy_out
      .push(
        &mut bq,
        ShrinkingChunk {
          bytes: vec![7u8; 3_000],
          calls: Cell::new(0),
        },
      )
      .unwrap();
    buggy_out.frame(&[1u8; 9], &mut bq, 100).unwrap();
    buggy_out.frame(&[2u8; 9], &mut bq, 2_500).unwrap();
    let mut buf = [IoSlice::new(&[]); 8];
    let _ = buggy_out.slices(&mut buf);
    buggy_out.clear(&mut bq);
    buggy_out.drop_batch();
  }
}

#[test]
fn chunks_need_not_be_clone() {
  struct UniqueChunk {
    data: Vec<u8>,
    _not_send: PhantomData<*const u8>,
  }

  impl AsRef<[u8]> for UniqueChunk {
    fn as_ref(&self) -> &[u8] {
      &self.data
    }
  }

  let mut out = Outbound::<UniqueChunk>::new();
  let mut q = Queue::default();
  out
    .push(
      &mut q,
      UniqueChunk {
        data: vec![0x7E; 2_500],
        _not_send: PhantomData,
      },
    )
    .ok()
    .expect("push succeeds");
  out.make_room(9, &q, 2_500).unwrap();
  out.frame(&[0x01; 9], &mut q, 2_500).unwrap();

  let (lens, wire) = read_all_slices(&out);
  assert_eq!(lens, [9, 2_500]);
  assert_eq!(&wire[..9], &[0x01; 9]);
  assert_eq!(&wire[9..], &[0x7E; 2_500]);
  out.advance(2_509).unwrap();
  out.shrink();
}

#[test]
fn small_and_large_pieces() {
  let cases: &[(&[usize], &[usize], &[usize])] = &[
    (&[2_047], &[2_047], &[2_056]),
    (&[2_048], &[2_048], &[9, 2_048]),
    (&[2_049], &[2_049], &[9, 2_049]),
    (
      &[3_000, 100, 5, 2_048, 2_047],
      &[7_200],
      &[9, 3_000, 105, 2_048, 2_047],
    ),
    (
      &[10_000],
      &[2_500, 2_500, 2_500, 2_500],
      &[9, 2_500, 9, 2_500, 9, 2_500, 9, 2_500],
    ),
    (&[10_000], &[8_000, 2_000], &[9, 8_000, 2_009]),
  ];

  // Vectored writes: exact slice table.
  for &(chunks, frames, want_slices) in cases {
    let mut out = Outbound::<Vec<u8>>::new();
    let mut q = Queue::default();
    for &c in chunks {
      out.push(&mut q, vec![0xAB; c]).unwrap();
    }
    for &f in frames {
      out.frame(&[0x09; 9], &mut q, f).unwrap();
    }
    let (lens, _) = read_all_slices(&out);
    assert_eq!(lens, want_slices);
    assert!(q.is_empty());
  }

  // Non-vectored writes: every frame sequence collapses into one contiguous slice.
  for &(chunks, frames, _) in cases {
    let mut out = Outbound::<Vec<u8>>::new();
    out.set_vectored(false);
    let mut q = Queue::default();
    for &c in chunks {
      out.push(&mut q, vec![0xAB; c]).unwrap();
    }
    let mut total = 0usize;
    for &f in frames {
      out.frame(&[0x09; 9], &mut q, f).unwrap();
      total += 9 + f;
    }
    let (lens, _) = read_all_slices(&out);
    assert_eq!(lens, [total]);
    assert!(q.is_empty());
  }

  // Toggling vectored off mid-batch keeps existing chunk parts intact and copies only new frames.
  let mut out = Outbound::<Vec<u8>>::new();
  let mut q = Queue::default();
  out.push(&mut q, vec![1u8; 3_000]).unwrap();
  out.push(&mut q, vec![2u8; 3_000]).unwrap();
  out.frame(&[0u8; 9], &mut q, 3_000).unwrap();
  out.set_vectored(false);
  out.frame(&[0u8; 9], &mut q, 3_000).unwrap();
  let (lens, _) = read_all_slices(&out);
  assert_eq!(lens, [9, 3_000, 3_009]);
}

#[test]
fn a_whole_chunk_makes_the_batch_that_its_frame_makes() {
  for vectored in [true, false] {
    for before in [&b""[..], b"before"] {
      for len in [1, 2_047, 2_048, 2_049, 16_384] {
        let [mut whole, mut framed] = std::array::from_fn(|_| {
          let mut out = Outbound::<Vec<u8>>::new();
          out.set_vectored(vectored);
          out.copy(before).unwrap();
          out
        });
        push_whole(&mut whole, &[0x09; 20], vec![0xAB; len]).unwrap();
        let mut q = Queue::default();
        framed.push(&mut q, vec![0xAB; len]).unwrap();
        framed.frame(&[0x09; 20], &mut q, len).unwrap();

        assert_eq!(read_all_slices(&whole), read_all_slices(&framed));
        assert_eq!(whole.len(), framed.len());
        assert_eq!(whole.end(), framed.end());
      }
    }
  }
}

#[test]
fn a_whole_chunk_without_memory_changes_nothing() {
  let _guard = AllowOnDrop;
  for vectored in [true, false] {
    for len in [2_047, 2_048] {
      let mut refused = 0;
      loop {
        let mut out = Outbound::<Vec<u8>>::new();
        out.set_vectored(vectored);
        out.copy(b"before").unwrap();
        let before = read_all_slices(&out);

        refuse_after(refused);
        let pushed = push_whole(&mut out, &[0x09; 20], vec![0xAB; len]);
        allow_all();
        let Err(chunk) = pushed else {
          assert_eq!(out.len(), 6 + 20 + len);
          break;
        };
        assert_eq!(chunk, vec![0xAB; len]);
        assert_eq!(read_all_slices(&out), before);
        assert_eq!(out.end(), 6);
        refused += 1;
      }
      assert!(refused > 0, "{len} octets need memory");
    }
  }
}

#[test]
fn a_dropped_batch_was_not_taken() {
  let log = Rc::new(RefCell::new(DropLog::default()));
  let mut out = Outbound::<TrackedChunk>::new();
  let mut q = Queue::default();

  let (id, chunk) = TrackedChunk::new(&log, vec![0x55; 4_000]);
  out.push(&mut q, chunk).unwrap();
  out.frame(&[0x01; 9], &mut q, 4_000).unwrap();
  assert_eq!(out.len(), 4_009);
  assert_eq!(out.taken(), 0);
  assert_eq!(out.end(), 4_009);

  out.advance(2_000).unwrap();
  assert_eq!(out.taken(), 2_000);
  assert_eq!(out.len(), 2_009);
  assert_eq!(out.end(), 4_009);
  assert_eq!(log.borrow().drops[id], 0);

  out.drop_batch();
  assert_eq!(out.taken(), 2_000);
  assert_eq!(out.end(), 2_000);
  assert_eq!(out.len(), 0);
  assert!(out.is_empty());
  assert_eq!(log.borrow().drops[id], 1);

  out.copy(b"after").unwrap();
  let (lens, wire) = read_all_slices(&out);
  assert_eq!(lens, [5]);
  assert_eq!(wire, b"after");
  assert_eq!(out.taken(), 2_000);
  assert_eq!(out.end(), 2_005);
}

#[test]
fn slices_fit() {
  let mut out = Outbound::<Vec<u8>>::new();
  let mut q = Queue::default();
  out.push(&mut q, vec![0x11; 2_500]).unwrap();
  out.push(&mut q, vec![0x22; 2_500]).unwrap();
  out.frame(&[0xAA; 9], &mut q, 2_500).unwrap();
  out.frame(&[0xBB; 9], &mut q, 2_500).unwrap();
  out.copy(b"tail").unwrap();
  // Parts: [Small(9), Chunk(2500), Small(9), Chunk(2500), Small(4)] -> 5 slices.

  let mut zero: [IoSlice<'_>; 0] = [];
  assert_eq!(out.slices(&mut zero), 0);

  let mut one = [IoSlice::new(&[])];
  assert_eq!(out.slices(&mut one), 1);
  assert_eq!(&*one[0], &[0xAA; 9]);

  let mut three = [IoSlice::new(&[]); 3];
  assert_eq!(out.slices(&mut three), 3);
  let prefix_len: usize = three.iter().map(|s| s.len()).sum();
  assert_eq!(prefix_len, 9 + 2_500 + 9);
  let mut prefix = Vec::new();
  for s in &three {
    prefix.extend_from_slice(s);
  }
  assert_eq!(&prefix[..9], &[0xAA; 9]);
  assert_eq!(&prefix[9..2_509], &[0x11; 2_500]);
  assert_eq!(&prefix[2_509..], &[0xBB; 9]);

  out.advance(prefix_len).unwrap();
  let (rest_lens, rest_bytes) = read_all_slices(&out);
  assert_eq!(rest_lens, [2_500, 4]);
  assert_eq!(&rest_bytes[..2_500], &[0x22; 2_500]);
  assert_eq!(&rest_bytes[2_500..], b"tail");

  out.advance(out.len()).unwrap();
  let mut more = [IoSlice::new(&[]); 4];
  assert_eq!(out.slices(&mut more), 0);
}

#[test]
fn too_much_is_refused() {
  let mut out = Outbound::<Vec<u8>>::new();
  assert_eq!(out.advance(1), Err(WriteOverrun));

  let mut q = Queue::default();
  out.push(&mut q, vec![0x33; 3_000]).unwrap();
  out.frame(&[0x44; 9], &mut q, 3_000).unwrap();
  let before = read_all_slices(&out);

  assert_eq!(out.advance(3_010), Err(WriteOverrun));
  assert_eq!(out.len(), 3_009);
  assert_eq!(out.taken(), 0);
  assert_eq!(out.end(), 3_009);
  assert_eq!(read_all_slices(&out), before);
}

#[test]
fn nothing_secret_is_printed() {
  let secret = b"SECRET_PAYLOAD_9876543210";
  let mut out = Outbound::<Vec<u8>>::new();
  let mut q = Queue::default();

  let mut large = vec![b'x'; 2_048];
  large[..secret.len()].copy_from_slice(secret);
  out.copy(secret).unwrap();
  out.push(&mut q, large).unwrap();
  out.frame(secret, &mut q, 2_048).unwrap();

  let out_dbg = format!("{out:?}");
  assert!(out_dbg.contains("Outbound"));
  assert!(!out_dbg.contains("SECRET_PAYLOAD"));
  assert!(!out_dbg.contains("9876543210"));
  assert!(!out_dbg.contains("xxxx"));

  let client_dbg = format!("{:?}", Options::client());
  let server_dbg = format!("{:?}", Options::server());
  assert!(client_dbg.contains("Options"));
  assert!(server_dbg.contains("Options"));
  assert!(!client_dbg.contains("SECRET_PAYLOAD"));
  assert!(!server_dbg.contains("SECRET_PAYLOAD"));
}
