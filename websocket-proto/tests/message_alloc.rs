//! Allocator tests for [`Message`] and [`MessageAssembler`].
//!
//! Exercises:
//! - exact allocation and copy counts with a counting allocator across single
//!   chunks, multi-chunk streams, and splits inside multi-byte UTF-8 scalars;
//! - refusal recovery (`AssembleError::OutOfMemory`) when an allocator rejects
//!   its `n`-th request for every `n` until assembly completes;
//! - per-clone arena isolation confirming every allocation returns to the
//!   exact clone that created it;
//! - minimal bounds on `A` for `Clone`, `PartialEq`, and `Debug`, exact
//!   `Debug` formatting parity, and handle size guarantees.

#![cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]

use core::{
  alloc::{AllocError, Allocator, Layout},
  ptr::NonNull,
  time::Duration,
};
use std::{alloc::Global, cell::RefCell, collections::BTreeMap, rc::Rc};
use websocket_proto::{
  AssembleError, BinaryBuf, Connection, ConnectionConfig, Instant, Message, MessageAssembler,
  Negotiated, TextBuf,
  connection::{Event, role::Server},
  frame::{FrameHeader, Opcode, mask as apply_mask},
};

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Tick(u64);

impl Instant for Tick {
  fn checked_add_duration(self, duration: Duration) -> Option<Self> {
    u64::try_from(duration.as_micros())
      .ok()
      .and_then(|micros| self.0.checked_add(micros))
      .map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
    self.0.checked_sub(earlier.0).map(Duration::from_micros)
  }
}

fn server() -> Connection<Tick, Server> {
  Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new(),
    Server::new(),
    Tick(0),
  )
}

fn masked_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
  let key = [0x37, 0xFA, 0x21, 0x3Du8];
  let hdr = FrameHeader::new(opcode, payload.len() as u64)
    .with_fin(fin)
    .with_mask(Some(key));
  let mut buf = vec![0u8; hdr.header_len() + payload.len()];
  let n = hdr.encode(&mut buf).expect("header fits");
  buf[n..].copy_from_slice(payload);
  apply_mask(&mut buf[n..], key, 0);
  buf
}

fn text_frame(payload: &str, fin: bool) -> Vec<u8> {
  masked_frame(Opcode::Text, fin, payload.as_bytes())
}

fn bin_frame(payload: &[u8], fin: bool) -> Vec<u8> {
  masked_frame(Opcode::Binary, fin, payload)
}

fn cont_frame(payload: &[u8], fin: bool) -> Vec<u8> {
  masked_frame(Opcode::Continuation, fin, payload)
}

// ---------------------------------------------------------------------------
// 1. Counting allocator
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CountStats {
  alloc_calls: usize,
  grow_calls: usize,
  shrink_calls: usize,
  dealloc_calls: usize,
  live_blocks: usize,
  alloc_sizes: Vec<usize>,
  grow_sizes: Vec<(usize, usize)>,
}

#[derive(Clone)]
struct CountingAlloc {
  stats: Rc<RefCell<CountStats>>,
}

impl CountingAlloc {
  fn new() -> Self {
    Self {
      stats: Rc::new(RefCell::new(CountStats::default())),
    }
  }

  fn snapshot<R>(&self, f: impl FnOnce(&CountStats) -> R) -> R {
    f(&self.stats.borrow())
  }
}

// SAFETY: Every allocation delegates directly to `Global` and records only
// metadata in the shared counter.
unsafe impl Allocator for CountingAlloc {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let ptr = Global.allocate(layout)?;
    let mut stats = self.stats.borrow_mut();
    stats.alloc_calls += 1;
    stats.live_blocks += 1;
    stats.alloc_sizes.push(layout.size());
    Ok(ptr)
  }

  fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let ptr = Global.allocate_zeroed(layout)?;
    let mut stats = self.stats.borrow_mut();
    stats.alloc_calls += 1;
    stats.live_blocks += 1;
    stats.alloc_sizes.push(layout.size());
    Ok(ptr)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    // SAFETY: Caller passes a pointer and layout obtained from this allocator.
    unsafe { Global.deallocate(ptr, layout) };
    let mut stats = self.stats.borrow_mut();
    stats.dealloc_calls += 1;
    stats.live_blocks -= 1;
  }

  unsafe fn grow(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    // SAFETY: Forwarded with the exact arguments supplied by the caller.
    let next = unsafe { Global.grow(ptr, old_layout, new_layout)? };
    let mut stats = self.stats.borrow_mut();
    stats.grow_calls += 1;
    stats
      .grow_sizes
      .push((old_layout.size(), new_layout.size()));
    Ok(next)
  }

  unsafe fn grow_zeroed(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    // SAFETY: Forwarded with the exact arguments supplied by the caller.
    let next = unsafe { Global.grow_zeroed(ptr, old_layout, new_layout)? };
    let mut stats = self.stats.borrow_mut();
    stats.grow_calls += 1;
    stats
      .grow_sizes
      .push((old_layout.size(), new_layout.size()));
    Ok(next)
  }

  unsafe fn shrink(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    // SAFETY: Forwarded with the exact arguments supplied by the caller.
    let next = unsafe { Global.shrink(ptr, old_layout, new_layout)? };
    self.stats.borrow_mut().shrink_calls += 1;
    Ok(next)
  }
}

/// Feeds `wire` through `conn` and `asm`, returning the assembled message and
/// the total payload bytes pushed across all `TextChunk` / `BinaryChunk`
/// events.
fn assemble_counting(
  conn: &mut Connection<Tick, Server>,
  asm: &mut MessageAssembler<CountingAlloc>,
  wire: &mut [u8],
) -> (Message<CountingAlloc>, usize) {
  let mut events = conn.handle(Tick(0), wire).expect("open connection");
  let mut pushed_bytes = 0usize;
  let mut delivered = None;
  while let Some(ev) = events.next() {
    match &ev {
      Event::TextChunk(chunk) => pushed_bytes += chunk.prefix().len() + chunk.body().len(),
      Event::BinaryChunk(bytes) => pushed_bytes += bytes.len(),
      _ => {}
    }
    if let Some(msg) = asm.push(&ev).expect("assemble succeeds") {
      assert!(delivered.is_none(), "expected one message");
      delivered = Some(msg);
    }
  }
  (delivered.expect("message delivered"), pushed_bytes)
}

#[test]
fn counting_allocator_one_chunk_text_and_binary_copy_each_byte_once() {
  let alloc = CountingAlloc::new();
  let mut conn = server();
  let mut asm = MessageAssembler::new_in(4096, alloc.clone());

  // Empty messages allocate nothing at all.
  let mut empty_text = text_frame("", true);
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm, &mut empty_text);
  assert_eq!(msg, Message::text(""));
  assert_eq!(pushed, 0);
  drop(msg);
  alloc.snapshot(|s| {
    assert_eq!(s.alloc_calls, 0);
    assert_eq!(s.grow_calls, 0);
    assert_eq!(s.live_blocks, 0);
  });

  let mut empty_bin = bin_frame(&[], true);
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm, &mut empty_bin);
  assert_eq!(msg, Message::binary(&[]));
  assert_eq!(pushed, 0);
  drop(msg);
  alloc.snapshot(|s| {
    assert_eq!(s.alloc_calls, 0);
    assert_eq!(s.grow_calls, 0);
    assert_eq!(s.live_blocks, 0);
  });

  // One-chunk 1 KiB text: one payload-sized allocation (1024 bytes), zero
  // grows, and zero second payload copy on freeze.
  let text_payload = "a".repeat(1024);
  let mut wire = text_frame(&text_payload, true);
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm, &mut wire);
  assert_eq!(pushed, 1024);
  assert_eq!(msg, Message::text(&text_payload));
  let before_clone = alloc.snapshot(|s| s.alloc_calls);
  let cloned = msg.clone();
  assert_eq!(
    alloc.snapshot(|s| s.alloc_calls),
    before_clone,
    "Message::clone must not allocate"
  );
  assert_eq!(cloned, msg);
  alloc.snapshot(|s| {
    let payload_allocs: Vec<usize> = s
      .alloc_sizes
      .iter()
      .copied()
      .filter(|&sz| sz >= 1024)
      .collect();
    assert_eq!(
      payload_allocs,
      vec![1024],
      "1-chunk 1 KiB text allocates payload storage once (no second copy at freeze)"
    );
    assert_eq!(s.grow_calls, 0, "1-chunk text does not grow");
    assert_eq!(s.shrink_calls, 0);
    assert!(s.grow_sizes.is_empty());
    // WindowBlock (freed on freeze) + payload buffer + frozen header = 3 allocs.
    assert_eq!(s.alloc_calls, 3);
    assert_eq!(s.dealloc_calls, 1);
    assert_eq!(s.live_blocks, 2);
  });
  drop(cloned);
  drop(msg);
  alloc.snapshot(|s| assert_eq!(s.live_blocks, 0));

  // One-chunk binary: identical single payload allocation and zero grows.
  let alloc_bin = CountingAlloc::new();
  let mut asm_bin = MessageAssembler::new_in(4096, alloc_bin.clone());
  let bin_payload = vec![0x5Au8; 1024];
  let mut wire = bin_frame(&bin_payload, true);
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm_bin, &mut wire);
  assert_eq!(pushed, 1024);
  assert_eq!(msg, Message::binary(&bin_payload));
  alloc_bin.snapshot(|s| {
    let payload_allocs: Vec<usize> = s
      .alloc_sizes
      .iter()
      .copied()
      .filter(|&sz| sz >= 1024)
      .collect();
    assert_eq!(payload_allocs, vec![1024]);
    assert_eq!(s.grow_calls, 0);
    assert_eq!(s.alloc_calls, 3);
    assert_eq!(s.live_blocks, 2);
  });
  drop(msg);
  alloc_bin.snapshot(|s| assert_eq!(s.live_blocks, 0));
}

#[test]
fn counting_allocator_ten_chunks_text_and_binary() {
  let chunk_text = "0123456789".repeat(10); // 100 bytes per chunk
  let expected_text = chunk_text.repeat(10); // 1000 bytes total

  let mut wire = text_frame(&chunk_text, false);
  for i in 1..10 {
    wire.extend(cont_frame(chunk_text.as_bytes(), i == 9));
  }

  let alloc = CountingAlloc::new();
  let mut conn = server();
  let mut asm = MessageAssembler::new_in(4096, alloc.clone());
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm, &mut wire);
  assert_eq!(pushed, expected_text.len());
  assert_eq!(msg, Message::text(&expected_text));
  alloc.snapshot(|s| {
    // WindowBlock + initial 100B buffer + Frozen header = 3 alloc calls.
    // Subsequent chunks reuse or geometrically grow the existing buffer; freeze
    // allocates only the small Frozen header, never a second 1000B payload copy.
    assert_eq!(s.alloc_calls, 3);
    assert!(s.grow_calls >= 1, "10 chunks of 100B grow the buffer");
    assert_eq!(s.grow_sizes.len(), s.grow_calls);
    assert!(
      s.alloc_sizes.iter().all(|&sz| sz < expected_text.len()),
      "freeze must not make a second full-payload allocation: {:?}",
      s.alloc_sizes
    );
    assert_eq!(s.live_blocks, 2);
  });
  drop(msg);
  alloc.snapshot(|s| assert_eq!(s.live_blocks, 0));

  // Same 10-chunk pattern for binary.
  let chunk_bin = vec![0xA5u8; 100];
  let expected_bin = vec![0xA5u8; 1000];
  let mut wire = bin_frame(&chunk_bin, false);
  for i in 1..10 {
    wire.extend(cont_frame(&chunk_bin, i == 9));
  }

  let alloc = CountingAlloc::new();
  let mut asm = MessageAssembler::new_in(4096, alloc.clone());
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm, &mut wire);
  assert_eq!(pushed, expected_bin.len());
  assert_eq!(msg, Message::binary(&expected_bin));
  alloc.snapshot(|s| {
    assert_eq!(s.alloc_calls, 3);
    assert!(s.grow_calls >= 1);
    assert!(s.alloc_sizes.iter().all(|&sz| sz < expected_bin.len()));
    assert_eq!(s.live_blocks, 2);
  });
  drop(msg);
  alloc.snapshot(|s| assert_eq!(s.live_blocks, 0));
}

#[test]
fn counting_allocator_split_inside_multibyte_utf8_characters() {
  // Split both a 2-byte scalar ("é" = C3 A9) and a 4-byte scalar ("🦀" = F0 9F A6 80)
  // across frame boundaries so `TextChunk::prefix` and `TextChunk::body` both
  // carry bytes, with total length well above any metadata block size.
  let tail = "trailing-text-".repeat(20);
  let expected = format!("leading-text-é-middle-🦀-{tail}");
  let bytes = expected.as_bytes();
  let e_pos = expected.find('é').expect("contains é");
  let crab_pos = expected.find('🦀').expect("contains 🦀");

  let splits = [
    &bytes[..e_pos + 1],                // ends mid-'é'
    &bytes[e_pos + 1..crab_pos + 1],    // completes 'é' (prefix) + body + byte 0 of '🦀'
    &bytes[crab_pos + 1..crab_pos + 2], // byte 1 of '🦀'
    &bytes[crab_pos + 2..crab_pos + 3], // byte 2 of '🦀'
    &bytes[crab_pos + 3..],             // completes '🦀' (prefix) + trailing body
  ];
  let mut wire = masked_frame(Opcode::Text, false, splits[0]);
  for (idx, part) in splits[1..].iter().enumerate() {
    let is_last = idx + 2 == splits.len();
    wire.extend(masked_frame(Opcode::Continuation, is_last, part));
  }

  let alloc = CountingAlloc::new();
  let mut conn = server();
  let mut asm = MessageAssembler::new_in(4096, alloc.clone());
  let (msg, pushed) = assemble_counting(&mut conn, &mut asm, &mut wire);
  assert_eq!(pushed, expected.len(), "every UTF-8 byte pushed once");
  assert_eq!(msg, Message::text(&expected));
  alloc.snapshot(|s| {
    // One WindowBlock, one initial payload buffer (grown in place as needed),
    // one Frozen header; never a second full-length copy at freeze.
    assert_eq!(s.alloc_calls, 3);
    assert!(s.alloc_sizes.iter().all(|&sz| sz < expected.len()));
    assert_eq!(s.live_blocks, 2);
  });
  drop(msg);
  alloc.snapshot(|s| assert_eq!(s.live_blocks, 0));
}

// ---------------------------------------------------------------------------
// 2. Failing allocator (refuses its n-th call for every n until success)
// ---------------------------------------------------------------------------

struct FailState {
  fail_on: Option<usize>,
  attempts: usize,
  live_blocks: usize,
}

#[derive(Clone)]
struct FailingAlloc {
  state: Rc<RefCell<FailState>>,
}

impl FailingAlloc {
  fn failing_at(n: usize) -> Self {
    Self {
      state: Rc::new(RefCell::new(FailState {
        fail_on: Some(n),
        attempts: 0,
        live_blocks: 0,
      })),
    }
  }

  fn allow_all(&self) {
    self.state.borrow_mut().fail_on = None;
  }

  fn live_blocks(&self) -> usize {
    self.state.borrow().live_blocks
  }

  fn check_attempt(&self) -> Result<(), AllocError> {
    let mut state = self.state.borrow_mut();
    let idx = state.attempts;
    state.attempts += 1;
    if state.fail_on == Some(idx) {
      Err(AllocError)
    } else {
      Ok(())
    }
  }
}

// SAFETY: Delegates actual allocation/deallocation to `Global` when allowed.
unsafe impl Allocator for FailingAlloc {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    self.check_attempt()?;
    let ptr = Global.allocate(layout)?;
    self.state.borrow_mut().live_blocks += 1;
    Ok(ptr)
  }

  fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    self.check_attempt()?;
    let ptr = Global.allocate_zeroed(layout)?;
    self.state.borrow_mut().live_blocks += 1;
    Ok(ptr)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    // SAFETY: Caller passes a pointer and layout obtained from this allocator.
    unsafe { Global.deallocate(ptr, layout) };
    self.state.borrow_mut().live_blocks -= 1;
  }

  unsafe fn grow(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    self.check_attempt()?;
    // SAFETY: Forwarded with the exact arguments supplied by the caller.
    unsafe { Global.grow(ptr, old_layout, new_layout) }
  }

  unsafe fn grow_zeroed(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    self.check_attempt()?;
    // SAFETY: Forwarded with the exact arguments supplied by the caller.
    unsafe { Global.grow_zeroed(ptr, old_layout, new_layout) }
  }

  unsafe fn shrink(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    // SAFETY: Forwarded with the exact arguments supplied by the caller.
    unsafe { Global.shrink(ptr, old_layout, new_layout) }
  }
}

fn exercise_oom_sweep(wire_template: &[u8], expected: &Message, min_failures: usize) {
  let mut failures = 0usize;
  for n in 0..64 {
    let alloc = FailingAlloc::failing_at(n);
    let mut conn = server();
    let mut asm = MessageAssembler::new_in(8192, alloc.clone());

    let mut wire = wire_template.to_vec();
    let mut oom = false;
    let mut assembled = None;
    {
      let mut events = conn.handle(Tick(0), &mut wire).expect("open connection");
      while let Some(ev) = events.next() {
        match asm.push(&ev) {
          Ok(Some(msg)) => assembled = Some(msg),
          Ok(None) => {}
          Err(AssembleError::OutOfMemory) => {
            oom = true;
            assert_eq!(
              asm.buffered(),
              0,
              "state must be idle immediately on OutOfMemory (n={n})"
            );
            assert_eq!(
              alloc.live_blocks(),
              0,
              "in-progress buffer must be freed on OutOfMemory (n={n})"
            );
          }
          Err(other) => panic!("unexpected error at n={n}: {other:?}"),
        }
      }
    }

    if oom {
      failures += 1;
      assert!(assembled.is_none(), "aborted message must not be delivered");
      assert_eq!(asm.buffered(), 0, "state remains idle after aborted tail");
      assert_eq!(alloc.live_blocks(), 0, "no leaked blocks after refusal");

      // Next message assembles whole once memory is available again.
      alloc.allow_all();
      let mut recovery = text_frame("recovered-whole-message-after-oom", true);
      let mut got = None;
      {
        let mut events = conn
          .handle(Tick(0), &mut recovery)
          .expect("open connection");
        while let Some(ev) = events.next() {
          if let Some(msg) = asm.push(&ev).expect("recovery succeeds") {
            got = Some(msg);
          }
        }
      }
      let got = got.expect("next message after OutOfMemory must assemble whole");
      assert_eq!(
        got,
        Message::text("recovered-whole-message-after-oom"),
        "next message after OutOfMemory must match expected (n={n})"
      );
      drop(got);
      assert_eq!(alloc.live_blocks(), 0);
    } else {
      let assembled = assembled.expect("assembly must deliver message once past fault count");
      assert_eq!(
        assembled, *expected,
        "once n={n} exceeds call count, assembly must yield expected message"
      );
      drop(assembled);
      assert_eq!(alloc.live_blocks(), 0);
      assert!(
        failures >= min_failures,
        "expected at least {min_failures} failure points, observed {failures}"
      );
      return;
    }
  }
  panic!("assembly did not succeed within 64 fault steps");
}

#[test]
fn failing_allocator_refusal_at_every_call_returns_oom_and_recovers() {
  // 1-chunk text (WindowBlock + payload + Frozen = 3 failure points).
  let text_1k = "x".repeat(1024);
  exercise_oom_sweep(&text_frame(&text_1k, true), &Message::text(&text_1k), 3);

  // Multi-chunk text (exercises initial spill, growth, and freeze refusals).
  let piece = "chunk-payload-text-".repeat(8); // 152 bytes
  let mut multi_text = text_frame(&piece, false);
  for i in 1..5 {
    multi_text.extend(cont_frame(piece.as_bytes(), i == 4));
  }
  exercise_oom_sweep(&multi_text, &Message::text(&piece.repeat(5)), 4);

  // 1-chunk binary (3 failure points).
  let bin_1k = vec![0x3Cu8; 1024];
  exercise_oom_sweep(&bin_frame(&bin_1k, true), &Message::binary(&bin_1k), 3);

  // Multi-chunk binary (exercises initial spill, growth, and freeze refusals).
  let bin_piece = vec![0x7Eu8; 152];
  let mut multi_bin = bin_frame(&bin_piece, false);
  for i in 1..5 {
    multi_bin.extend(cont_frame(&bin_piece, i == 4));
  }
  let expected_multi_bin = vec![0x7Eu8; 152 * 5];
  exercise_oom_sweep(&multi_bin, &Message::binary(&expected_multi_bin), 4);
}

#[test]
fn message_try_in_constructors_surface_alloc_error_on_refusal() {
  let failing = FailingAlloc::failing_at(0);
  assert!(Message::try_text_in("non-empty payload", failing.clone()).is_err());
  assert_eq!(failing.live_blocks(), 0);

  let failing_bin = FailingAlloc::failing_at(0);
  assert!(Message::try_binary_in(b"non-empty bytes", failing_bin.clone()).is_err());
  assert_eq!(failing_bin.live_blocks(), 0);

  // Empty inputs make zero allocations and succeed even when call 0 would fail.
  let failing_empty = FailingAlloc::failing_at(0);
  let empty_t = Message::try_text_in("", failing_empty.clone()).expect("empty text needs no alloc");
  assert_eq!(empty_t, Message::text(""));
  let empty_b =
    Message::try_binary_in(&[], failing_empty.clone()).expect("empty binary needs no alloc");
  assert_eq!(empty_b, Message::binary(&[]));
  assert_eq!(failing_empty.live_blocks(), 0);
}

// ---------------------------------------------------------------------------
// 3. Distinct-arena clone allocator
// ---------------------------------------------------------------------------

struct ArenaLedger {
  next_id: usize,
  live: BTreeMap<usize, (usize, Layout)>,
  arenas_used: Vec<usize>,
  wrong_arena_ops: usize,
}

impl ArenaLedger {
  fn new() -> Self {
    Self {
      next_id: 1,
      live: BTreeMap::new(),
      arenas_used: Vec::new(),
      wrong_arena_ops: 0,
    }
  }

  fn mint_id(&mut self) -> usize {
    let id = self.next_id;
    self.next_id += 1;
    id
  }
}

/// An allocator whose every [`Clone`] creates a distinct arena id.
/// Every deallocation, grow, and shrink checks that the calling handle carries
/// the exact arena id that allocated that pointer.
struct DistinctArenaAlloc {
  arena_id: usize,
  ledger: Rc<RefCell<ArenaLedger>>,
}

impl DistinctArenaAlloc {
  fn new() -> Self {
    let ledger = Rc::new(RefCell::new(ArenaLedger::new()));
    let arena_id = ledger.borrow_mut().mint_id();
    Self { arena_id, ledger }
  }
}

impl Clone for DistinctArenaAlloc {
  fn clone(&self) -> Self {
    let arena_id = self.ledger.borrow_mut().mint_id();
    Self {
      arena_id,
      ledger: Rc::clone(&self.ledger),
    }
  }
}

// SAFETY: Memory comes from `Global`, and every block is tracked by pointer
// address against the exact `arena_id` that allocated it.
unsafe impl Allocator for DistinctArenaAlloc {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let ptr = Global.allocate(layout)?;
    let addr = ptr.cast::<u8>().addr().get();
    let mut ledger = self.ledger.borrow_mut();
    assert!(
      ledger.live.insert(addr, (self.arena_id, layout)).is_none(),
      "duplicate live address"
    );
    if !ledger.arenas_used.contains(&self.arena_id) {
      ledger.arenas_used.push(self.arena_id);
    }
    Ok(ptr)
  }

  fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let ptr = Global.allocate_zeroed(layout)?;
    let addr = ptr.cast::<u8>().addr().get();
    let mut ledger = self.ledger.borrow_mut();
    assert!(
      ledger.live.insert(addr, (self.arena_id, layout)).is_none(),
      "duplicate live address"
    );
    if !ledger.arenas_used.contains(&self.arena_id) {
      ledger.arenas_used.push(self.arena_id);
    }
    Ok(ptr)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    let addr = ptr.addr().get();
    {
      let mut ledger = self.ledger.borrow_mut();
      match ledger.live.remove(&addr) {
        Some((owner_id, recorded_layout)) => {
          assert_eq!(recorded_layout, layout, "deallocate layout mismatch");
          if owner_id != self.arena_id {
            ledger.wrong_arena_ops += 1;
            panic!(
              "block allocated by arena {owner_id} was freed through arena {}",
              self.arena_id
            );
          }
        }
        None => panic!("deallocate of unknown pointer"),
      }
    }
    // SAFETY: Caller passes a pointer and layout obtained from `Global`.
    unsafe { Global.deallocate(ptr, layout) };
  }

  unsafe fn grow(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    let old_addr = ptr.addr().get();
    {
      let mut ledger = self.ledger.borrow_mut();
      match ledger.live.get(&old_addr) {
        Some(&(owner_id, recorded_layout)) => {
          assert_eq!(recorded_layout, old_layout, "grow old_layout mismatch");
          if owner_id != self.arena_id {
            ledger.wrong_arena_ops += 1;
            panic!(
              "block allocated by arena {owner_id} was grown through arena {}",
              self.arena_id
            );
          }
        }
        None => panic!("grow of unknown pointer"),
      }
    }
    // SAFETY: Forwarded with verified pointer and layouts.
    let next = unsafe { Global.grow(ptr, old_layout, new_layout)? };
    let new_addr = next.cast::<u8>().addr().get();
    let mut ledger = self.ledger.borrow_mut();
    ledger.live.remove(&old_addr);
    ledger.live.insert(new_addr, (self.arena_id, new_layout));
    Ok(next)
  }

  unsafe fn grow_zeroed(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    let old_addr = ptr.addr().get();
    {
      let mut ledger = self.ledger.borrow_mut();
      match ledger.live.get(&old_addr) {
        Some(&(owner_id, recorded_layout)) => {
          assert_eq!(
            recorded_layout, old_layout,
            "grow_zeroed old_layout mismatch"
          );
          if owner_id != self.arena_id {
            ledger.wrong_arena_ops += 1;
            panic!(
              "block allocated by arena {owner_id} was grown through arena {}",
              self.arena_id
            );
          }
        }
        None => panic!("grow_zeroed of unknown pointer"),
      }
    }
    // SAFETY: Forwarded with verified pointer and layouts.
    let next = unsafe { Global.grow_zeroed(ptr, old_layout, new_layout)? };
    let new_addr = next.cast::<u8>().addr().get();
    let mut ledger = self.ledger.borrow_mut();
    ledger.live.remove(&old_addr);
    ledger.live.insert(new_addr, (self.arena_id, new_layout));
    Ok(next)
  }

  unsafe fn shrink(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    let old_addr = ptr.addr().get();
    {
      let mut ledger = self.ledger.borrow_mut();
      match ledger.live.get(&old_addr) {
        Some(&(owner_id, recorded_layout)) => {
          assert_eq!(recorded_layout, old_layout, "shrink old_layout mismatch");
          if owner_id != self.arena_id {
            ledger.wrong_arena_ops += 1;
            panic!(
              "block allocated by arena {owner_id} was shrunk through arena {}",
              self.arena_id
            );
          }
        }
        None => panic!("shrink of unknown pointer"),
      }
    }
    // SAFETY: Forwarded with verified pointer and layouts.
    let next = unsafe { Global.shrink(ptr, old_layout, new_layout)? };
    let new_addr = next.cast::<u8>().addr().get();
    let mut ledger = self.ledger.borrow_mut();
    ledger.live.remove(&old_addr);
    ledger.live.insert(new_addr, (self.arena_id, new_layout));
    Ok(next)
  }
}

#[test]
fn distinct_arena_clones_free_every_block_back_to_its_own_arena() {
  let root = DistinctArenaAlloc::new();
  let ledger = Rc::clone(&root.ledger);
  let mut conn = server();
  let mut asm = MessageAssembler::new_in(8192, root);

  let mut inputs: Vec<(Vec<u8>, Message)> = Vec::new();
  inputs.push((
    text_frame(&"alpha-".repeat(20), true),
    Message::text(&"alpha-".repeat(20)),
  ));
  {
    let mut frag = text_frame(&"beta-".repeat(12), false);
    frag.extend(cont_frame("gamma-".repeat(25).as_bytes(), true));
    let expected = format!("{}{}", "beta-".repeat(12), "gamma-".repeat(25));
    inputs.push((frag, Message::text(&expected)));
  }
  inputs.push((
    bin_frame(&[0x11u8; 300], true),
    Message::binary(&[0x11u8; 300]),
  ));
  {
    let mut frag = bin_frame(&[0x22u8; 64], false);
    frag.extend(cont_frame(&[0x33u8; 512], true));
    let mut expected = vec![0x22u8; 64];
    expected.extend_from_slice(&[0x33u8; 512]);
    inputs.push((frag, Message::binary(&expected)));
  }
  inputs.push((text_frame("", true), Message::text("")));

  let mut messages = Vec::new();
  let mut clones = Vec::new();
  for (mut wire, expected) in inputs {
    let mut events = conn.handle(Tick(0), &mut wire).expect("open connection");
    let mut got = None;
    while let Some(ev) = events.next() {
      if let Some(msg) = asm.push(&ev).expect("assemble succeeds") {
        got = Some(msg);
      }
    }
    let msg = got.expect("message delivered");
    assert_eq!(msg, expected);
    clones.push(msg.clone());
    messages.push(msg);
  }

  // Drop the assembler first; every live message must free into its own cloned
  // arena independently of the assembler.
  drop(asm);
  assert!(
    !ledger.borrow().live.is_empty(),
    "non-empty messages still hold live blocks"
  );

  // Drop originals and clones in mixed order.
  for msg in messages.into_iter().rev() {
    drop(msg);
  }
  for msg in clones {
    drop(msg);
  }

  let ledger = ledger.borrow();
  assert_eq!(ledger.wrong_arena_ops, 0);
  assert!(
    ledger.live.is_empty(),
    "all blocks freed cleanly: {:?}",
    ledger.live.len()
  );
  assert!(
    ledger.arenas_used.len() >= 4,
    "each non-empty message used its own distinct cloned arena: {:?}",
    ledger.arenas_used
  );
}

// ---------------------------------------------------------------------------
// 4. Minimal bounds, Debug format parity, and handle sizes
// ---------------------------------------------------------------------------

/// An allocator implementing ONLY `Allocator` — neither `Clone`, nor `Debug`,
/// nor `PartialEq`.
struct MinimalAlloc;

// SAFETY: Delegates directly to `Global`.
unsafe impl Allocator for MinimalAlloc {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    Global.allocate(layout)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    // SAFETY: Caller passes a pointer and layout obtained from `Global`.
    unsafe { Global.deallocate(ptr, layout) }
  }
}

/// An allocator implementing ONLY `Allocator + Clone` — neither `Debug` nor
/// `PartialEq`.
#[derive(Clone)]
struct MinimalCloneAlloc;

// SAFETY: Delegates directly to `Global`.
unsafe impl Allocator for MinimalCloneAlloc {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    Global.allocate(layout)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    // SAFETY: Caller passes a pointer and layout obtained from `Global`.
    unsafe { Global.deallocate(ptr, layout) }
  }
}

#[test]
fn message_traits_need_no_extra_bounds_and_debug_matches_previous_format() {
  let text = Message::try_text_in("hello\n\"world\"", MinimalAlloc).expect("alloc succeeds");
  let text_clone = text.clone();
  assert_eq!(text, text_clone);
  assert_eq!(text, Message::text("hello\n\"world\""));
  assert_eq!(format!("{text:?}"), r#"Text("hello\n\"world\"")"#);

  let raw = b"abc\n\r\t\\\"\0\x01\x7f\xff";
  let bin = Message::try_binary_in(raw, MinimalAlloc).expect("alloc succeeds");
  let bin_clone = bin.clone();
  assert_eq!(bin, bin_clone);
  assert_eq!(bin, Message::binary(raw));
  assert_eq!(
    format!("{bin:?}"),
    r#"Binary(b"abc\n\r\t\\\"\0\x01\x7f\xff")"#
  );
  assert_ne!(text, bin);

  let asm = MessageAssembler::new_in(1024, MinimalCloneAlloc);
  assert_eq!(
    format!("{asm:?}"),
    "MessageAssembler { max_message_size: 1024, state: Idle, .. }"
  );

  // Handle sizes: both buffers are 4 words, and `Message` is 5 words (40 bytes
  // on 64-bit).
  assert_eq!(
    core::mem::size_of::<TextBuf>(),
    4 * core::mem::size_of::<usize>()
  );
  assert_eq!(
    core::mem::size_of::<BinaryBuf>(),
    4 * core::mem::size_of::<usize>()
  );
  assert_eq!(
    core::mem::size_of::<Message>(),
    5 * core::mem::size_of::<usize>()
  );
}

// ---------------------------------------------------------------------------
// 5. ClientExchange / ServerExchange OOM-at-every-allocation drop tests
// ---------------------------------------------------------------------------

struct SeqRng(u8);

impl rand_core::TryRng for SeqRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    let mut b = [0u8; 4];
    self.try_fill_bytes(&mut b)?;
    Ok(u32::from_le_bytes(b))
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    let mut b = [0u8; 8];
    self.try_fill_bytes(&mut b)?;
    Ok(u64::from_le_bytes(b))
  }

  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    for d in dest {
      *d = self.0;
      self.0 = self.0.wrapping_add(1);
    }
    Ok(())
  }
}

#[test]
fn client_exchange_refuses_allocation_at_every_point_and_drops_cleanly() {
  use websocket_proto::handshake::{
    ExtraHeaders,
    h1::{
      Accept, ClientExchange, ClientExchangeError, ClientHandshakeError, ClientOptions, ClientStep,
      ServerExchange, ServerProgress,
    },
  };

  // Build one real 101 response with a glued interim and trailing leftover.
  let mut probe_rng = SeqRng(9);
  let subs = ["chat"];
  let probe = ClientExchange::new(
    ClientOptions::new("example.com", "/ws").with_subprotocols(&subs),
    &mut probe_rng,
  )
  .expect("probe client");
  let mut server = ServerExchange::new();
  match server.handle(probe.output()).expect("server handle") {
    ServerProgress::Upgrade(mut pending) => {
      pending
        .validate_accept(&Accept::new().with_subprotocol(Some("chat")))
        .expect("accept");
    }
    other => panic!("expected upgrade, got {other:?}"),
  }
  server.accept(&ExtraHeaders::new()).expect("encode 101");
  let mut resp_wire = b"HTTP/1.1 103 Early Hints\r\n\r\n".to_vec();
  resp_wire.extend_from_slice(server.output());
  resp_wire.extend_from_slice(b"LEFTOVER");

  // Fail the n-th allocation for every n until the whole client exchange
  // succeeds; every OOM returns NoMemory and drops with zero live blocks.
  let mut succeeded_at = None;
  for fail_at in 0..32 {
    let alloc = FailingAlloc::failing_at(fail_at);
    let mut rng = SeqRng(9);
    let res = (|| -> Result<(), ClientExchangeError> {
      let mut client = ClientExchange::new_in(
        ClientOptions::new("example.com", "/ws").with_subprotocols(&subs),
        &mut rng,
        alloc.clone(),
      )?;
      let n = client.output().len();
      client.wrote(n);
      // Feed in two pieces so both initial alloc and growth / OwnedHead / leftover
      // allocations are exercised.
      let mid = resp_wire.len() / 2;
      match client.handle(&resp_wire[..mid])? {
        ClientStep::NeedMore => {}
        other => panic!("expected NeedMore on half response, got {other:?}"),
      }
      match client.handle(&resp_wire[mid..])? {
        ClientStep::Complete {
          negotiated,
          leftover,
          head,
        } => {
          assert_eq!(negotiated.subprotocol(), Some("chat"));
          assert_eq!(&*leftover, b"LEFTOVER");
          assert_eq!(head.view().header("upgrade"), Some(b"websocket".as_slice()));
        }
        other => panic!("expected Complete, got {other:?}"),
      }
      Ok(())
    })();

    match res {
      Ok(()) => {
        assert_eq!(
          alloc.live_blocks(),
          0,
          "all blocks freed on success at fail_at={fail_at}"
        );
        succeeded_at = Some(fail_at);
        break;
      }
      Err(ClientExchangeError::Handshake(ClientHandshakeError::NoMemory)) => {
        assert_eq!(
          alloc.live_blocks(),
          0,
          "all blocks freed after OOM at fail_at={fail_at}"
        );
      }
      Err(other) => panic!("expected NoMemory at fail_at={fail_at}, got {other:?}"),
    }
  }
  let count = succeeded_at.expect("client exchange must succeed once fail_at exceeds alloc count");
  assert!(
    count >= 4,
    "expected at least 4 distinct allocation sites (request, input, grow/head, leftover), saw {count}"
  );
}

#[test]
fn server_exchange_refuses_allocation_at_every_point_and_drops_cleanly() {
  use websocket_proto::handshake::{
    ExtraHeaders,
    h1::{Accept, Rejection, ServerExchange, ServerHandshakeError, ServerProgress},
  };

  let req_wire: &[u8] = b"GET /ws HTTP/1.1\r\n\
Host: example.com\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Expect: 100-continue\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n\
PIPE";
  let mid = req_wire.len() / 2;

  // Path 1: accept (including 100-continue + 101 multi-round output sizing).
  let mut succeeded_at = None;
  for fail_at in 0..32 {
    let alloc = FailingAlloc::failing_at(fail_at);
    let res = (|| -> Result<(), ServerHandshakeError> {
      let mut server = ServerExchange::new_in(alloc.clone());
      match server.handle(&req_wire[..mid])? {
        ServerProgress::NeedMore => {}
        other => panic!("expected NeedMore, got {other:?}"),
      }
      match server.handle(&req_wire[mid..])? {
        ServerProgress::Upgrade(mut pending) => {
          pending.validate_accept(&Accept::new())?;
        }
        other => panic!("expected Upgrade, got {other:?}"),
      }
      let leftover = server.take_leftover();
      assert_eq!(&*leftover, b"PIPE");
      let resp_extras = [("X-Server", "ok")];
      let _neg = server.accept(&ExtraHeaders::from(resp_extras.as_slice()))?;
      let out_len = server.output().len();
      assert!(out_len > 0);
      server.wrote(out_len);
      Ok(())
    })();

    match res {
      Ok(()) => {
        assert_eq!(alloc.live_blocks(), 0, "accept live_blocks at {fail_at}");
        succeeded_at = Some(fail_at);
        break;
      }
      Err(ServerHandshakeError::NoMemory) => {
        assert_eq!(
          alloc.live_blocks(),
          0,
          "accept OOM leaked at fail_at={fail_at}"
        );
      }
      Err(other) => panic!("expected NoMemory at fail_at={fail_at}, got {other:?}"),
    }
  }
  let count = succeeded_at.expect("server accept must succeed past alloc count");
  assert!(
    count >= 3,
    "expected at least 3 allocation sites on server accept, saw {count}"
  );

  // Path 2: reject.
  let mut reject_ok = None;
  for fail_at in 0..32 {
    let alloc = FailingAlloc::failing_at(fail_at);
    let res = (|| -> Result<(), ServerHandshakeError> {
      let mut server = ServerExchange::new_in(alloc.clone());
      match server.handle(req_wire)? {
        ServerProgress::Upgrade(_) => {}
        other => panic!("expected Upgrade, got {other:?}"),
      }
      server.reject(&Rejection::new(403, "Forbidden"))?;
      assert!(!server.output().is_empty());
      Ok(())
    })();

    match res {
      Ok(()) => {
        assert_eq!(alloc.live_blocks(), 0, "reject live_blocks at {fail_at}");
        reject_ok = Some(fail_at);
        break;
      }
      Err(ServerHandshakeError::NoMemory) => {
        assert_eq!(
          alloc.live_blocks(),
          0,
          "reject OOM leaked at fail_at={fail_at}"
        );
      }
      Err(other) => panic!("expected NoMemory on reject at fail_at={fail_at}, got {other:?}"),
    }
  }
  let rcount = reject_ok.expect("server reject must succeed past alloc count");
  assert!(
    rcount >= 2,
    "expected at least 2 allocation sites on server reject, saw {rcount}"
  );
}
