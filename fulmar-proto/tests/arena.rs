//! Fields and heads in memory of the caller's choice: the global heap is asked for nothing, and a
//! call for which there is no memory says so and changes nothing.

mod common;

use common::allocations;
use fulmar_proto::{
  Fields, HeadBuilder, InvalidField, InvalidFieldKind, InvalidRequestKind, RequestHead,
  ResponseHead, StatusCode, Version,
};
use std::{
  alloc::{AllocError, Allocator, Layout, System},
  cell::Cell,
  ptr::NonNull,
};

/// One block of memory that is handed out from its beginning on. What comes back is not used again.
struct Arena {
  block: NonNull<u8>,
  used: Cell<usize>,
  /// How many pieces are out.
  live: Cell<usize>,
  /// How many more calls get something.
  calls: Cell<usize>,
}

const ARENA: Layout = Layout::new::<[u128; 4_096]>();

impl Arena {
  fn new(calls: usize) -> Self {
    Self {
      block: System.allocate(ARENA).unwrap().cast(),
      used: Cell::new(0),
      live: Cell::new(0),
      calls: Cell::new(calls),
    }
  }

  fn piece(&self, layout: Layout) -> Option<NonNull<[u8]>> {
    self.calls.set(self.calls.get().checked_sub(1)?);
    let start = self.used.get().checked_next_multiple_of(layout.align())?;
    let end = start.checked_add(layout.size())?;
    if end > ARENA.size() || layout.align() > ARENA.align() {
      return None;
    }
    self.used.set(end);
    self.live.set(self.live.get().wrapping_add(1));
    // SAFETY: `start` is at most `end`, which is at most the size of the block.
    let start = unsafe { self.block.add(start) };
    Some(NonNull::slice_from_raw_parts(start, layout.size()))
  }
}

// SAFETY: each piece lies in the block, which lives as long as the arena. It is aligned, because the
// block is aligned for more. No two pieces overlap, because each begins where the last one ended or
// behind that. Nothing here panics.
unsafe impl Allocator for Arena {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    self.piece(layout).ok_or(AllocError)
  }

  unsafe fn deallocate(&self, _: NonNull<u8>, _: Layout) {
    self.live.set(self.live.get().wrapping_sub(1));
  }
}

impl Drop for Arena {
  fn drop(&mut self) {
    // SAFETY: the block is from `System`, with this layout, and is given back once.
    unsafe { System.deallocate(self.block, ARENA) };
  }
}

const LINES: [(&str, &str); 7] = [
  ("Host", "api.example"),
  ("cookie", "a=1; b=2"),
  ("accept", "*/*"),
  ("x-key", "a secret"),
  ("Cookie", "c=3"),
  ("x-signature", "c2lnbmVkIGJ5IHNvbWVib2R5IHRoYXQga25vd3M"),
  ("cookie", "d=4"),
];

/// A method and a list of protocols as long as a peer may send them.
const METHOD: &str = "A-METHOD-OF-23-BYTES-AB";
const PROTOCOLS: &str = "HTTP/2.0, SHTTP/1.3, IRC/6.9, RTA/x11";

fn feed<A: Allocator>(builder: &mut HeadBuilder<A>) {
  builder.protocol(PROTOCOLS.as_bytes());
  builder.path(b"/orders?symbol=A%2FB&side=buy&type=limit");
  builder.authority(b"api.example:8443");
  builder.scheme(b"https");
  builder.method(METHOD.as_bytes());
  for (name, value) in LINES {
    builder.field(name.as_bytes(), value.as_bytes(), name == "x-key");
  }
}

fn check<A: Allocator>(head: &RequestHead<A>, version: Version) {
  assert_eq!(head.method().as_str(), METHOD);
  assert_eq!(head.authority(), "api.example:8443");
  assert_eq!(head.path(), "/orders");
  assert_eq!(head.query(), Some("symbol=A%2FB&side=buy&type=limit"));
  assert_eq!(head.protocol(), Some(PROTOCOLS));
  let cookies = if version == Version::H2 { 1 } else { 3 };
  assert_eq!(head.fields().get_all("cookie").count(), cookies);
  assert_eq!(head.fields().len(), LINES.len() - 3 + cookies);
}

/// Builds fields and heads, changes, lends, clears, copies, takes and drops them.
fn everything<A: Allocator + Clone>(alloc: A) {
  let mut fields = Fields::with_capacity_in(16, 1, alloc.clone());
  for (name, value) in LINES {
    fields.append(name, value).unwrap();
  }
  fields.mark_sensitive("x-key").unwrap();
  fields
    .set("accept", "a longer value than it had before")
    .unwrap();
  fields.set("x-signature", "a shorter one").unwrap();
  assert_eq!(fields.remove("cookie"), 3);
  let copy = fields.clone();
  fields.clear();
  assert_eq!(fields.append("a", "b"), Ok(()));
  assert!(copy.iter().any(|line| line.is_sensitive()));
  assert_eq!((copy.len(), fields.len()), (4, 1));

  for version in [Version::Http11, Version::H2] {
    let mut builder = HeadBuilder::new_in(version, alloc.clone()).with_capacity(64, 2);
    for _ in 0..3 {
      feed(&mut builder);
      check(builder.request().unwrap(), version);
      builder.clear();
    }
    feed(&mut builder);
    let mut head = builder.take_request().unwrap();
    check(&head.clone(), version);
    head.fields_mut().append("via", "1.1 x").unwrap();
    assert!(head.fields().contains("via"));

    builder.status(b"200");
    builder.field(b"server", b"x", false);
    assert_eq!(builder.response().unwrap().status(), StatusCode::OK);
    assert_eq!(builder.take_response().unwrap().fields().len(), 1);
    builder.field(b"x-checksum", b"1", false);
    assert_eq!(builder.take_fields().unwrap().len(), 1);
  }

  let mut head = ResponseHead::new_in(StatusCode::NO_CONTENT, alloc);
  head.fields_mut().append("server", "x").unwrap();
  assert_eq!(head.fields().get("server"), Some(&b"x"[..]));
}

#[test]
fn the_global_heap_is_asked_for_nothing() {
  // The global heap must not refuse by a panic: an allocator that unwinds breaks its contract. So
  // it counts, and the count has to be 0.
  let arena = Arena::new(usize::MAX);
  let (blocks, ()) = allocations(|| everything(&arena));
  assert_eq!(blocks, 0);
  assert_eq!(arena.live.get(), 0, "a piece did not come back");
  assert!(arena.used.get() > 0);
}

thread_local! {
  /// How many pieces the allocators of the kind below still had out when they were dropped.
  static LOST: Cell<usize> = const { Cell::new(0) };
  /// How often one was given a piece back that it had not handed out.
  static FOREIGN: Cell<usize> = const { Cell::new(0) };
}

/// An allocator whose clone is another one, with pieces of its own. The contract allows that.
#[derive(Default)]
struct Alone {
  live: Cell<usize>,
}

impl Clone for Alone {
  fn clone(&self) -> Self {
    Self::default()
  }
}

impl Drop for Alone {
  fn drop(&mut self) {
    LOST.set(LOST.get().wrapping_add(self.live.get()));
  }
}

// SAFETY: the memory is that of `System`, and what this adds are counters, which never panic.
unsafe impl Allocator for Alone {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    self.live.set(self.live.get().wrapping_add(1));
    System.allocate(layout)
  }

  unsafe fn deallocate(&self, piece: NonNull<u8>, layout: Layout) {
    match self.live.get().checked_sub(1) {
      Some(live) => self.live.set(live),
      None => FOREIGN.set(FOREIGN.get().wrapping_add(1)),
    }
    // SAFETY: the piece is from `System`, whichever of these allocators has asked for it.
    unsafe { System.deallocate(piece, layout) };
  }
}

#[test]
fn every_piece_goes_back_to_where_it_came_from() {
  everything(Alone::default());
  assert_eq!((LOST.get(), FOREIGN.get()), (0, 0));
}

/// Every line, with its mark.
fn lines<A: Allocator>(fields: &Fields<A>) -> Vec<(String, Vec<u8>, bool)> {
  fields
    .iter()
    .map(|line| {
      let (name, value) = (line.name().to_owned(), line.value().to_vec());
      (name, value, line.is_sensitive())
    })
    .collect()
}

type Step = fn(&mut Fields<&Arena>) -> Result<(), InvalidField>;

const STEPS: [Step; 9] = [
  |fields| fields.append("x-a", "one"),
  |fields| fields.mark_sensitive("x-key"),
  |fields| fields.append("x-key", "two"),
  |fields| fields.append("x-a", "three"),
  |fields| {
    fields.set(
      "x-key",
      "a value that is longer than all the text was before it came",
    )
  },
  |fields| fields.set("x-new", "four"),
  |fields| fields.mark_sensitive("x-a"),
  |fields| {
    fields.set(
      "x-a",
      "a value for the first of two lines, and it is longer than both",
    )
  },
  |fields| fields.append("x-last", vec![b'v'; 500]),
];

#[test]
fn a_call_without_memory_changes_nothing() {
  let arena = Arena::new(usize::MAX);
  let mut fields = Fields::new_in(&arena);
  for step in STEPS {
    step(&mut fields).unwrap();
  }
  let expected = lines(&fields);

  // The allocator says no at its first call, at its second, and so on, until it is not asked that
  // often any more.
  let mut calls = 0;
  loop {
    let arena = Arena::new(calls);
    let mut fields = Fields::new_in(&arena);
    let mut refusals = 0;
    for step in STEPS {
      let before = lines(&fields);
      if let Err(error) = step(&mut fields) {
        assert_eq!((error.kind(), error.at()), (InvalidFieldKind::NoMemory, 0));
        assert_eq!(lines(&fields), before);
        refusals += 1;
        // As soon as there is memory, the same call goes through.
        arena.calls.set(usize::MAX);
        step(&mut fields).unwrap();
      }
    }
    assert_eq!(lines(&fields), expected);
    if refusals == 0 {
      break;
    }
    assert_eq!(refusals, 1);
    calls += 1;
  }
  assert!(calls > 4, "{calls}");
}

#[test]
fn a_builder_lends_no_head_that_lacks_a_part() {
  let mut calls = 0;
  loop {
    let arena = Arena::new(calls);
    let mut builder = HeadBuilder::new_in(Version::H2, &arena);
    feed(&mut builder);
    if let Ok(head) = builder.request() {
      check(head, Version::H2);
      break;
    }
    // More memory later does not bring the lost part back. Only a new head does.
    arena.calls.set(usize::MAX);
    let error = builder.request().unwrap_err();
    assert_eq!(
      (error.kind(), error.at()),
      (InvalidRequestKind::NoMemory, 0)
    );
    builder.field(b"a", b"b", false);
    assert_eq!(builder.take_fields().unwrap_err(), error);
    builder.clear();
    feed(&mut builder);
    check(builder.request().unwrap(), Version::H2);
    calls += 1;
  }
  assert!(calls > 4, "{calls}");
}

#[test]
fn room_that_cannot_be_had_is_no_failure() {
  let arena = Arena::new(usize::MAX);
  let mut fields = Fields::with_capacity_in(usize::MAX, usize::MAX, &arena);
  fields.append("a", "b").unwrap();
  let builder = HeadBuilder::new_in(Version::H3, &arena);
  let mut builder = builder.with_capacity(usize::MAX, usize::MAX);
  feed(&mut builder);
  assert!(builder.request().is_ok());

  // A piece that is just large enough is taken too, where twice as much is not there.
  let arena = Arena::new(usize::MAX);
  let mut fields = Fields::with_capacity_in(30_000, 1, &arena);
  fields.append("a", vec![b'v'; 29_999]).unwrap();
  fields.set("a", vec![b'v'; 34_000]).unwrap();
  assert_eq!(fields.get("a").map(<[u8]>::len), Some(34_000));
}
