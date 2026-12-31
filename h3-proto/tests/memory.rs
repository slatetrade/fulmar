//! What a connection asks of the heap: little while it is idle, nothing for a stream
//! without a head, and nothing for a head or a piece of a body that arrives whole.
#![cfg(any(feature = "alloc", feature = "std"))]

use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
};

use h3_proto::{
  Client, Connection, Frame, General, Limits, Priority, PriorityTarget, Role, Server, StreamId,
  StreamKind, StreamRole, frame::encode_priority_update,
};

/// What this thread has asked of the heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Heap {
  /// How often it asked for memory.
  asked: usize,
  /// How many octets it holds.
  held: isize,
}

thread_local! {
  static HEAP: Cell<Heap> = const { Cell::new(Heap { asked: 0, held: 0 }) };
}

struct Counting;

fn count(asked: usize, octets: isize) {
  // The thread-local is gone while a thread ends, and an allocator must not panic.
  let _ = HEAP.try_with(|heap| {
    let before = heap.get();
    heap.set(Heap {
      asked: before.asked + asked,
      held: before.held + octets,
    });
  });
}

// SAFETY: every method passes its arguments to `System` and returns what that returns, so
// it keeps the contract as `System` does. The counter is a thread-local that needs no
// allocation, so it cannot come back in here.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    count(1, layout.size() as isize);
    // SAFETY: the caller's promises are passed on.
    unsafe { System.alloc(layout) }
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    count(1, layout.size() as isize);
    // SAFETY: the caller's promises are passed on.
    unsafe { System.alloc_zeroed(layout) }
  }

  unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    count(1, new_size as isize - layout.size() as isize);
    // SAFETY: the caller's promises are passed on.
    unsafe { System.realloc(block, layout, new_size) }
  }

  unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
    count(0, -(layout.size() as isize));
    // SAFETY: the caller's promises are passed on.
    unsafe { System.dealloc(block, layout) }
  }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What `run` asks of the heap, and what is left of that when it is done.
fn heap_of<T>(run: impl FnOnce() -> T) -> (Heap, T) {
  let before = HEAP.get();
  let done = run();
  let after = HEAP.get();
  let used = Heap {
    asked: after.asked - before.asked,
    held: after.held - before.held,
  };
  (used, done)
}

const NOTHING: Heap = Heap { asked: 0, held: 0 };

const REQUEST: [(&str, &str); 5] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":path", "/upload"),
  (":authority", "example.com"),
  ("user-agent", "a browser"),
];

const RESPONSE: [(&str, &str); 3] = [
  (":status", "200"),
  ("content-type", "text/plain"),
  ("server", "a server"),
];

/// A connection that is past its setup, as a driver leaves it: its three streams are open
/// and their first octets are written, and the peer's SETTINGS have come.
fn started<Ro: Role>(limits: Limits) -> Connection<Ro, General> {
  let mut c = Connection::<Ro, General>::new(limits);
  c.start().expect("start");
  let mut id = if Ro::IS_CLIENT { 2 } else { 3 };
  while let Some(kind) = c.poll_transmit().map(|t| t.kind()) {
    let StreamKind::OpenUni(role) = kind else {
      panic!("only the setup waits");
    };
    let _ = c.provide_stream(role, StreamId::new(id));
    id += 4;
  }
  let settings = [0x00, 0x04, 0x05, 0x06, 0x80, 0x01, 0x00, 0x00];
  let mut scratch = [0u8; 64];
  let control = StreamId::new(if Ro::IS_CLIENT { 3 } else { 2 });
  drop(
    c.handle_stream(control, &settings, &mut scratch)
      .expect("SETTINGS"),
  );
  assert!(c.peer_settings().is_some());
  c
}

/// The HEADERS frame of a request, as a client writes it.
fn request_head() -> Vec<u8> {
  let mut out = Vec::new();
  started::<Client>(Limits::new())
    .open_request_into(StreamId::new(0), &REQUEST[..], &mut out)
    .expect("a request");
  out
}

#[test]
fn a_connection_is_small() {
  for ours in [
    heap_of(|| started::<Client>(Limits::new())).0,
    heap_of(|| started::<Server>(Limits::new())).0,
  ] {
    assert!(ours.held <= 1024, "an idle connection holds {ours:?}");
  }
  // Streams whose head has not come cost their entry, and nothing for a head.
  let mut s = started::<Server>(Limits::new());
  let mut large = started::<Server>(Limits::new().with_max_field_section(1 << 20, 4_096));
  let streams = |s: &mut Connection<Server, General>| {
    for n in 0..100 {
      let _ = s.provide_stream(StreamRole::Request, StreamId::new(4 * n));
    }
  };
  let (entries, ()) = heap_of(|| streams(&mut s));
  assert_eq!(entries, heap_of(|| streams(&mut large)).0);
  let each = entries.held / 100;
  assert!(each <= 300, "a stream without a head holds {each} octets");
  // The part of a head that has come is held, and not what its frame announces.
  let announced = [0x01, 0x80, 0x01, 0x00, 0x00, 0x00];
  let mut scratch = [0u8; 64];
  let (held, ()) = heap_of(|| {
    drop(
      s.handle_stream(StreamId::new(0), &announced, &mut scratch)
        .expect("the front of a head"),
    );
  });
  assert!(held.held <= 16, "one octet has come: {held:?}");
}

/// The client gives request `n` a priority, and the driver takes the event.
fn update(s: &mut Connection<Server, General>, n: u64) {
  let target = PriorityTarget::Request(StreamId::new(4 * n));
  let mut frame = [0u8; 32];
  let len = encode_priority_update(target, Priority::DEFAULT, &mut frame).expect("a small frame");
  let mut scratch = [0u8; 64];
  assert_eq!(
    read(s, StreamId::new(2), &frame[..len], &mut scratch),
    (0, 0)
  );
  assert!(s.poll_event().is_some());
}

#[test]
fn early_priorities_hold_little() {
  let mut s = started::<Server>(Limits::new());
  let _ = s.provide_stream(StreamRole::Request, StreamId::new(0));
  // This one finds its request, and gives the events their memory.
  update(&mut s, 0);
  assert_eq!(heap_of(|| update(&mut s, 0)).0, NOTHING);
  let (first, ()) = heap_of(|| update(&mut s, 1));
  assert!(first.held <= 128, "the first early priority: {first:?}");
  let (all, ()) = heap_of(|| (2..1000).for_each(|n| update(&mut s, n)));
  assert!(all.held <= 512, "and all that come after it: {all:?}");
}

/// Reads all that `bytes` have for the request stream, and counts what it was.
fn read<Ro: Role>(
  c: &mut Connection<Ro, General>,
  id: StreamId,
  bytes: &[u8],
  scratch: &mut [u8],
) -> (usize, usize) {
  let (mut lines, mut body) = (0, 0);
  let mut frames = c.handle_stream(id, bytes, scratch).expect("frames");
  while let Some(frame) = frames.next().expect("a good stream") {
    match frame {
      Frame::Request(mut head)
      | Frame::Response {
        headers: mut head, ..
      }
      | Frame::Trailers(mut head) => {
        while head.next().expect("a field").is_some() {
          lines += 1;
        }
      }
      Frame::Data(piece) => body += piece.payload().len(),
      _ => panic!("neither a head nor a body"),
    }
  }
  assert_eq!(frames.taken(), bytes.len());
  (lines, body)
}

#[test]
fn what_arrives_whole_takes_no_memory() {
  let mut s = started::<Server>(Limits::new());
  let mut c = started::<Client>(Limits::new());
  let id = StreamId::new(0);
  let mut scratch = vec![0u8; 4096];
  let mut request = Vec::with_capacity(1024);
  c.open_request_into(id, &REQUEST[..], &mut request)
    .expect("a request");
  let head = request.len();
  let start = c.start_data(id, 40_000, false).expect("a body");
  request.extend_from_slice(start.header());
  request.resize(request.len() + 40_000, b'b');
  let mut trailers = Vec::with_capacity(1024);
  c.send_trailers_into(id, &[("x-check", "ok")][..], &mut trailers)
    .expect("trailers");
  let _ = s.provide_stream(StreamRole::Request, id);
  let (head, rest) = request.split_at(head);
  let (first, second) = rest.split_at(10_000);
  let (used, lines) = heap_of(|| read(&mut s, id, head, &mut scratch).0);
  assert_eq!((used, lines), (NOTHING, REQUEST.len()));
  for piece in [first, second] {
    let (used, body) = heap_of(|| read(&mut s, id, piece, &mut scratch).1);
    assert_eq!(used, NOTHING, "{body} octets of a body");
  }
  let (used, lines) = heap_of(|| read(&mut s, id, &trailers, &mut scratch).0);
  assert_eq!((used, lines), (NOTHING, 1));
  // The way out neither: what the driver gives has room.
  let mut answer = Vec::with_capacity(1024);
  let (used, ()) = heap_of(|| {
    s.send_response_into(id, &RESPONSE[..], true, &mut answer)
      .expect("an answer");
    s.start_data(id, 1 << 20, false).expect("a body");
    s.start_data(id, 5, true).expect("its end");
  });
  assert_eq!(used, NOTHING);
  let (used, lines) = heap_of(|| read(&mut c, id, &answer, &mut scratch).0);
  assert_eq!((used, lines), (NOTHING, RESPONSE.len()));
}

#[test]
fn a_body_behind_a_head_that_waits_is_not_copied() {
  let mut s = started::<Server>(Limits::new().with_qpack(4096, 4, 0));
  let mut scratch = vec![0u8; 4096];
  let encoder = StreamId::new(6);
  // Our decoder's table takes one entry, `x-kept: here`, and the head refers to it.
  assert_eq!(
    read(&mut s, encoder, &[0x02, 0x3f, 0xe1, 0x1f], &mut scratch),
    (0, 0)
  );
  let head = [
    0x01, 0x09, 0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80,
  ];
  let mut stream = head.to_vec();
  stream.extend_from_slice(&[0x00, 0x80, 0x01, 0x00, 0x00]);
  stream.resize(stream.len() + 65_536, b'b');
  let id = StreamId::new(0);
  let _ = s.provide_stream(StreamRole::Request, id);
  let (used, taken) = heap_of(|| {
    let mut frames = s
      .handle_stream(id, &stream, &mut scratch)
      .expect("no more than a wait");
    assert!(frames.next().expect("a good stream").is_none());
    frames.taken()
  });
  assert_eq!(taken, head.len(), "the driver keeps the body");
  assert!(s.is_stream_blocked(id));
  assert!(used.held < 256, "only the head is held: {used:?}");
  let mut insert = vec![0x46];
  insert.extend_from_slice(b"x-kept");
  insert.push(4);
  insert.extend_from_slice(b"here");
  assert_eq!(read(&mut s, encoder, &insert, &mut scratch), (0, 0));
  assert!(!s.is_stream_blocked(id));
  let rest = stream.split_off(taken);
  let (used, got) = heap_of(|| read(&mut s, id, &rest, &mut scratch));
  assert_eq!(got, (5, 65_536));
  assert!(used.held < 1024, "nothing of the body: {used:?}");
}

#[test]
fn what_waits_for_a_buffer_is_not_copied() {
  // One stream may wait for the table, so there are two buffers.
  let limits = Limits::new().with_qpack(4096, 1, 0).with_max_held_heads(1);
  let mut s = started::<Server>(limits);
  let mut scratch = vec![0u8; 4096];
  let encoder = StreamId::new(6);
  assert_eq!(
    read(&mut s, encoder, &[0x02, 0x3f, 0xe1, 0x1f], &mut scratch),
    (0, 0)
  );
  let request = request_head();
  let id = |n: u64| StreamId::new(4 * n);
  for n in 0..2 {
    let _ = s.provide_stream(StreamRole::Request, id(n));
    assert_eq!(read(&mut s, id(n), &request[..8], &mut scratch), (0, 0));
  }
  // A whole head that refers to an entry which has not come, and a body behind it.
  let mut stream = vec![
    0x01, 0x09, 0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80,
  ];
  stream.extend_from_slice(&[0x00, 0x80, 0x01, 0x00, 0x00]);
  stream.resize(stream.len() + 65_536, b'b');
  let _ = s.provide_stream(StreamRole::Request, id(2));
  let (used, taken) = heap_of(|| {
    let mut frames = s
      .handle_stream(id(2), &stream, &mut scratch)
      .expect("no more than a wait");
    assert!(frames.next().expect("a good stream").is_none());
    frames.taken()
  });
  assert!(s.is_stream_blocked(id(2)));
  assert_eq!((used, taken), (NOTHING, 2), "the header of the frame alone");
}

#[test]
fn one_allocation_for_a_head() {
  let mut c = started::<Client>(Limits::new());
  // The first stream makes the table of streams.
  c.open_request_into(StreamId::new(0), &REQUEST[..], &mut Vec::new())
    .expect("a request");
  let mut out = Vec::new();
  let (used, ()) = heap_of(|| {
    c.open_request_into(StreamId::new(4), &REQUEST[..], &mut out)
      .expect("a request");
  });
  assert_eq!(used.asked, 1);
  assert_eq!(out, request_head());
  // A buffer with room is used as it is.
  out.clear();
  let (used, ()) = heap_of(|| {
    c.open_request_into(StreamId::new(8), &REQUEST[..], &mut out)
      .expect("a request");
  });
  assert_eq!(used, NOTHING);
}
