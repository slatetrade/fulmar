//! What can go wrong while a server's answer goes out in one step: the allocator refuses, and the
//! body has another length than it had before. The client gets the answer all the same, in one step
//! or in the four calls.

mod peer;

use fulmar_h2::{
  Options,
  engine::{Engine, Inbound, Server, StreamKey},
};
use fulmar_proto::{BodyLength, ResponseHead, StatusCode};
use h2_proto::{
  FRAME_HEADER_LEN, Limits, StreamId,
  frame::{FrameType, decode_header},
};
use peer::ClientPeer;
use std::{
  alloc::{AllocError, Allocator, Layout, System},
  cell::Cell,
  io::IoSlice,
  ops::Range,
  ptr::NonNull,
  time::Instant,
};

/// The system's heap. It refuses the calls with the numbers from `refused_from` up to `refused_to`.
#[derive(Default)]
struct Heap {
  calls: Cell<usize>,
  refused_from: Cell<usize>,
  refused_to: Cell<usize>,
  refusals: Cell<usize>,
}

// SAFETY: every block comes from `System` and goes back to it, with the layout that it was asked
// for with. What this keeps beside that is numbers.
unsafe impl Allocator for Heap {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let number = self.calls.get();
    self.calls.set(number + 1);
    if (self.refused_from.get()..self.refused_to.get()).contains(&number) {
      self.refusals.set(self.refusals.get() + 1);
      return Err(AllocError);
    }
    System.allocate(layout)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    // SAFETY: the caller promises that the block is one of ours, and ours are of `System`.
    unsafe { System.deallocate(ptr, layout) }
  }
}

/// A server's engine with its memory from `Heap`, and its client.
struct Link<'h, B: AsRef<[u8]>> {
  engine: Engine<Server, B, &'h Heap>,
  client: ClientPeer,
  now: Instant,
  /// The requests that the engine has handed out.
  requests: Vec<StreamKey>,
  /// All that the engine has written.
  wire: Vec<u8>,
}

impl<'h, B: AsRef<[u8]>> Link<'h, B> {
  /// A connection with `requests` requests that wait for their answers.
  fn new(heap: &'h Heap, requests: usize) -> Self {
    let now = Instant::now();
    // The longest head has room in the batch, so that the step is tried with it.
    let options = Options::server().with_write_burst(1 << 17);
    let limits = Limits::for_client().with_max_header_list_size(1 << 20);
    let mut link = Self {
      engine: Engine::new_in(&options, now, heap).expect("server"),
      client: ClientPeer::with_limits(limits),
      now,
      requests: Vec::new(),
      wire: Vec::new(),
    };
    for _ in 0..requests {
      link.client.send_get("/", &[]);
    }
    link.carry();
    assert_eq!(link.requests.len(), requests);
    link
  }

  /// Carries over whatever waits on both sides.
  fn carry(&mut self) {
    loop {
      let input = self.client.take_tx();
      if !input.is_empty() {
        let requests = &mut self.requests;
        let read = self.engine.receive(self.now, &input, |item| {
          if let Inbound::Request(request) = item {
            requests.push(request.key());
          }
        });
        read.expect("an honest client");
      }

      self.engine.fill(self.now);
      let mut slices = [IoSlice::new(&[]); 64];
      let count = self.engine.outbound().slices(&mut slices);
      let mut output = Vec::new();
      for slice in &slices[..count] {
        output.extend_from_slice(slice);
      }
      if input.is_empty() && output.is_empty() {
        return;
      }
      self.engine.taken(output.len()).expect("taken");
      self.wire.extend_from_slice(&output);
      let exposed = self.wire.len() as u64;
      self.engine.written(self.now, exposed, exposed);
      self.client.feed(&output).expect("an honest server");
    }
  }

  /// The frames that the engine has written: the stream, the type and how long each is.
  fn frames(&self) -> Vec<(StreamId, FrameType, usize)> {
    let (mut frames, mut rest) = (Vec::new(), &self.wire[..]);
    while !rest.is_empty() {
      let header = rest.get(..FRAME_HEADER_LEN);
      let header = header.expect("octets that belong to no frame");
      let header = decode_header(header).expect("a frame's header");
      let len = FRAME_HEADER_LEN + header.length() as usize;
      frames.push((header.stream_id(), header.frame_type(), len));
      rest = rest.get(len..).expect("a whole frame");
    }
    frames
  }
}

/// The client's stream of request number `nth`.
fn stream(nth: u32) -> StreamId {
  StreamId::new(2 * nth + 1).expect("an id")
}

/// Answers two requests, and refuses the allocator's calls with the numbers in `refused` during the
/// one step of the second answer. Returns the calls in that step, and how long the frames of the
/// head are.
///
/// The head fits into the core's queue because the encoder's table has `x-old`, which `x-new`
/// pushes out. A second time it would be too long.
fn answer(len: usize, refused: Range<usize>) -> (Range<usize>, usize) {
  let heap = Heap::default();
  let mut link = Link::<&'static [u8]>::new(&heap, 2);
  let (now, first, second) = (link.now, link.requests[0], link.requests[1]);

  let mut head = ResponseHead::new_in(StatusCode::OK, &heap);
  let fields = head.fields_mut();
  fields.append("x-old", [b'~'; 2_500]).expect("a field");
  let length = BodyLength::Exact(0);
  let sent = link.engine.respond(now, first, head.clone(), length, true);
  sent.expect("the first answer");
  link.engine.release(now, first);
  link.carry();

  let fields = head.fields_mut();
  fields.append("x-new", [b'~'; 1_600]).expect("a field");
  fields.append("x-rest", vec![b'~'; len]).expect("a field");
  let length = BodyLength::Exact(5);
  heap.refused_from.set(refused.start);
  heap.refused_to.set(refused.end);
  let before = heap.calls.get();
  let engine = &mut link.engine;
  let sent = engine.respond_whole(now, second, &head, length, b"hello");
  let calls = before..heap.calls.get();
  heap.refused_to.set(0);
  assert_eq!(heap.refusals.get() > 0, !refused.is_empty());
  if let Err(body) = sent {
    let sent = engine.respond(now, second, head, length, false);
    sent.expect("the same head after a refusal");
    engine.send(now, second, body).expect("send");
    engine.finish(now, second, None).expect("finish");
    engine.release(now, second);
  }
  link.carry();

  let answer = &link.client.streams[&stream(1)];
  let value = |name: &str| {
    let mut fields = answer.headers.iter();
    let field = fields.find(|field| field.name == name.as_bytes());
    field.map(|field| &field.value[..])
  };
  assert_eq!(value(":status"), Some(&b"200"[..]));
  for (name, len) in [("x-old", 2_500), ("x-new", 1_600), ("x-rest", len)] {
    assert_eq!(value(name), Some(&vec![b'~'; len][..]));
  }
  assert_eq!(answer.data, b"hello");
  assert!(answer.end_stream);

  let frames = link.frames();
  let of_head = frames.iter().filter(|&&(id, kind, _)| {
    id == stream(1) && matches!(kind, FrameType::Headers | FrameType::Continuation)
  });
  (calls, of_head.map(|&(_, _, len)| len).sum())
}

#[test]
fn a_refusal_costs_no_answer() {
  const MOST: usize = 65_536;
  let (_, octets) = answer(61_000, 0..0);
  let longest = 61_000 + MOST - octets;
  // Behind most of these heads the header of the `DATA` frame passes the bound of the core's queue.
  for below in 0..=12 {
    let len = longest - below;
    let (calls, octets) = answer(len, 0..0);
    assert_eq!(octets, MOST - below);
    assert!(!calls.is_empty(), "the answer needs memory");
    let refused = calls.flat_map(|call| [call..call + 1, call..usize::MAX]);
    let after: Vec<_> = refused.map(|refused| answer(len, refused).1).collect();
    // Nothing was encoded before the refusal, or the answer went out in one step all the same.
    assert!(after.iter().all(|&after| after == octets), "{after:?}");
  }
}

/// A body that has `first` octets when it is asked for the first time, and `then` from then on.
struct Fickle {
  octets: Vec<u8>,
  first: Cell<Option<usize>>,
  then: usize,
}

impl Fickle {
  fn new(first: usize, then: usize) -> Self {
    Self {
      octets: vec![b'~'; first.max(then)],
      first: Cell::new(Some(first)),
      then,
    }
  }
}

impl AsRef<[u8]> for Fickle {
  fn as_ref(&self) -> &[u8] {
    &self.octets[..self.first.take().unwrap_or(self.then)]
  }
}

#[test]
fn a_body_that_has_become_longer_ends_with_its_frame() {
  // Copied bodies, and some that stay where they are.
  for (first, then) in [(5, 7), (2_047, 2_048), (2_048, 2_049), (2_048, 5_000)] {
    let heap = Heap::default();
    let mut link = Link::new(&heap, 1);
    let head = ResponseHead::new_in(StatusCode::OK, &heap);
    let (key, length) = (link.requests[0], BodyLength::Exact(first as u64));
    let body = Fickle::new(first, then);
    let sent = link
      .engine
      .respond_whole(link.now, key, &head, length, body);
    assert!(sent.is_ok());
    link.carry();

    let data = (stream(0), FrameType::Data, FRAME_HEADER_LEN + first);
    assert_eq!(link.frames().last(), Some(&data));
    let answer = &link.client.streams[&stream(0)];
    assert_eq!(answer.data, vec![b'~'; first]);
    assert!(answer.end_stream);
  }
}

#[test]
fn a_body_that_has_become_shorter_comes_back() {
  for (first, then) in [(5, 3), (5, 0), (2_047, 2_046)] {
    let heap = Heap::default();
    let mut link = Link::new(&heap, 1);
    let head = ResponseHead::new_in(StatusCode::OK, &heap);
    let (key, length) = (link.requests[0], BodyLength::Exact(first as u64));
    let body = Fickle::new(first, then);
    let sent = link
      .engine
      .respond_whole(link.now, key, &head, length, body);
    let back = sent.expect_err("a frame without its octets");
    assert_eq!(back.as_ref().len(), then);
    assert!(link.engine.outbound().is_empty());
  }
}
