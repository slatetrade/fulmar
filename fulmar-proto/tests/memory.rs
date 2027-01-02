//! How many blocks of memory the common paths ask for.

mod common;
#[path = "common/keeper.rs"]
mod keeper;
#[path = "common/random.rs"]
mod random;

use common::allocations;
use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, DirectRead, Error, ErrorKind, Fields, HeadBuilder, Limit,
  Method, Request, Version, buf::Window, date,
};
use keeper::Keeper;
use std::{
  pin::pin,
  task::{Context, Poll, Waker},
};

#[test]
fn the_counter_counts() {
  let (blocks, mut kept) = allocations(|| vec![1u8; 100]);
  assert_eq!(blocks, 1);
  assert_eq!(allocations(|| kept.reserve(1_000)).0, 1);
  assert_eq!(allocations(|| kept.clear()).0, 0);
}

const LINES: [(&str, &str); 6] = [
  ("Host", "api.example"),
  ("user-agent", "a-client/1.0 (with a longer name than most)"),
  ("accept", "application/json"),
  ("cookie", "a=1; b=2"),
  ("cookie", "c=3"),
  ("x-signature", "c2lnbmVkIGJ5IHNvbWVib2R5"),
];

/// The bytes of all names and values.
fn bytes() -> usize {
  LINES
    .iter()
    .map(|(name, value)| name.len() + value.len())
    .sum()
}

/// Feeds a request into the builder. One of its lines has a mark.
fn feed(builder: &mut HeadBuilder) {
  builder.method(b"POST");
  builder.scheme(b"https");
  builder.path(b"/orders?symbol=A%2FB&side=buy&type=limit");
  builder.authority(b"api.example:8443");
  builder.protocol(b"websocket");
  for (name, value) in LINES {
    builder.field(name.as_bytes(), value.as_bytes(), name == "x-signature");
  }
}

#[test]
fn the_builder_keeps_its_memory() {
  for version in [Version::Http11, Version::H2] {
    let mut builder = HeadBuilder::new(version);
    let turn = |builder: &mut HeadBuilder| {
      builder.clear();
      feed(builder);
      let head = builder.request().unwrap();
      assert_eq!(head.method(), &Method::POST);
      head.fields().len()
    };
    let (blocks, lines) = allocations(|| turn(&mut builder));
    assert!(blocks > 0);
    for _ in 0..10 {
      assert_eq!(allocations(|| turn(&mut builder)), (0, lines));
    }

    // For an answer and for trailers, out of the memory that a request has left.
    let (blocks, ()) = allocations(|| {
      builder.clear();
      builder.status(b"200");
      builder.field(b"server", b"x", false);
      builder.response().unwrap();
      builder.clear();
      builder.field(b"x-checksum", b"1", false);
      builder.fields().unwrap();
      turn(&mut builder);
    });
    assert_eq!(blocks, 0);
  }
}

#[test]
fn a_head_that_is_given_away_takes_three_blocks() {
  let feed_lines = |builder: &mut HeadBuilder| {
    for (name, value) in LINES {
      builder.field(name.as_bytes(), value.as_bytes(), false);
    }
  };
  let request = |builder: &mut HeadBuilder| {
    builder.method(b"POST");
    builder.scheme(b"https");
    builder.authority(b"api.example:8443");
    builder.path(b"/orders?symbol=A%2FB&side=buy&type=limit");
    feed_lines(builder);
    builder.take_request().unwrap().fields().len()
  };
  let response = |builder: &mut HeadBuilder| {
    builder.status(b"200");
    feed_lines(builder);
    builder.take_response().unwrap().fields().len()
  };
  let trailers = |builder: &mut HeadBuilder| {
    feed_lines(builder);
    builder.take_fields().unwrap().len()
  };

  let new = || HeadBuilder::new(Version::Http11).with_capacity(bytes(), LINES.len());
  let (blocks, mut builder) = allocations(new);
  assert_eq!(blocks, 2, "the text and the index");
  let all = LINES.len();
  assert_eq!(
    allocations(|| request(&mut builder)),
    (1, all),
    "the target"
  );
  // The builder has no memory left. The room that was named comes back with the next head.
  assert_eq!(allocations(|| request(&mut builder)), (3, all));
  assert_eq!(allocations(|| response(&mut builder)), (2, all));
  assert_eq!(allocations(|| trailers(&mut builder)), (2, all));
  assert_eq!(allocations(|| request(&mut builder)), (3, all));
}

/// A peer chooses the marks, and so they may not cost what was made for its lines.
#[test]
fn a_line_with_a_mark_takes_what_one_without_it_takes() {
  const COUNT: usize = 100;
  let names: Vec<_> = (0..COUNT).map(|number| format!("x-{number:03}")).collect();
  let blocks = |mut builder: HeadBuilder, sensitive: bool| {
    let (blocks, marked) = allocations(|| {
      for name in &names {
        builder.field(name.as_bytes(), b"1", sensitive);
      }
      let lines = builder.fields().unwrap().iter();
      lines.filter(|line| line.is_sensitive()).count()
    });
    assert_eq!(marked, if sensitive { COUNT } else { 0 });
    blocks
  };
  let new = || HeadBuilder::new(Version::H2);
  let with_room = || new().with_capacity(6 * COUNT, COUNT);
  assert!(blocks(new(), false) > 0);
  assert_eq!(blocks(new(), true), blocks(new(), false));
  assert_eq!(blocks(with_room(), true), 0);
}

#[test]
fn fields_take_two_blocks() {
  let (blocks, fields) = allocations(|| {
    let mut fields = Fields::with_capacity(bytes(), LINES.len());
    for (name, value) in LINES {
      fields.append(name, value).unwrap();
    }
    fields
  });
  assert_eq!(blocks, 2);

  // To look at them takes none.
  let (blocks, found) = allocations(|| {
    let named = fields.get_all("COOKIE").count() + usize::from(fields.contains("HOST"));
    named + fields.iter().map(|line| line.name().len()).sum::<usize>()
  });
  assert_eq!(blocks, 0);
  assert!(found > 3);
}

#[test]
fn a_field_that_is_set_for_ever_takes_none() {
  let mut fields = Fields::new();
  let mut turn = |turn: usize| {
    let value = [b'v'; 64];
    fields.set("x-signature", &value[..turn % 64]).unwrap();
  };
  (0..1_000).for_each(&mut turn);
  assert_eq!(allocations(|| (0..1_000).for_each(&mut turn)).0, 0);
}

#[test]
fn a_body_that_is_here_already_is_not_copied() {
  assert_eq!(allocations(|| Body::from("text")).0, 0);
  assert_eq!(allocations(|| Body::from(&b"bytes"[..])).0, 0);
  let text = "7".repeat(1_000);
  assert_eq!(allocations(|| Body::from(text)).0, 0);

  // The owners of a vector have to be counted somewhere: behind its bytes, if there is room for four
  // words. Otherwise in a block, which a vector that fills its memory needs for its first clone only.
  for (room, at_once, for_a_clone) in [(64, 0, 0), (1, 1, 0), (0, 0, 1)] {
    let mut data = Vec::with_capacity(1_000 + room);
    data.resize(1_000, 7u8);
    let start = data.as_ptr();
    let (blocks, bytes) = allocations(|| Bytes::from(data));
    assert_eq!((blocks, bytes.as_ptr()), (at_once, start), "{room}");
    let (blocks, copy) = allocations(|| bytes.clone());
    assert_eq!((blocks, copy.as_ptr()), (for_a_clone, start), "{room}");
  }
}

#[test]
fn a_request_and_its_copy_share_the_body() {
  let request = Request::get("https://h/a")
    .unwrap()
    .with_body(vec![7u8; 100_000]);
  let (blocks, copy) = allocations(|| request.try_clone().unwrap());
  // The target, and a count for the body, which has two owners from now on.
  assert_eq!(blocks, 2);
  assert_eq!(copy.body().length(), request.body().length());
  assert_eq!(allocations(Body::empty).0, 0);
}

#[test]
fn the_date_takes_none() {
  date::with_date(|_| ());
  assert_eq!(allocations(|| date::with_date(|date| date.len())), (0, 29));
}

/// A source that says how much is to come, and that nobody may read.
struct Promises(u64);

impl BodySource for Promises {
  fn poll_data(&mut self, _: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    panic!("nobody should ask");
  }

  fn length(&self) -> BodyLength {
    BodyLength::Exact(self.0)
  }
}

#[test]
fn collect_checks_before_it_allocates() {
  for length in [1_025, u64::MAX] {
    let body = Body::from_source(Box::new(Promises(length)));
    let mut collect = pin!(body.collect(1_024));
    let mut cx = Context::from_waker(Waker::noop());
    let (blocks, result) = allocations(|| collect.as_mut().poll(&mut cx));
    let Poll::Ready(Err(error)) = result else {
      panic!("{length} bytes are too many");
    };
    assert_eq!(error.kind(), ErrorKind::Refused(Limit::Collect));
    assert_eq!(blocks, 1, "the error, and nothing else");
  }
}

#[test]
fn an_echo_allocates_nothing_for_a_chunk() {
  let (mut there, mut request) = Body::channel(4);
  let (mut back, mut answer) = Body::channel(4);
  let mut cx = Context::from_waker(Waker::noop());
  let mut chunk = Bytes::from(vec![7u8; 100]);
  let mut echo = || {
    assert!(pin!(there.send(chunk.clone())).poll(&mut cx).is_ready());
    let Poll::Ready(Some(Ok(data))) = request.poll_data(&mut cx) else {
      panic!("it was sent");
    };
    assert!(pin!(back.send(data)).poll(&mut cx).is_ready());
    let Poll::Ready(Some(Ok(data))) = answer.poll_data(&mut cx) else {
      panic!("it was sent back");
    };
    chunk = data;
  };
  echo();
  assert_eq!(allocations(|| (0..1_000).for_each(|_| echo())).0, 0);
}

#[test]
fn a_small_read_takes_none() {
  let mut body = Body::from(vec![7u8; 100]);
  let mut cx = Context::from_waker(Waker::noop());
  let mut read = || body.poll_read(&mut cx, &mut [0; 3]).is_ready();
  assert_eq!(allocations(|| (0..34).all(|_| read())), (0, true));
}

#[test]
fn polls_allocate_nothing() {
  let mut window = Window::new();
  let mut poll = || {
    for _ in 0..3 {
      let spare = window.spare();
      let len = spare.len() / 2;
      spare[..len].fill(1);
      window.commit(len);
      window.consume(len);
    }
    window.settle();
    window.capacity()
  };
  poll();
  assert_eq!(
    allocations(|| (0..1_000).map(|_| poll()).sum::<usize>()),
    (0, 0)
  );
}

#[test]
fn reserved_queues_never_grow() {
  for seed in 0..10 {
    let calls = |reserved| {
      let mut keeper = Keeper::new(seed, reserved);
      let (blocks, ()) = allocations(|| (0..10_000).for_each(|_| keeper.step()));
      keeper.check();
      blocks
    };
    assert_eq!(calls(true), 0);
    // The same calls find a machine that has to ask for its memory.
    assert!(calls(false) > 0);
  }
}

static CHUNK_64K: [u8; 64 * 1024] = [b'x'; 64 * 1024];

/// Zero-allocation source announcing `announced` bytes and delivering
/// `remaining` bytes in slices of at most `piece` bytes (up to 64 KiB).
struct StaticPieces {
  announced: u64,
  remaining: usize,
  piece: usize,
  direct: bool,
}

impl StaticPieces {
  fn into_body(self) -> Body {
    Body::from_source(Box::new(self))
  }
}

impl BodySource for StaticPieces {
  fn poll_data(&mut self, _: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let len = self.remaining.min(self.piece).min(CHUNK_64K.len());
    self.remaining -= len;
    let slice = CHUNK_64K.get(..len).unwrap();
    let chunk = Bytes::try_from_static(slice).unwrap();
    Poll::Ready(Some(Ok(chunk)))
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    self.direct.then_some(self)
  }

  fn length(&self) -> BodyLength {
    BodyLength::Exact(self.announced)
  }
}

impl DirectRead for StaticPieces {
  fn poll_read(&mut self, _: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if self.remaining == 0 {
      return Poll::Ready(Ok(0));
    }
    let len = self
      .remaining
      .min(self.piece)
      .min(into.len())
      .min(CHUNK_64K.len());
    into[..len].copy_from_slice(&CHUNK_64K[..len]);
    self.remaining -= len;
    Poll::Ready(Ok(len))
  }
}

fn poll_ready<F: Future>(future: F) -> F::Output {
  let mut future = pin!(future);
  let mut cx = Context::from_waker(Waker::noop());
  match future.as_mut().poll(&mut cx) {
    Poll::Ready(output) => output,
    Poll::Pending => panic!("synchronous source unexpectedly yielded Pending"),
  }
}

#[test]
fn collect_caps_initial_reservation_on_announced_length() {
  const INITIAL_ROOM: usize = 256 * 1024;
  const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

  for direct in [true, false] {
    // Announced 16 MiB, only 1 byte arrives: reserves 256 KiB, not 16 MiB.
    let body = StaticPieces {
      announced: SIXTEEN_MIB as u64,
      remaining: 1,
      piece: 64 * 1024,
      direct,
    }
    .into_body();
    let (blocks, result) = allocations(|| poll_ready(body.collect(SIXTEEN_MIB)));
    let vec = result.unwrap();
    assert_eq!(vec.len(), 1, "direct={direct}");
    assert_eq!(blocks, 1, "direct={direct}");
    assert_eq!(vec.capacity(), INITIAL_ROOM, "direct={direct}");

    // Announced 16 MiB, 256 KiB - 1 arrives: stays within initial 256 KiB reservation.
    let body = StaticPieces {
      announced: SIXTEEN_MIB as u64,
      remaining: INITIAL_ROOM - 1,
      piece: 64 * 1024,
      direct,
    }
    .into_body();
    let (blocks, result) = allocations(|| poll_ready(body.collect(SIXTEEN_MIB)));
    let vec = result.unwrap();
    assert_eq!(vec.len(), INITIAL_ROOM - 1, "direct={direct}");
    assert_eq!(blocks, 1, "direct={direct}");
    assert_eq!(vec.capacity(), INITIAL_ROOM, "direct={direct}");
  }

  // Non-direct sees EOF before growing when exactly 256 KiB arrives.
  let body = StaticPieces {
    announced: SIXTEEN_MIB as u64,
    remaining: INITIAL_ROOM,
    piece: 64 * 1024,
    direct: false,
  }
  .into_body();
  let (blocks, result) = allocations(|| poll_ready(body.collect(SIXTEEN_MIB)));
  let vec = result.unwrap();
  assert_eq!(vec.len(), INITIAL_ROOM);
  assert_eq!(blocks, 1);
  assert_eq!(vec.capacity(), INITIAL_ROOM);

  // Direct read with 0 bytes arriving caps upfront reservation at 256 KiB.
  let body = StaticPieces {
    announced: SIXTEEN_MIB as u64,
    remaining: 0,
    piece: 64 * 1024,
    direct: true,
  }
  .into_body();
  let (blocks, result) = allocations(|| poll_ready(body.collect(SIXTEEN_MIB)));
  let vec = result.unwrap();
  assert_eq!(vec.len(), 0);
  assert_eq!(blocks, 1);
  assert_eq!(vec.capacity(), INITIAL_ROOM);

  // Direct read filling 256 KiB (with 16 MiB announced) grows once to min(known, 4 * 256 KiB) = 1 MiB.
  for delivered in [INITIAL_ROOM, INITIAL_ROOM + 1] {
    let body = StaticPieces {
      announced: SIXTEEN_MIB as u64,
      remaining: delivered,
      piece: 64 * 1024,
      direct: true,
    }
    .into_body();
    let (blocks, result) = allocations(|| poll_ready(body.collect(SIXTEEN_MIB)));
    let vec = result.unwrap();
    assert_eq!(vec.len(), delivered, "delivered={delivered}");
    assert_eq!(blocks, 2, "delivered={delivered}");
    assert_eq!(vec.capacity(), 1024 * 1024, "delivered={delivered}");
  }

  // Non-direct crossing 256 KiB by 1 byte grows to min(known, 4 * arrived).
  let body = StaticPieces {
    announced: SIXTEEN_MIB as u64,
    remaining: INITIAL_ROOM + 1,
    piece: 64 * 1024,
    direct: false,
  }
  .into_body();
  let (blocks, result) = allocations(|| poll_ready(body.collect(SIXTEEN_MIB)));
  let vec = result.unwrap();
  assert_eq!(vec.len(), INITIAL_ROOM + 1);
  assert_eq!(blocks, 2);
  assert_eq!(vec.capacity(), 4 * (INITIAL_ROOM + 1));
}

#[test]
fn collect_grows_known_length_by_four_times_arrived() {
  const INITIAL_ROOM: usize = 256 * 1024;
  const ONE_MIB: usize = 1024 * 1024;
  const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

  for direct in [true, false] {
    for (size, expected_blocks) in [
      (400usize, 1usize),
      (INITIAL_ROOM, 1),
      (500_000, 2),
      (ONE_MIB, 2),
      (SIXTEEN_MIB, 4),
    ] {
      let body = StaticPieces {
        announced: size as u64,
        remaining: size,
        piece: 64 * 1024,
        direct,
      }
      .into_body();
      let (blocks, result) = allocations(|| poll_ready(body.collect(size)));
      let vec = result.unwrap();
      assert_eq!(vec.len(), size, "direct={direct} size={size}");
      assert_eq!(vec.capacity(), size, "direct={direct} size={size}");
      assert_eq!(blocks, expected_blocks, "direct={direct} size={size}");
    }
  }

  for (size, expected_blocks) in [(500_000usize, 2usize), (ONE_MIB, 2), (SIXTEEN_MIB, 4)] {
    let body = StaticPieces {
      announced: size as u64,
      remaining: size,
      piece: 50_000,
      direct: false,
    }
    .into_body();
    let (blocks, result) = allocations(|| poll_ready(body.collect(size)));
    let vec = result.unwrap();
    assert_eq!(vec.len(), size, "odd-piece size={size}");
    assert_eq!(vec.capacity(), size, "odd-piece size={size}");
    assert_eq!(blocks, expected_blocks, "odd-piece size={size}");
  }
}
