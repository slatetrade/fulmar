//! W8: an h3-proto connection, what it reads and what it sends.
//!
//! - `h3_stream_data_1b` drives `Connection::handle_stream` on an open `General` server request
//!   stream across one DATA frame header followed by `n` single-byte DATA reads (`hi = 4096`),
//!   isolating per-call `Items` / `Frames` overhead on the DATA path.
//! - `h3_request_head` gives a server one request whose `HEADERS` frame carries the first `n`
//!   lines of the browser's request that `qpack_request` decodes, and walks its `HeaderSet`. The
//!   stream is then reset, so that the next request finds the connection as this one did.
//! - `h3_exchange` runs `n` requests, one after the other, over a client and a server that have
//!   each other's SETTINGS: a GET without a body, a 200, and a body of 400 octets. Both ends are
//!   in the region, and what they read is what they made. The heads go into the driver's buffer
//!   (`open_request_into`, `send_response_into`) and the body through `start_data`.
//! - `h3_exchange_ring` is the same with everything through `poll_transmit`.
//! - `h3_head_waits` gives a server one read that holds a head whose field section refers to an
//!   entry of the dynamic table that has not come, and `n` octets of a body behind it, and then
//!   gives the stream up. No octet of the body may be copied, so the peak of the row does not
//!   grow with `n`.
//!
//! # Two interfaces
//!
//! `ci/perf/sides.py` lays this file over the merge-base, so the rows can be compared across a
//! change of the interface only if they compile against both sides of it. [`Missing`], [`Make`],
//! [`Piece`] and the types in their company see to that for `Limits`, `DataItem`, `Frames::taken`
//! and the driver's way out: a core without them goes the way that it has. They can go when no
//! merge-base is without these names.

use std::hint::black_box;

use h3_proto::{
  Client, Connection, Error, Frame, General, HeaderSet, Role, Server, StreamId, StreamKind,
  StreamRole,
};

use super::{
  Region,
  qpack::{self, build_section, push_varint, wrap_frame},
};

const GET: [(&str, &str); 7] = [
  (":method", "GET"),
  (":scheme", "https"),
  (":authority", "perf.example"),
  (":path", "/v1/orders/recent?limit=50"),
  ("user-agent", "fulmar-perf/1.0"),
  ("accept", "application/json"),
  ("accept-encoding", "gzip, deflate, br"),
];

const OK: [(&str, &str); 6] = [
  (":status", "200"),
  ("content-type", "application/json; charset=utf-8"),
  ("content-length", "400"),
  ("cache-control", "private, max-age=0, no-store"),
  ("date", "Tue, 22 Dec 2026 06:00:00 GMT"),
  ("server", "fulmar/0.1"),
];

/// Octets of the body in `h3_exchange`.
const SMALL_BODY: usize = 400;

static BODY: [u8; SMALL_BODY] = [b'b'; SMALL_BODY];

/// The answer of a call that a core does not have.
struct Absent;

impl Absent {
  fn header(&self) -> &[u8] {
    &[]
  }
}

/// The calls that a core may not have. One that the connection has itself comes before these.
trait Missing {
  fn configure_qpack(&mut self, _: usize, _: u64, _: usize) -> Absent {
    Absent
  }

  fn open_request_into<H: ?Sized>(&mut self, _: StreamId, _: &H, _: &mut Vec<u8>) -> Absent {
    Absent
  }

  fn send_response_into<H: ?Sized>(
    &mut self,
    _: StreamId,
    _: &H,
    _: bool,
    _: &mut Vec<u8>,
  ) -> Absent {
    Absent
  }

  fn start_data(&mut self, _: StreamId, _: usize, _: bool) -> Absent {
    Absent
  }

  fn taken(&self) -> Option<usize> {
    None
  }
}

impl<T: ?Sized> Missing for T {}

/// The answer of a call, if the core has it.
trait There {
  type Answer;
  fn there(self) -> Option<Self::Answer>;
}

impl There for Absent {
  type Answer = Self;
  fn there(self) -> Option<Self> {
    None
  }
}

impl<T> There for Result<T, Error> {
  type Answer = T;
  fn there(self) -> Option<T> {
    Some(self.expect("perf: the call is legal"))
  }
}

impl There for usize {
  type Answer = Self;
  fn there(self) -> Option<Self> {
    Some(self)
  }
}

impl There for Option<usize> {
  type Answer = usize;
  fn there(self) -> Self {
    self
  }
}

/// A connection's constructor, with the bounds or without.
trait Make<Arguments, Bounds, C> {
  fn make(self, bounds: Bounds) -> C;
}

impl<F: FnOnce() -> C, Bounds, C> Make<(), Bounds, C> for F {
  fn make(self, _: Bounds) -> C {
    self()
  }
}

impl<F: FnOnce(Bounds) -> C, Bounds, C> Make<(Bounds,), Bounds, C> for F {
  fn make(self, bounds: Bounds) -> C {
    self(bounds)
  }
}

/// The bounds of a core that has none. Where `h3_proto` has the name, it comes before this one.
struct Limits;

impl Limits {
  const fn new() -> Self {
    Self
  }

  const fn with_qpack(self, _: usize, _: u64, _: usize) -> Self {
    self
  }
}

/// A piece of a body.
trait Piece {
  fn octets(&self) -> &[u8];
}

impl Piece for &[u8] {
  fn octets(&self) -> &[u8] {
    self
  }
}

/// Stands for the piece of a core that has no type for it.
struct DataItem<'a>(&'a [u8]);

impl<'a> DataItem<'a> {
  const fn payload(&self) -> &'a [u8] {
    self.0
  }
}

const _: () = {
  #[allow(unused_imports, clippy::wildcard_imports)]
  use h3_proto::*;

  impl Piece for DataItem<'_> {
    fn octets(&self) -> &[u8] {
      self.payload()
    }
  }
};

/// A connection in the role `$role` that has sent its setup and has the SETTINGS of its peer,
/// an empty frame. It gives the peer's encoder a dynamic table of `$table` octets, for which up
/// to `$blocked` streams may wait.
macro_rules! started {
  ($role:ty, $table:expr, $blocked:expr) => {{
    let bounds = {
      #[allow(unused_imports, clippy::wildcard_imports)]
      use h3_proto::*;
      Limits::new().with_qpack($table, $blocked, 0)
    };
    let mut conn: Connection<$role, General> = (Connection::<$role, General>::new).make(bounds);
    let _ = conn.configure_qpack($table, $blocked, 0).there();
    conn.start().expect("perf: a fresh connection starts");
    let (mut ours, control) = if <$role as Role>::IS_CLIENT {
      (2, 3)
    } else {
      (3, 2)
    };
    while let Some(kind) = conn.poll_transmit().map(|transmit| transmit.kind()) {
      if let StreamKind::OpenUni(role) = kind {
        let _ = conn.provide_stream(role, StreamId::new(ours));
        ours += 4;
      }
    }
    let mut frames = conn
      .handle_stream(StreamId::new(control), &[0x00, 0x04, 0x00], &mut [])
      .expect("perf: the peer's SETTINGS decode");
    while frames.next().expect("perf: the peer's SETTINGS").is_some() {}
    drop(frames);
    conn
  }};
}

/// The octets of every line of a head, looked at one by one.
fn walk(head: &mut HeaderSet<'_>) -> usize {
  let mut octets = 0;
  while let Some(pair) = head.next().expect("perf: a field line decodes") {
    octets += pair.name().len() + pair.value().len();
  }
  octets
}

pub(super) fn stream_data_1b(n: usize, region: &mut Region<'_>) {
  let (section, _) = build_section(qpack::REQUEST, 4);
  let head = wrap_frame(0x01, &section);
  let mut header = vec![0x00];
  push_varint(&mut header, n as u64);

  let mut scratch = vec![0u8; 4096];
  let mut server = started!(Server, 0, 0);
  let id = StreamId::new(0);
  let _ = server.provide_stream(StreamRole::Request, id);
  let mut heads = 0;
  {
    let mut frames = server
      .handle_stream(id, &head, &mut scratch)
      .expect("perf: a request arrives");
    while let Some(frame) = frames.next().expect("perf: a request") {
      if let Frame::Request(mut head) = frame {
        walk(&mut head);
        heads += 1;
      }
    }
  }
  assert_eq!(heads, 1, "perf: the server has seen the request");
  assert_eq!(read_octets(&mut server, id, &header, n, &mut scratch), n);
  region(&mut || {
    black_box(read_octets(
      &mut server,
      id,
      black_box(&header),
      n,
      &mut scratch,
    ));
  });
}

/// A DATA frame whose `n` octets come one by one.
fn read_octets(
  server: &mut Connection<Server, General>,
  id: StreamId,
  header: &[u8],
  n: usize,
  scratch: &mut [u8],
) -> usize {
  let mut read = 0;
  for at in 0..=n {
    let bytes = if at == 0 { header } else { &BODY[..1] };
    let mut frames = server
      .handle_stream(id, black_box(bytes), scratch)
      .expect("perf: a body arrives");
    while let Some(frame) = frames.next().expect("perf: a piece of a body") {
      if let Frame::Data(piece) = frame {
        read += piece.octets().len();
      }
    }
  }
  read
}

pub(super) fn request_head(n: usize, region: &mut Region<'_>) {
  let (section, expected) = build_section(qpack::REQUEST, n);
  let frame = wrap_frame(0x01, &section);
  let mut scratch = vec![0u8; section.len() * 4 + 64];
  let mut server = started!(Server, 0, 0);
  let mut next = 0u64;
  let mut want = expected.iter();
  let heads = read_head(
    &mut server,
    &mut next,
    &frame,
    &mut scratch,
    |name, value| {
      let &(want_name, want_value) = want.next().expect("perf: no line more");
      assert_eq!((name, value), (want_name, want_value.as_bytes()));
    },
  );
  assert_eq!(heads, 1, "perf: the server has seen the request");
  assert!(want.next().is_none(), "perf: and every line of it");
  region(&mut || {
    let mut octets = 0usize;
    read_head(
      &mut server,
      &mut next,
      black_box(&frame),
      &mut scratch,
      |name, value| octets += name.len() + value.len(),
    );
    black_box(octets);
  });
}

/// One request on the stream after the last: its head read, its lines given to `line`, and the
/// stream reset. How many heads there were.
fn read_head(
  server: &mut Connection<Server, General>,
  next: &mut u64,
  frame: &[u8],
  scratch: &mut [u8],
  mut line: impl FnMut(&str, &[u8]),
) -> usize {
  let id = StreamId::new(*next);
  *next += 4;
  let _ = server.provide_stream(StreamRole::Request, id);
  let mut heads = 0;
  {
    let mut frames = server
      .handle_stream(id, frame, scratch)
      .expect("perf: a request arrives");
    while let Some(item) = frames.next().expect("perf: a request") {
      if let Frame::Request(mut head) = item {
        while let Some(pair) = head.next().expect("perf: a field line decodes") {
          line(pair.name(), pair.value());
        }
        heads += 1;
      }
    }
  }
  server.reset_stream(id, 0x010c);
  while server.poll_transmit().is_some() {}
  heads
}

/// Which way the octets take to the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
  /// Heads into the driver's buffer, bodies with `start_data`: what a core has of it.
  Driver,
  /// All of it through `poll_transmit`.
  Ring,
}

/// What the two ends of `h3_exchange` write, and room to read a head.
struct Buffers {
  up: Vec<u8>,
  down: Vec<u8>,
  scratch: Vec<u8>,
}

/// Writes all that `conn` has to send behind `wire`: there is one stream at a time.
fn flush<Ro: Role>(conn: &mut Connection<Ro, General>, wire: &mut Vec<u8>) {
  while let Some(transmit) = conn.poll_transmit() {
    let mut len = 0;
    for segment in transmit.segments() {
      wire.extend_from_slice(segment);
      len += segment.len();
    }
    conn.consume_transmit(len);
  }
}

/// One request and its answer, and the octets that the two ends have read of them.
fn exchange_once(
  client: &mut Connection<Client, General>,
  server: &mut Connection<Server, General>,
  buffers: &mut Buffers,
  way: Way,
  id: StreamId,
) -> (usize, usize) {
  let Buffers { up, down, scratch } = buffers;
  up.clear();
  down.clear();
  let driver = way == Way::Driver;
  if !driver || client.open_request_into(id, &GET[..], up).there().is_none() {
    client.open_request(id, &GET[..]).expect("perf: a request");
  }
  if !driver || client.start_data(id, 0, true).there().is_none() {
    client.finish(id).expect("perf: the end of a request");
  }
  flush(client, up);

  let _ = server.provide_stream(StreamRole::Request, id);
  let mut heads = 0;
  {
    let mut frames = server
      .handle_stream(id, up, scratch)
      .expect("perf: a request arrives");
    while let Some(frame) = frames.next().expect("perf: a request") {
      if let Frame::Request(mut head) = frame {
        heads += walk(&mut head);
      }
    }
  }
  server.handle_stream_fin(id).expect("perf: a whole request");

  if !driver
    || server
      .send_response_into(id, &OK[..], true, down)
      .there()
      .is_none()
  {
    server
      .send_response(id, &OK[..], true)
      .expect("perf: an answer");
  }
  let start = if driver {
    server.start_data(id, SMALL_BODY, true).there()
  } else {
    None
  };
  if let Some(start) = start {
    down.extend_from_slice(start.header());
    down.extend_from_slice(&BODY);
  } else {
    server
      .send_data_on(id, &BODY[..])
      .expect("perf: a body goes out");
    server.finish(id).expect("perf: the end of an answer");
  }
  flush(server, down);

  let mut body = 0;
  {
    let mut frames = client
      .handle_stream(id, down, scratch)
      .expect("perf: an answer arrives");
    while let Some(frame) = frames.next().expect("perf: an answer") {
      match frame {
        Frame::Response {
          headers: mut head, ..
        } => heads += walk(&mut head),
        Frame::Data(piece) => body += piece.octets().len(),
        _ => {}
      }
    }
  }
  client.handle_stream_fin(id).expect("perf: a whole answer");
  (heads, body)
}

fn exchanges(n: usize, way: Way, region: &mut Region<'_>) {
  let mut client = started!(Client, 0, 0);
  let mut server = started!(Server, 0, 0);
  let mut buffers = Buffers {
    up: Vec::with_capacity(1024),
    down: Vec::with_capacity(2048),
    scratch: vec![0; 1024],
  };
  let mut next = 0u64;
  let mut run = |n: usize| {
    let mut read = (0, 0);
    for _ in 0..n {
      let id = StreamId::new(next);
      next += 4;
      let (heads, body) = exchange_once(&mut client, &mut server, &mut buffers, way, id);
      read = (read.0 + heads, read.1 + body);
    }
    read
  };
  let heads: usize = GET
    .iter()
    .chain(&OK)
    .map(|(name, value)| name.len() + value.len())
    .sum();
  assert_eq!(run(n), (n * heads, n * SMALL_BODY));
  region(&mut || {
    black_box(run(black_box(n)));
  });
}

pub(super) fn exchange(n: usize, region: &mut Region<'_>) {
  exchanges(n, Way::Driver, region);
}

pub(super) fn exchange_ring(n: usize, region: &mut Region<'_>) {
  exchanges(n, Way::Ring, region);
}

pub(super) fn head_waits(n: usize, region: &mut Region<'_>) {
  // GET, https, `/`, `:authority: a`, and the first entry of a table that stays empty.
  let mut read = wrap_frame(
    0x01,
    &[0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80],
  );
  let head = read.len();
  read.push(0x00);
  push_varint(&mut read, n as u64);
  read.resize(read.len() + n, b'b');

  let mut scratch = vec![0u8; 1024];
  let mut server = started!(Server, 4096, 4);
  let mut next = 0u64;
  let mut run = || {
    let id = StreamId::new(next);
    next += 4;
    let _ = server.provide_stream(StreamRole::Request, id);
    let taken = {
      let mut frames = server
        .handle_stream(id, black_box(&read), &mut scratch)
        .expect("perf: a request arrives");
      assert!(
        frames.next().expect("perf: it waits").is_none(),
        "perf: nothing comes before the entry"
      );
      frames.taken().there()
    };
    let waits = server.handle_stream(id, &[], &mut scratch).is_err();
    server.reset_stream(id, 0x010c);
    while server.poll_transmit().is_some() {}
    (taken, waits)
  };
  let (taken, waits) = run();
  assert!(waits, "perf: the head waits");
  assert!(taken.is_none_or(|taken| taken == head));
  region(&mut || {
    black_box(run());
  });
}
