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
//! - `h3_exchange_ring` is the same with the heads and the ends through `poll_transmit`.
//! - `h3_head_waits` gives a server one read that holds a head whose field section refers to an
//!   entry of the dynamic table that has not come, and `n` octets of a body behind it, and then
//!   gives the stream up. No octet of the body may be copied, so the peak of the row does not
//!   grow with `n`.
//! - `h3_head_in_pieces` is `h3_request_head` with each head in two reads, so that the server has
//!   to hold the first half of its section.
//! - `h3_exchange_table` is `h3_exchange` with a dynamic table of 4,096 octets and 16 blocked
//!   streams in both directions. One field of each head is new and goes into the table, so the
//!   table is full and entries leave it all the time. The streams of QPACK go from end to end
//!   with the heads.
//! - `h3_streams` opens `n` request streams on a server, reads the head of each, and only then
//!   resets them all, so `n` of them are there at once.
//!
//! The store of the streams is a hash map whose keys are new in each process. So the instructions
//! of `h3_exchange_table` and `h3_streams` differ a little between two runs of one binary, and
//! `icount.py` does not compare them. What they allocate is exact.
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
  Client, Connection, Error, Frame, General, HeaderField, HeaderSet, Headers, Role, Server,
  StreamId, StreamKind, StreamRole,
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

/// The calls that a core may not have. One that a type has itself comes before these.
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

  fn taken(&self) -> Option<usize> {
    None
  }

  fn with_max_streams(self, _: u32) -> Self
  where
    Self: Sized,
  {
    self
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
/// an empty frame unless `$settings` is another one. It gives the peer's encoder a dynamic table
/// of `$table` octets, for which up to `$blocked` streams may wait, and its own one of `$encoder`.
macro_rules! started {
  ($role:ty, $table:expr, $blocked:expr) => {
    started!($role, $table, $blocked, 0, &[0x04, 0x00])
  };
  ($role:ty, $table:expr, $blocked:expr, $encoder:expr, $settings:expr) => {{
    let bounds = {
      #[allow(unused_imports, clippy::wildcard_imports)]
      use h3_proto::*;
      Limits::new()
        .with_qpack($table, $blocked, $encoder)
        .with_max_streams(1_000)
    };
    let mut conn: Connection<$role, General> = (Connection::<$role, General>::new).make(bounds);
    let _ = conn.configure_qpack($table, $blocked, $encoder).there();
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
    let mut octets = vec![0x00u8];
    octets.extend_from_slice($settings);
    let mut frames = conn
      .handle_stream(StreamId::new(control), &octets, &mut [])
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
  heads(n, 1, region);
}

pub(super) fn head_in_pieces(n: usize, region: &mut Region<'_>) {
  heads(n, 2, region);
}

/// A server that gets the head of one request after the other, `n` lines each, in `reads` pieces
/// of the same length.
fn heads(n: usize, reads: usize, region: &mut Region<'_>) {
  let (section, expected) = build_section(qpack::REQUEST, n);
  let frame = wrap_frame(0x01, &section);
  let pieces: Vec<&[u8]> = frame.chunks(frame.len().div_ceil(reads)).collect();
  assert_eq!(pieces.len(), reads);
  let mut scratch = vec![0u8; section.len() * 4 + 64];
  let mut server = started!(Server, 0, 0);
  let mut next = 0u64;
  let mut want = expected.iter();
  let heads = read_head(
    &mut server,
    &mut next,
    &pieces,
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
      black_box(&pieces),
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
  pieces: &[&[u8]],
  scratch: &mut [u8],
  line: impl FnMut(&str, &[u8]),
) -> usize {
  let id = StreamId::new(*next);
  *next += 4;
  let heads = open_and_read(server, id, pieces, scratch, line);
  give_up(server, id);
  heads
}

/// The request stream `id` begins, and its head is read. How many heads there were.
fn open_and_read(
  server: &mut Connection<Server, General>,
  id: StreamId,
  pieces: &[&[u8]],
  scratch: &mut [u8],
  mut line: impl FnMut(&str, &[u8]),
) -> usize {
  let _ = server.provide_stream(StreamRole::Request, id);
  let mut heads = 0;
  for piece in pieces {
    let mut frames = server
      .handle_stream(id, piece, scratch)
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
  heads
}

/// The request stream `id` is reset, and its aborts go out.
fn give_up(server: &mut Connection<Server, General>, id: StreamId) {
  server.reset_stream(id, 0x010c);
  while server.poll_transmit().is_some() {}
}

pub(super) fn streams(n: usize, region: &mut Region<'_>) {
  let (section, expected) = build_section(qpack::REQUEST, 9);
  let octets: usize = expected
    .iter()
    .map(|(name, value)| name.len() + value.len())
    .sum();
  let frame = wrap_frame(0x01, &section);
  let pieces: [&[u8]; 1] = [&frame];
  let mut scratch = vec![0u8; section.len() * 4 + 64];
  let mut server = started!(Server, 0, 0);
  let mut next = 0u64;
  let mut run = |n: usize| {
    let first = next;
    let ids = || (0..n as u64).map(move |at| StreamId::new(first + 4 * at));
    let mut read = 0usize;
    for id in ids() {
      open_and_read(
        &mut server,
        id,
        black_box(&pieces),
        &mut scratch,
        |name, value| read += name.len() + value.len(),
      );
    }
    for id in ids() {
      give_up(&mut server, id);
    }
    next = first + 4 * n as u64;
    read
  };
  // A hash map of which less than half is used makes room in place. Else it would ask for more
  // at some moment, which its keys decide.
  run(4 * n);
  assert_eq!(run(n), n * octets, "perf: every head is read");
  region(&mut || {
    black_box(run(black_box(n)));
  });
}

/// Which way the octets take to the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
  /// Heads into the driver's buffer, if the core has that, and the end with the body.
  Driver,
  /// Heads and the end through `poll_transmit`.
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
    wire.extend_from_slice(transmit.bytes());
    let len = transmit.len();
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
  if driver {
    client
      .start_data(id, 0, true)
      .expect("perf: the end of a request");
  } else {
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
    flush(server, down);
  }
  let start = server
    .start_data(id, SMALL_BODY, driver)
    .expect("perf: a body goes out");
  down.extend_from_slice(start.header());
  down.extend_from_slice(&BODY);
  if !driver {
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

/// The peer's SETTINGS in `h3_exchange_table`: a dynamic table of 4,096 octets, and 16 streams
/// that may wait for it.
const TABLE: [u8; 7] = [0x04, 0x05, 0x01, 0x50, 0x00, 0x07, 0x10];

/// A head with one field more, whose value is another one in each exchange.
struct Numbered<'a> {
  fields: &'a [(&'a str, &'a str)],
  number: [u8; 16],
}

const NUMBER: &str = "x-request-id";

impl<'a> Numbered<'a> {
  fn new(fields: &'a [(&'a str, &'a str)], n: u64) -> Self {
    let mut number = [b'0'; 16];
    for (at, digit) in number.iter_mut().rev().enumerate() {
      *digit = b"0123456789abcdef"[(n >> (4 * at)) as usize & 15];
    }
    Self { fields, number }
  }
}

impl Headers for Numbered<'_> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    self.fields.for_each(f)?;
    f(HeaderField::new(NUMBER, &self.number));
    Ok(())
  }
}

/// What one end has written on the streams of a connection with a dynamic table.
struct Wires {
  encoder: Vec<u8>,
  decoder: Vec<u8>,
  request: Vec<u8>,
}

impl Wires {
  /// The two streams of QPACK begin with their types.
  fn new() -> Self {
    let stream = |first: &[u8]| {
      let mut octets = Vec::with_capacity(2048);
      octets.extend_from_slice(first);
      octets
    };
    Self {
      encoder: stream(&[0x02]),
      decoder: stream(&[0x03]),
      request: stream(&[]),
    }
  }

  /// Takes what `conn` has to say on its streams of QPACK, which is all that waits in it.
  fn take<Ro: Role>(&mut self, conn: &mut Connection<Ro, General>) {
    while let Some(transmit) = conn.poll_transmit() {
      let wire = match transmit.kind() {
        StreamKind::Existing(id) if matches!(id.get(), 6 | 7) => &mut self.encoder,
        StreamKind::Existing(id) if matches!(id.get(), 10 | 11) => &mut self.decoder,
        kind => panic!("perf: {kind:?} is no stream of QPACK"),
      };
      wire.extend_from_slice(transmit.bytes());
      let len = transmit.len();
      conn.consume_transmit(len);
    }
  }

  /// Gives the streams of QPACK to the peer.
  fn give<Ro: Role>(&mut self, peer: &mut Connection<Ro, General>, scratch: &mut [u8]) {
    let first = if Ro::IS_CLIENT { 7 } else { 6 };
    for (id, octets) in [(first, &mut self.encoder), (first + 4, &mut self.decoder)] {
      let mut frames = peer
        .handle_stream(StreamId::new(id), octets, scratch)
        .expect("perf: a stream of QPACK");
      while frames.next().expect("perf: a stream of QPACK").is_some() {}
      drop(frames);
      octets.clear();
    }
  }
}

/// Both ends of `h3_exchange_table`, and what is on its way between them.
struct TablePair {
  client: Connection<Client, General>,
  server: Connection<Server, General>,
  up: Wires,
  down: Wires,
  scratch: Vec<u8>,
  next: u64,
}

impl TablePair {
  fn new() -> Self {
    Self {
      client: started!(Client, 4096, 16, 4096, &TABLE),
      server: started!(Server, 4096, 16, 4096, &TABLE),
      up: Wires::new(),
      down: Wires::new(),
      scratch: vec![0; 1024],
      next: 0,
    }
  }

  /// One request and its answer, and the octets that the two ends have read of them.
  fn exchange(&mut self) -> (usize, usize) {
    let Self {
      client,
      server,
      up,
      down,
      scratch,
      next,
    } = self;
    let id = StreamId::new(4 * *next);
    up.request.clear();
    down.request.clear();
    client
      .open_request_into(id, &Numbered::new(&GET, *next), &mut up.request)
      .expect("perf: a request");
    client
      .start_data(id, 0, true)
      .expect("perf: the end of a request");
    up.take(client);
    up.give(server, scratch);
    let _ = server.provide_stream(StreamRole::Request, id);
    let (asked, _) = read_message(server, id, &up.request, scratch);

    server
      .send_response_into(id, &Numbered::new(&OK, *next), true, &mut down.request)
      .expect("perf: an answer");
    let start = server
      .start_data(id, SMALL_BODY, true)
      .expect("perf: a body goes out");
    down.request.extend_from_slice(start.header());
    down.request.extend_from_slice(&BODY);
    down.take(server);
    down.give(client, scratch);
    let (answered, body) = read_message(client, id, &down.request, scratch);
    *next += 1;
    (asked + answered, body)
  }
}

/// Reads a whole message: the octets of its head, and those of its body.
fn read_message<Ro: Role>(
  conn: &mut Connection<Ro, General>,
  id: StreamId,
  octets: &[u8],
  scratch: &mut [u8],
) -> (usize, usize) {
  let (mut head, mut body) = (0, 0);
  {
    let mut frames = conn
      .handle_stream(id, octets, scratch)
      .expect("perf: a message arrives");
    while let Some(frame) = frames.next().expect("perf: a message") {
      match frame {
        Frame::Request(mut fields)
        | Frame::Response {
          headers: mut fields,
          ..
        } => head += walk(&mut fields),
        Frame::Data(piece) => body += piece.octets().len(),
        _ => {}
      }
    }
  }
  conn.handle_stream_fin(id).expect("perf: a whole message");
  (head, body)
}

pub(super) fn exchange_table(n: usize, region: &mut Region<'_>) {
  let mut pair = TablePair::new();
  let mut run = |n: usize| {
    (0..n).fold((0usize, 0usize), |read, _| {
      let (heads, body) = pair.exchange();
      (read.0 + heads, read.1 + body)
    })
  };
  let heads: usize = GET
    .iter()
    .chain(&OK)
    .map(|(name, value)| name.len() + value.len())
    .sum::<usize>()
    + 2 * (NUMBER.len() + 16);
  assert_eq!(run(n), (n * heads, n * SMALL_BODY));
  region(&mut || {
    black_box(run(black_box(n)));
  });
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
