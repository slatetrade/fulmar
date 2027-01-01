//! A connection takes its memory from the allocator of its caller: what it answers
//! when that refuses, and that it asks for nothing once it has reserved.
#![cfg(any(feature = "alloc", feature = "std"))]

use std::{
  alloc::{AllocError, Allocator, GlobalAlloc, Layout, System},
  cell::Cell,
  collections::BTreeMap,
  ptr::NonNull,
};

use h2_proto::{
  Client, Connection, Error, Event, FRAME_HEADER_LEN, H2Error, HeaderField, Headers, InboundItem,
  Limits, NoMemory, Priority, Role, Server, SettingsUpdate, StreamId,
  frame::{encode_headers, encode_ping, encode_window_update},
  max_head_len,
};
use proptest::prelude::*;

thread_local! {
  /// Whether this thread is in a call into a connection.
  static INSIDE: Cell<bool> = const { Cell::new(false) };
  /// How often it has asked the global heap for memory there.
  static ASKED_INSIDE: Cell<usize> = const { Cell::new(0) };
}

/// The global allocator of this test binary: the system's, which counts what a
/// thread asks of it inside a connection. A connection has an allocator of its own,
/// so that there is nothing to count.
struct Watched;

// SAFETY: every call goes to `System` as it came.
unsafe impl GlobalAlloc for Watched {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    if INSIDE.get() {
      ASKED_INSIDE.set(ASKED_INSIDE.get() + 1);
    }
    // SAFETY: the caller keeps what `alloc` asks for.
    unsafe { System.alloc(layout) }
  }

  unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
    // SAFETY: the block is one of `System`, with the layout that it was asked
    // for with.
    unsafe { System.dealloc(block, layout) }
  }
}

#[global_allocator]
static WATCHED: Watched = Watched;

/// Says whether this thread is in a connection, until it is dropped.
struct Inside(bool);

impl Inside {
  fn set(inside: bool) -> Self {
    Self(INSIDE.replace(inside))
  }
}

impl Drop for Inside {
  fn drop(&mut self) {
    INSIDE.set(self.0);
  }
}

/// Makes a call into a connection.
fn inside<T>(call: impl FnOnce() -> T) -> T {
  let _inside = Inside::set(true);
  call()
}

/// The system's heap with a count of what is out. It refuses the calls whose
/// numbers it is told.
#[derive(Default)]
struct Heap {
  calls: Cell<usize>,
  refused_from: Cell<usize>,
  refused_to: Cell<usize>,
  refusals: Cell<usize>,
  octets: Cell<usize>,
  pieces: Cell<usize>,
  given_back: Cell<usize>,
}

impl Heap {
  /// Refuses `calls` calls from number `from` on.
  fn refusing(from: usize, calls: usize) -> Self {
    let heap = Self::default();
    heap.refused_from.set(from);
    heap.refused_to.set(from.saturating_add(calls));
    heap
  }

  /// Refuses every call from now on.
  fn refuse(&self) {
    self.refused_from.set(self.calls.get());
    self.refused_to.set(usize::MAX);
  }

  /// Refuses nothing from now on.
  fn allow(&self) {
    self.refused_to.set(0);
  }

  /// What is out: octets, with each piece rounded up to 16, and pieces.
  fn out(&self) -> (usize, usize) {
    (self.octets.get(), self.pieces.get())
  }

  fn traffic(&self) -> (usize, usize) {
    (self.calls.get(), self.given_back.get())
  }
}

fn change(cell: &Cell<usize>, to: impl FnOnce(usize) -> usize) {
  cell.set(to(cell.get()));
}

// SAFETY: every block comes from `System` and goes back to it, with the layout that
// it was asked for with. What this keeps beside that is numbers.
unsafe impl Allocator for Heap {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    assert!(layout.align() <= 16, "{layout:?}");
    let number = self.calls.get();
    self.calls.set(number + 1);
    if (self.refused_from.get()..self.refused_to.get()).contains(&number) {
      change(&self.refusals, |n| n + 1);
      return Err(AllocError);
    }
    let block = System.allocate(layout)?;
    change(&self.octets, |n| n + layout.size().next_multiple_of(16));
    change(&self.pieces, |n| n + 1);
    Ok(block)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    change(&self.octets, |n| n - layout.size().next_multiple_of(16));
    change(&self.pieces, |n| n - 1);
    change(&self.given_back, |n| n + 1);
    // SAFETY: the caller promises that the block is one of ours, and ours are of
    // `System`.
    unsafe { System.deallocate(ptr, layout) }
  }
}

type Conn<'h, Ro> = Connection<Ro, &'h Heap>;
type Fields = Vec<(Vec<u8>, Vec<u8>)>;

fn sid(id: u32) -> StreamId {
  StreamId::new(id).expect("stream id")
}

fn owned(fields: &impl Headers) -> Fields {
  let mut owned = Fields::new();
  let all = fields.for_each(&mut |field| {
    owned.push((field.name().to_vec(), field.value().to_vec()));
  });
  all.expect("fields");
  owned
}

/// The head of a request with `more` fields. The tables take none of the others.
fn request<'a>(method: &'a str, more: &[(&'a str, &'a str)]) -> Vec<HeaderField<'a>> {
  let mut fields = vec![
    HeaderField::new(b":method", method.as_bytes()),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":path", b"/"),
    HeaderField::never_indexed(b":authority", b"memory.example"),
  ];
  let more = more.iter();
  fields.extend(more.map(|(name, value)| HeaderField::new(name.as_bytes(), value.as_bytes())));
  fields
}

/// One end with its driver.
struct End<'h, Ro: Role> {
  conn: Conn<'h, Ro>,
  heap: &'h Heap,
  /// What goes to the peer next: frames of the connection, and payload.
  out: Vec<u8>,
  heads: Vec<(StreamId, Fields)>,
  body: BTreeMap<StreamId, usize>,
  events: Vec<Event>,
}

impl<'h, Ro: Role> End<'h, Ro> {
  fn new(limits: Limits, heap: &'h Heap) -> Self {
    Self::around(inside(|| Connection::new_in(limits, heap)), heap)
  }

  fn around(conn: Conn<'h, Ro>, heap: &'h Heap) -> Self {
    Self {
      conn,
      heap,
      out: Vec::new(),
      heads: Vec::new(),
      body: BTreeMap::new(),
      events: Vec::new(),
    }
  }

  /// Puts what the connection has queued behind what goes out already.
  fn drain(&mut self) {
    loop {
      let run = {
        let _inside = Inside::set(true);
        self.conn.poll_transmit()
      };
      let Some(run) = run else { return };
      let len = run.len();
      self.out.extend_from_slice(run.bytes());
      inside(|| self.conn.consume_transmit(len)).expect("consume_transmit");
    }
  }

  fn take_events(&mut self) -> usize {
    let before = self.events.len();
    while let Some(event) = inside(|| self.conn.poll_event()) {
      self.events.push(event);
    }
    self.events.len() - before
  }

  /// Feeds `input`, and takes the events whenever the connection stops for them.
  fn feed(&mut self, input: &[u8]) -> Result<(), Error> {
    let mut at = 0;
    while at < input.len() {
      let (heads, body) = (&mut self.heads, &mut self.body);
      let mut fields = Fields::new();
      let taken = {
        let _inside = Inside::set(true);
        self.conn.handle_bytes(&input[at..], |item| {
          // What the driver does with an item is not the connection's.
          let _outside = Inside::set(false);
          match item {
            InboundItem::HeaderField(item) => {
              let field = item.field();
              fields.push((field.name().to_vec(), field.value().to_vec()));
            }
            InboundItem::HeadersComplete(item) => {
              heads.push((item.stream_id(), core::mem::take(&mut fields)));
            }
            InboundItem::Data(item) => {
              *body.entry(item.stream_id()).or_default() += item.payload().len();
            }
            InboundItem::HeadersRejected(_) | InboundItem::HeadersTooLarge(_) => {
              panic!("nothing is wrong with these heads")
            }
            _ => {}
          }
        })
      }?;
      at += taken;
      let events = self.take_events();
      assert!(at == input.len() || events > 0, "it stops for events alone");
    }
    Ok(())
  }

  /// All that a refused call may not have changed.
  fn look(&self) -> String {
    let streams: Vec<_> = (1..64)
      .step_by(2)
      .map(|id| self.conn.stream(sid(id)))
      .collect();
    format!(
      "{:?} {streams:?} {:?}",
      self.conn,
      self.conn.local_settings()
    )
  }

  /// Makes a call that sends, and once more if there was no memory for it. `None`
  /// says that there is none at all, or that a refusal has ended the stream or the
  /// connection before.
  fn send<T>(&mut self, mut call: impl FnMut(&mut Conn<'h, Ro>) -> Result<T, Error>) -> Option<T> {
    for _ in 0..2 {
      let before = self.look();
      match inside(|| call(&mut self.conn)) {
        Ok(value) => return Some(value),
        Err(Error::NoMemory) => {
          assert!(self.heap.refusals.get() > 0);
          assert_eq!(self.look(), before, "a refused call has changed something");
        }
        Err(Error::Closed | Error::GoingAway) => return None,
        Err(err) => panic!("{err:?}"),
      }
    }
    None
  }

  /// Sends one frame with `len` octets of a body.
  fn send_body(&mut self, stream: StreamId, len: usize, end_stream: bool) -> Option<usize> {
    self.drain();
    let start = self.send(|conn| conn.start_data(stream, len, end_stream))?;
    self.out.extend_from_slice(start.header());
    self.out.resize(self.out.len() + start.len(), b'~');
    Some(start.len())
  }

  fn fatal(&self) -> Option<H2Error> {
    self.conn.fatal_error()
  }
}

impl End<'_, Server> {
  /// Sends an answer and its body of `len` octets in one step.
  fn send_whole(&mut self, stream: StreamId, head: &impl Headers, len: usize) -> Option<()> {
    self.drain();
    let mut out = core::mem::take(&mut self.out);
    let sent = self.send(|conn| whole(conn, stream, head, len, &mut out));
    self.out = out;
    sent
  }
}

/// The most octets that a head can take on the wire.
fn longest(head: &impl Headers) -> usize {
  let (mut octets, mut fields) = (0, 0);
  let all = head.for_each(&mut |field| {
    octets += field.name().len() + field.value().len();
    fields += 1;
  });
  all.expect("fields");
  max_head_len(octets, fields)
}

/// Sends an answer and its body of `len` octets in one step, behind what `out` has.
fn whole(
  conn: &mut Conn<'_, Server>,
  stream: StreamId,
  head: &impl Headers,
  len: usize,
  out: &mut Vec<u8>,
) -> Result<(), Error> {
  conn.send_whole_response(stream, head, longest(head), len, |front| {
    // What the driver does with the octets is not the connection's.
    let _outside = Inside::set(false);
    out.extend_from_slice(front);
    out.resize(out.len() + len, b'~');
    true
  })
}

/// Carries what waits at `from` over to `to`, in reads of `read` octets.
fn carry<Ro: Role, Peer: Role>(from: &mut End<'_, Ro>, to: &mut End<'_, Peer>, read: usize) {
  from.drain();
  for input in core::mem::take(&mut from.out).chunks(read) {
    if to.fatal().is_some() || !to.conn.is_started() {
      return;
    }
    if let Err(err) = to.feed(input) {
      assert_eq!(err, Error::Protocol(to.fatal().expect("an error is fatal")));
      to.take_events();
      return;
    }
  }
}

/// Both ends behind their handshake, with nothing in memory that they do not keep.
fn pair<'h>(
  client: &'h Heap,
  server: &'h Heap,
  limits: Limits,
) -> (End<'h, Client>, End<'h, Server>) {
  let mut client = End::new(Limits::for_client(), client);
  let mut server = End::new(limits, server);
  handshake(&mut client, &mut server, usize::MAX);
  client.events.clear();
  server.events.clear();
  (client, server)
}

fn handshake(client: &mut End<'_, Client>, server: &mut End<'_, Server>, read: usize) {
  client.send(|conn| conn.start());
  server.send(|conn| conn.start());
  for _ in 0..2 {
    carry(client, server, read);
    carry(server, client, read);
  }
}

const REQUESTS: usize = 6;

/// Six requests with bodies and answers, two of these in one step, a head of several
/// frames, pings, priorities, a reset, new settings on both sides, and a shutdown.
/// Whatever refusals do to it, nobody panics, and each head arrives as it was sent.
fn exchange(client: &mut End<'_, Client>, server: &mut End<'_, Server>, read: usize) {
  let long = "~".repeat(if cfg!(miri) { 2_000 } else { 20_000 });
  let numbers: Vec<String> = (0..REQUESTS).map(|i| format!("number {i}")).collect();
  let mut asked: BTreeMap<StreamId, Fields> = BTreeMap::new();
  let mut answered: BTreeMap<StreamId, Fields> = BTreeMap::new();
  // The answers that have gone out to their end, and how many heads each has.
  let mut ended = Vec::new();

  handshake(client, server, read);
  if !client.conn.is_started() || !server.conn.is_started() {
    return;
  }
  for (i, number) in numbers.iter().enumerate() {
    let mut head = vec![
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "memory.example"),
      (":path", "/upload"),
      ("x-number", number.as_str()),
      ("x-shared", "the same in every request"),
    ];
    if i == 2 {
      head.push(("x-long", long.as_str()));
    }
    client.send(|conn| conn.send_ping(*b"ARE YOU?"));
    let idle = sid(41 + 2 * i as u32);
    client.send(|conn| conn.send_priority_update(idle, Priority::default()));
    let stream = client.send(|conn| conn.send_request(&head.as_slice(), false));
    if let Some(stream) = stream {
      asked.insert(stream, owned(&head.as_slice()));
      let _ = inside(|| client.conn.attach(stream, i as u32));
      client.send_body(stream, 100, false);
      if i == 3 {
        client.send(|conn| conn.reset_stream(stream, H2Error::Cancel));
      } else {
        client.send_body(stream, 100, true);
      }
    }
    carry(client, server, read);

    if i == 4 {
      let update = SettingsUpdate::new().with_header_table_size(100);
      server.send(|conn| conn.update_settings(update));
      client.send(|conn| conn.update_settings(update));
    }
    if let Some(stream) = stream
      && server.conn.stream(stream).is_some()
    {
      let _ = inside(|| server.conn.release_data(stream, 200));
      let head = [
        (":status", "200"),
        ("x-number", number.as_str()),
        ("server", "memory"),
      ];
      if matches!(i, 1 | 5) {
        if server.send_whole(stream, &head, 300).is_some() {
          answered.insert(stream, owned(&head));
          ended.push((stream, 1));
        }
      } else if server
        .send(|conn| conn.send_response(stream, &head, false))
        .is_some()
      {
        answered.insert(stream, owned(&head));
        server.send_body(stream, 300, false);
        let end = server.send(|conn| conn.send_trailers(stream, &[("x-end", "1")]));
        if end.is_some() && i != 3 {
          ended.push((stream, 2));
        }
      }
    }
    carry(server, client, read);
    if let Some(stream) = stream {
      let _ = inside(|| client.conn.release_data(stream, 300));
    }
  }

  for (stream, fields) in &server.heads {
    assert_eq!(asked.get(stream), Some(fields), "request {stream}");
  }
  let trailers = owned(&[("x-end", "1")]);
  for (stream, fields) in &client.heads {
    assert!(
      answered.get(stream) == Some(fields) || *fields == trailers,
      "answer {stream}: {fields:?}"
    );
  }
  if client.fatal().is_none() && server.fatal().is_none() {
    for (stream, heads) in ended {
      let arrived = client.heads.iter().filter(|(id, _)| *id == stream);
      assert_eq!(arrived.count(), heads, "answer {stream}");
      assert_eq!(client.body.get(&stream), Some(&300));
      assert_eq!(server.body.get(&stream), Some(&200));
    }
  }

  server.send(|conn| conn.begin_graceful_shutdown(*b"GOODBYE!"));
  carry(server, client, read);
  carry(client, server, read);
  client.send(|conn| conn.go_away(H2Error::NoError, &[b'?'; 300]));
  carry(client, server, read);
  carry(server, client, read);
}

/// Runs the exchange with one end that is refused, and says whether it lives on.
fn refused_exchange(client: &Heap, server: &Heap, read: usize) -> (Option<H2Error>, usize) {
  let is_client = client.refused_to.get() > 0;
  let asked = ASKED_INSIDE.get();
  let result = {
    let mut client = End::new(Limits::for_client(), client);
    let mut server = End::new(Limits::for_server(), server);
    exchange(&mut client, &mut server, read);
    let (refused, other, seen, answered) = if is_client {
      (
        client.fatal(),
        server.fatal(),
        &server.events,
        client.heads.len(),
      )
    } else {
      (
        server.fatal(),
        client.fatal(),
        &client.events,
        client.heads.len(),
      )
    };
    // Who has its memory sees a peer that keeps to the protocol.
    assert_eq!(other, None);
    if let Some(code) = refused {
      assert!(
        matches!(code, H2Error::InternalError | H2Error::CompressionError),
        "{code:?}"
      );
      for event in seen {
        if let Event::GoAway(event) = event
          && event.error_code() != H2Error::NoError
        {
          assert_eq!(event.error_code(), code);
        }
      }
    }
    (refused, answered)
  };
  for heap in [client, server] {
    assert_eq!(heap.out(), (0, 0), "something was not given back");
  }
  assert_eq!(ASKED_INSIDE.get(), asked, "memory from the global heap");
  result
}

#[test]
fn any_call_of_the_allocator_may_be_refused() {
  let reads: &[usize] = if cfg!(miri) {
    &[700]
  } else {
    &[usize::MAX, 700]
  };
  let step = if cfg!(miri) { 13 } else { 1 };
  for &read in reads {
    let (client, server) = (Heap::default(), Heap::default());
    let (fatal, answered) = refused_exchange(&client, &server, read);
    assert_eq!(fatal, None);
    // Each has its head and its trailers, but for the one that was reset and the two that
    // went out in one step.
    assert_eq!(answered, 2 * (REQUESTS - 1) - 2);

    for (is_client, calls) in [(true, client.calls.get()), (false, server.calls.get())] {
      assert!(calls > 10);
      let mut lived = 0;
      for from in (0..calls).step_by(step) {
        // Once, and from then on.
        for refused in [1, usize::MAX] {
          let heap = Heap::refusing(from, refused);
          let other = Heap::default();
          let (fatal, _) = if is_client {
            refused_exchange(&heap, &other, read)
          } else {
            refused_exchange(&other, &heap, read)
          };
          assert!(heap.refusals.get() > 0, "call {from}");
          lived += usize::from(refused == 1 && fatal.is_none());
        }
      }
      assert!(lived > 0);
    }
  }
}

/// Sends `len` octets of a body on `stream`, and gives them back as they arrive.
fn transfer<Ro: Role, Peer: Role>(
  from: &mut End<'_, Ro>,
  to: &mut End<'_, Peer>,
  stream: StreamId,
  len: usize,
) {
  let mut left = len;
  while left > 0 {
    from.drain();
    let frame = left.min(16_384);
    match inside(|| from.conn.start_data(stream, frame, frame == left)) {
      Ok(start) => {
        from.out.extend_from_slice(start.header());
        from.out.resize(from.out.len() + start.len(), b'~');
        left -= start.len();
      }
      Err(Error::FlowControlBlocked) => {}
      Err(err) => panic!("{err:?}"),
    }
    carry(from, to, 10_000);
    let arrived = to.body.remove(&stream).unwrap_or(0);
    if arrived > 0 {
      let released = inside(|| to.conn.release_data(stream, arrived as u32));
      released.expect("release");
    }
    carry(to, from, usize::MAX);
  }
}

#[test]
fn a_connection_that_has_reserved_asks_for_nothing_more() {
  let len = if cfg!(miri) { 40_000 } else { 1 << 20 };
  let heaps = (Heap::default(), Heap::default());
  // The count of the global heap sees what a call asks for, or it says nothing.
  let before = ASKED_INSIDE.get();
  inside(|| drop(std::hint::black_box(vec![0u8; 1])));
  let asked = ASKED_INSIDE.get();
  assert_eq!(asked, before + 1);
  {
    let limits = (Limits::for_client(), Limits::for_server());
    let client = inside(|| Conn::<Client>::with_reserved(limits.0, &heaps.0)).expect("memory");
    let server = inside(|| Conn::<Server>::with_reserved(limits.1, &heaps.1)).expect("memory");
    let most = limits.0.max_memory::<Client>();
    assert_eq!(heaps.0.out(), (most.octets(), most.pieces()));
    let most = limits.1.max_memory::<Server>();
    assert_eq!(heaps.1.out(), (most.octets(), most.pieces()));
    let before = (heaps.0.traffic(), heaps.1.traffic());
    heaps.0.refuse();
    heaps.1.refuse();

    let mut client = End::around(client, &heaps.0);
    let mut server = End::around(server, &heaps.1);
    handshake(&mut client, &mut server, usize::MAX);
    let head = request("POST", &[]);
    let stream = inside(|| client.conn.send_request(&head.as_slice(), false));
    let stream = stream.expect("request");
    transfer(&mut client, &mut server, stream, len);
    let answer = inside(|| {
      server
        .conn
        .send_response(stream, &[(":status", "200")], false)
    });
    answer.expect("answer");
    transfer(&mut server, &mut client, stream, len);
    assert!(client.conn.stream(stream).is_none());

    // The exchange starts anew, on fresh connections.
    drop((client, server));
    assert_eq!((heaps.0.out(), heaps.1.out()), ((0, 0), (0, 0)));
    heaps.0.allow();
    heaps.1.allow();
    let client = inside(|| Conn::<Client>::with_reserved(limits.0, &heaps.0)).expect("memory");
    let server = inside(|| Conn::<Server>::with_reserved(limits.1, &heaps.1)).expect("memory");
    let after = (heaps.0.traffic(), heaps.1.traffic());
    assert_eq!(after.0.0, 2 * before.0.0, "calls of the client");
    assert_eq!(after.1.0, 2 * before.1.0, "calls of the server");
    assert_eq!((after.0.1, after.1.1), (before.0.0, before.1.0));
    heaps.0.refuse();
    heaps.1.refuse();
    let mut client = End::around(client, &heaps.0);
    let mut server = End::around(server, &heaps.1);
    exchange(&mut client, &mut server, 700);
    assert_eq!((client.fatal(), server.fatal()), (None, None));
    assert_eq!((heaps.0.traffic(), heaps.1.traffic()), after);
  }
  assert_eq!((heaps.0.refusals.get(), heaps.1.refusals.get()), (0, 0));
  assert_eq!((heaps.0.out(), heaps.1.out()), ((0, 0), (0, 0)));
  assert_eq!(ASKED_INSIDE.get(), asked, "memory from the global heap");
}

/// Small limits, or the tests would take megabytes.
fn some_limits() -> impl Strategy<Value = Limits> {
  let tables = (0u32..=9_000, 0u32..=9_000, 0u32..=9_000);
  let streams = (0u32..=40, 0u32..=40, 0usize..=60, 0usize..=20);
  let queue = (0usize..=3_000, 0usize..=20, 0u32..=30);
  (tables, streams, queue).prop_map(|(tables, streams, queue)| {
    Limits::for_server()
      .with_header_table_size(tables.0)
      .with_encoder_table_size(tables.1)
      .with_max_header_list_size(tables.2)
      .with_max_concurrent_streams(streams.0)
      .with_max_local_streams(streams.1)
      .with_max_events(streams.2)
      .with_max_pending_pings(streams.3)
      .with_max_outbound_octets(queue.0)
      .with_max_outbound_frames(queue.1)
      .with_max_pending_control_frames(queue.2)
  })
}

fn reserves_what_it_says<Ro: Role>(limits: Limits) {
  let heap = Heap::default();
  let most = limits.max_memory::<Ro>();
  let conn = Conn::<Ro>::with_reserved(limits, &heap).expect("memory");
  assert_eq!(heap.out(), (most.octets(), most.pieces()));
  assert_eq!(heap.traffic(), (most.pieces(), 0));
  drop(conn);
  assert_eq!(heap.out(), (0, 0));
  // If one piece is refused, all go back.
  for from in 0..most.pieces() {
    let heap = Heap::refusing(from, 1);
    let refused = Conn::<Ro>::with_reserved(limits, &heap).map(|_| ());
    assert_eq!(refused, Err(NoMemory));
    assert_eq!(heap.out(), (0, 0));
  }
}

#[derive(Debug, Clone)]
enum Step {
  Request {
    octets: usize,
    ends: bool,
  },
  Answer {
    which: usize,
    octets: usize,
    ends: bool,
  },
  /// An answer in one step, with so much in its head and as much behind it.
  Whole {
    which: usize,
    octets: usize,
  },
  Reset {
    by_client: bool,
    which: usize,
  },
  Ping {
    by_client: bool,
  },
  Priority(u32),
  Credit {
    by_client: bool,
    which: usize,
  },
  /// Carries so much of what waits, and takes the events or lets them wait.
  Carry {
    to_server: bool,
    part: usize,
    takes_events: bool,
  },
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
  let max_octets = if cfg!(miri) { 256 } else { 1_500 };
  let max_steps = if cfg!(miri) { 24 } else { 120 };
  let step = prop_oneof![
    4 => (0usize..=max_octets, any::<bool>()).prop_map(|(octets, ends)| Step::Request { octets, ends }),
    3 => (0usize..=40, 0usize..=max_octets, any::<bool>())
      .prop_map(|(which, octets, ends)| Step::Answer { which, octets, ends }),
    1 => (0usize..=40, 0usize..=max_octets)
      .prop_map(|(which, octets)| Step::Whole { which, octets }),
    1 => (any::<bool>(), 0usize..=40).prop_map(|(by_client, which)| Step::Reset { by_client, which }),
    3 => any::<bool>().prop_map(|by_client| Step::Ping { by_client }),
    1 => (0u32..=60).prop_map(Step::Priority),
    1 => (any::<bool>(), 0usize..=40).prop_map(|(by_client, which)| Step::Credit { by_client, which }),
    6 => (any::<bool>(), 0usize..=8, any::<bool>())
      .prop_map(|(to_server, part, takes_events)| Step::Carry { to_server, part, takes_events }),
  ];
  prop::collection::vec(step, 1..=max_steps)
}

/// Feeds up to `part` eighths of what waits at `from`. What the peer does not take
/// goes back.
fn carry_part<Ro: Role, Peer: Role>(
  from: &mut End<'_, Ro>,
  to: &mut End<'_, Peer>,
  part: usize,
  takes_events: bool,
) {
  from.drain();
  if takes_events {
    to.take_events();
  }
  let len = from.out.len() * part / 8;
  match to.conn.handle_bytes(&from.out[..len], |_| {}) {
    Ok(taken) => {
      from.out.drain(..taken);
    }
    // A peer that breaks a limit of the other loses the connection.
    Err(_) => from.out.clear(),
  }
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 1 } else { 64 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn a_connection_reserves_what_its_limits_say(limits in some_limits()) {
    reserves_what_it_says::<Client>(limits);
    reserves_what_it_says::<Server>(limits);
  }

  // A connection that grows holds no more than one that has reserved, whatever
  // waits in it at once.
  #[test]
  fn a_connection_never_passes_its_most(
    limits in (some_limits(), some_limits()),
    steps in steps(),
  ) {
    let heaps = (Heap::default(), Heap::default());
    let most = (limits.0.max_memory::<Client>(), limits.1.max_memory::<Server>());
    let mut client = End::<Client>::new(limits.0.with_enable_push(false), &heaps.0);
    let mut server = End::<Server>::new(limits.1, &heaps.1);
    client.conn.start().expect("start");
    server.conn.start().expect("start");
    let text = "abcdefgh".repeat(1_500 / 8 + 1);
    let mut streams = Vec::new();
    for step in steps {
      let nth = |which: usize| streams.get(which % streams.len().max(1)).copied().unwrap_or(sid(1));
      // Every answer is right here, but for a panic.
      match step {
        Step::Request { octets, ends } => {
          let head = request("GET", &[("x-text", &text[..octets])]);
          if let Ok(stream) = client.conn.send_request(&head.as_slice(), ends) {
            streams.push(stream);
          }
        }
        Step::Answer { which, octets, ends } => {
          let head = [(":status", "200"), ("x-text", &text[..octets])];
          let _ = server.conn.send_response(nth(which), &head, ends);
        }
        Step::Whole { which, octets } => {
          server.drain();
          let head = [(":status", "200"), ("x-text", &text[..octets])];
          let _ = whole(&mut server.conn, nth(which), &head, octets, &mut server.out);
        }
        Step::Reset { by_client: true, which } => {
          let _ = client.conn.reset_stream(nth(which), H2Error::Cancel);
        }
        Step::Reset { by_client: false, which } => {
          let _ = server.conn.reset_stream(nth(which), H2Error::Cancel);
        }
        Step::Ping { by_client: true } => {
          let _ = client.conn.send_ping(*b"ARE YOU?");
        }
        Step::Ping { by_client: false } => {
          let _ = server.conn.send_ping(*b"ARE YOU?");
        }
        Step::Priority(n) => {
          let _ = client.conn.send_priority_update(sid(2 * n + 1), Priority::default());
        }
        Step::Credit { by_client: true, which } => {
          let _ = client.conn.grant_stream_window(nth(which), 1);
        }
        Step::Credit { by_client: false, which } => {
          let _ = server.conn.grant_stream_window(nth(which), 1);
        }
        Step::Carry { to_server: true, part, takes_events } => {
          carry_part(&mut client, &mut server, part, takes_events);
        }
        Step::Carry { to_server: false, part, takes_events } => {
          carry_part(&mut server, &mut client, part, takes_events);
        }
      }
      for (heap, most) in [(&heaps.0, &most.0), (&heaps.1, &most.1)] {
        let (octets, pieces) = heap.out();
        prop_assert!(octets <= most.octets(), "{} of {}", octets, most.octets());
        prop_assert!(pieces <= most.pieces(), "{} of {}", pieces, most.pieces());
      }
    }
  }
}

#[test]
fn a_number_that_does_not_fit_is_refused() {
  let limits = Limits::for_server()
    .with_max_outbound_octets(usize::MAX)
    .with_max_events(usize::MAX);
  assert_eq!(limits.max_memory::<Server>().octets(), usize::MAX);
  let heap = Heap::default();
  let refused = Conn::<Server>::with_reserved(limits, &heap).map(|_| ());
  assert_eq!(refused, Err(NoMemory));
  assert_eq!(heap.out(), (0, 0));
  // One that grows takes what it needs, and no more.
  let mut conn = Conn::<Server>::new_in(limits, &heap);
  conn.start().expect("start");
  assert!(heap.out().0 < 10_000);
}

fn code<T: core::fmt::Debug>(answer: Result<T, Error>) -> H2Error {
  match answer {
    Err(Error::Protocol(code)) => code,
    other => panic!("{other:?}"),
  }
}

#[test]
fn a_request_without_a_slot_is_refused_and_the_tables_stay_in_step() {
  let heaps = (Heap::default(), Heap::default());
  let (mut client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  // As many streams as the first slots, and two entries in the table.
  for _ in 0..8 {
    let head = request("GET", &[("x-a", "1")]);
    let stream = client.conn.send_request(&head.as_slice(), true);
    stream.expect("request");
  }
  carry(&mut client, &mut server, usize::MAX);
  assert_eq!(server.heads.len(), 8);

  heaps.1.refuse();
  let head = request("GET", &[("x-b", "2")]);
  let refused = client
    .conn
    .send_request(&head.as_slice(), true)
    .expect("request");
  carry(&mut client, &mut server, usize::MAX);
  assert_eq!(server.fatal(), None);
  assert!(heaps.1.refusals.get() > 0);
  assert_eq!(server.heads.len(), 8);
  let is_refused = |event: &Event| {
    matches!(event, Event::StreamError(event)
      if event.stream_id() == refused && event.error_code() == H2Error::RefusedStream)
  };
  assert!(server.events.iter().any(is_refused), "{:?}", server.events);
  carry(&mut server, &mut client, usize::MAX);
  let is_reset = |event: &Event| {
    matches!(event, Event::RstStream(event)
      if event.stream_id() == refused && event.error_code() == H2Error::RefusedStream)
  };
  assert!(client.events.iter().any(is_reset), "{:?}", client.events);

  // The client names the field of the refused request by its index.
  heaps.1.allow();
  let next = client
    .conn
    .send_request(&head.as_slice(), true)
    .expect("request");
  carry(&mut client, &mut server, usize::MAX);
  assert_eq!(server.heads.last(), Some(&(next, owned(&head.as_slice()))));
}

#[test]
fn a_block_that_cannot_be_decoded_ends_the_connection() {
  // The table of the decoder, the buffer of a block in two frames, and the buffer
  // of a frame in two reads.
  let mut in_two_frames = vec![0; 64];
  let n = encode_headers(sid(1), &[0x82], true, false, None, &mut in_two_frames);
  in_two_frames.truncate(n.expect("HEADERS"));
  let mut whole = vec![0; 64];
  let n = encode_headers(sid(1), &[0x82, 0x87, 0x84], true, true, None, &mut whole);
  whole.truncate(n.expect("HEADERS"));
  let in_two_reads = whole[..10].to_vec();

  for wire in [None, Some(in_two_frames), Some(in_two_reads)] {
    let heaps = (Heap::default(), Heap::default());
    let (mut client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
    let wire = wire.unwrap_or_else(|| {
      // The slots are there, and the table has never been used.
      let head = request("GET", &[]);
      let warm = client.conn.send_request(&head.as_slice(), true);
      warm.expect("request");
      carry(&mut client, &mut server, usize::MAX);
      let head = request("GET", &[("x-a", "1")]);
      client
        .conn
        .send_request(&head.as_slice(), true)
        .expect("request");
      client.drain();
      core::mem::take(&mut client.out)
    });
    heaps.1.refuse();
    let answer = server.conn.handle_bytes(&wire, |_| {});
    assert_eq!(code(answer), H2Error::CompressionError);
    carry(&mut server, &mut client, usize::MAX);
    let goaway = client.events.iter().find_map(|event| match event {
      Event::GoAway(event) => Some(event.error_code()),
      _ => None,
    });
    assert_eq!(goaway, Some(H2Error::CompressionError));
  }
}

#[test]
fn what_else_the_peer_needs_ends_the_connection_as_our_fault() {
  let mut ping = [0; 17];
  encode_ping(b"ANSWERME", false, &mut ping).expect("PING");

  // A frame in two reads that is no header block.
  let heaps = (Heap::default(), Heap::default());
  let (_client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  heaps.1.refuse();
  let answer = server.conn.handle_bytes(&ping[..10], |_| {});
  assert_eq!(code(answer), H2Error::InternalError);

  // A reply. The first ones find a place that is there.
  let heaps = (Heap::default(), Heap::default());
  let (_client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  heaps.1.refuse();
  let answer = (0..100).find_map(|_| {
    server.take_events();
    server.conn.handle_bytes(&ping, |_| {}).err()
  });
  assert_eq!(answer, Some(Error::Protocol(H2Error::InternalError)));

  // An event, when none waits that could make place for it.
  let heaps = (Heap::default(), Heap::default());
  let mut client = End::<Client>::new(Limits::for_client(), &heaps.0);
  let mut server = End::<Server>::new(Limits::for_server(), &heaps.1);
  client.conn.start().expect("start");
  server.conn.start().expect("start");
  heaps.1.refuse();
  client.drain();
  let answer = server.conn.handle_bytes(&client.out, |_| {});
  assert_eq!(code(answer), H2Error::InternalError);
}

#[test]
fn a_frame_waits_for_the_places_that_are_there() {
  let heaps = (Heap::default(), Heap::default());
  let (_client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  let mut credit = [0; 13];
  encode_window_update(StreamId::ZERO, 1, &mut credit).expect("WINDOW_UPDATE");
  heaps.1.refuse();
  let taken = (0..100)
    .take_while(|_| server.conn.handle_bytes(&credit, |_| {}) == Ok(credit.len()))
    .count();
  assert!((1..100).contains(&taken), "{taken}");
  assert_eq!(server.conn.handle_bytes(&credit, |_| {}), Ok(0));
  assert!(server.conn.poll_event().is_some());
  assert_eq!(server.conn.handle_bytes(&credit, |_| {}), Ok(credit.len()));
}

#[test]
fn a_frame_that_has_hardly_begun_takes_little_memory() {
  let heaps = (Heap::default(), Heap::default());
  let limits = Limits::for_server().with_max_frame_size(16_777_215);
  let (_client, mut server) = pair(&heaps.0, &heaps.1, limits.expect("frame size"));
  // The header of the largest frame there is, of a type that nobody knows, and one
  // octet of its payload.
  let begun = [0xff, 0xff, 0xff, 0xfe, 0, 0, 0, 0, 0, 0x42];
  let before = heaps.1.out().0;
  assert_eq!(server.conn.handle_bytes(&begun, |_| {}), Ok(begun.len()));
  // One piece for one octet, which the count rounds up to 16.
  assert_eq!(heaps.1.out().0 - before, 16);
}

#[test]
fn an_encoder_without_memory_sends_without_indexing() {
  let heaps = (Heap::default(), Heap::default());
  let (mut client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  let head = request("GET", &[]);
  let warm = client.conn.send_request(&head.as_slice(), true);
  warm.expect("request");
  carry(&mut client, &mut server, usize::MAX);
  heaps.0.refuse();
  let head = request("GET", &[("x-a", "1")]);
  for _ in 0..3 {
    let stream = client
      .conn
      .send_request(&head.as_slice(), true)
      .expect("request");
    carry(&mut client, &mut server, usize::MAX);
    assert_eq!(
      server.heads.last(),
      Some(&(stream, owned(&head.as_slice())))
    );
  }
  assert!(heaps.0.refusals.get() > 0);
  heaps.0.allow();
  for _ in 0..3 {
    let stream = client
      .conn
      .send_request(&head.as_slice(), true)
      .expect("request");
    carry(&mut client, &mut server, usize::MAX);
    assert_eq!(
      server.heads.last(),
      Some(&(stream, owned(&head.as_slice())))
    );
  }
}

#[test]
fn a_call_without_memory_changes_nothing() {
  let heap = Heap::default();
  heap.refuse();
  let mut conn = Conn::<Client>::new_in(Limits::for_client(), &heap);
  assert_eq!(conn.start(), Err(Error::NoMemory));
  assert!(!conn.is_started());
  assert!(conn.poll_transmit().is_none());
  heap.allow();
  conn.start().expect("start");

  let heaps = (Heap::default(), Heap::default());
  let (mut client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  let priority =
    |conn: &mut Conn<'_, Client>| conn.send_priority_update(sid(9), Priority::default());
  let get = request("GET", &[]);
  heaps.0.refuse();
  let before = client.look();
  assert_eq!(client.conn.send_ping(*b"ARE YOU?"), Err(Error::NoMemory));
  assert_eq!(priority(&mut client.conn), Err(Error::NoMemory));
  assert_eq!(
    client.conn.send_request(&get.as_slice(), true),
    Err(Error::NoMemory)
  );
  assert_eq!(client.look(), before);
  assert!(client.conn.poll_transmit().is_none());

  heaps.0.allow();
  client.conn.send_ping(*b"ARE YOU?").expect("ping");
  priority(&mut client.conn).expect("priority");
  assert_eq!(client.conn.send_request(&get.as_slice(), true), Ok(sid(1)));
  carry(&mut client, &mut server, usize::MAX);
  assert_eq!(server.events.len(), 2);
  assert_eq!(server.heads, [(sid(1), owned(&get.as_slice()))]);
}

/// Refuses in turn each call of the allocator that an answer in one step makes.
#[test]
fn a_whole_answer_without_memory_changes_nothing() {
  for len in (0..=600).step_by(if cfg!(miri) { 120 } else { 1 }) {
    let text = "~".repeat(len);
    let head = [(":status", "200"), ("x-text", text.as_str())];
    let answer = |heap: &Heap| {
      let other = Heap::default();
      let (mut client, mut server) = pair(&other, heap, Limits::for_server());
      let get = request("GET", &[]);
      let stream = client.conn.send_request(&get.as_slice(), true);
      let stream = stream.expect("request");
      carry(&mut client, &mut server, usize::MAX);
      let before = heap.calls.get();
      let sent = server.send_whole(stream, &head, 5);
      sent.expect("the second call has its memory");
      let after = heap.calls.get();
      carry(&mut server, &mut client, usize::MAX);
      assert_eq!(client.heads, [(stream, owned(&head))]);
      assert_eq!(client.body.get(&stream), Some(&5));
      before..after
    };
    for call in answer(&Heap::default()) {
      let heap = Heap::refusing(call, 1);
      answer(&heap);
      assert_eq!(heap.refusals.get(), 1);
    }
  }
}

/// The head fits into the queue because the encoder's table has a long field of it, and another
/// field of the same head pushes that one out. So nothing may be encoded in vain: a second time the
/// head would be too long. Whichever call of the allocator is refused, the two calls send it.
#[test]
fn a_whole_answer_without_memory_can_still_be_sent() {
  const MOST: usize = 8_192;
  let limits = Limits::for_server().with_max_outbound_octets(MOST);
  let (old, new) = ("~".repeat(2_500), "~".repeat(1_600));
  // Returns the calls of the allocator in the one step, how long the head's frames are, and whether
  // the answer went out in that step.
  let answer = |heap: &Heap, len: usize| {
    let rest = "~".repeat(len);
    let head = [
      (":status", "200"),
      ("x-old", old.as_str()),
      ("x-new", new.as_str()),
      ("x-rest", rest.as_str()),
    ];
    let other = Heap::default();
    let (mut client, mut server) = pair(&other, heap, limits);
    let get = request("GET", &[]);
    let streams = [(); 2].map(|()| {
      let stream = client.conn.send_request(&get.as_slice(), true);
      stream.expect("request")
    });
    carry(&mut client, &mut server, usize::MAX);
    let first = server.conn.send_response(streams[0], &&head[..2], true);
    first.expect("the first answer");
    carry(&mut server, &mut client, usize::MAX);

    let before = heap.calls.get();
    let sent = whole(&mut server.conn, streams[1], &head, 5, &mut server.out);
    let calls = before..heap.calls.get();
    heap.allow();
    if sent.is_err() {
      let sent = server.conn.send_response(streams[1], &head, false);
      assert_eq!(sent, Ok(()), "the head of {len} octets after a refusal");
      server.send_body(streams[1], 5, true).expect("body");
    }
    let octets = server.out.len() - FRAME_HEADER_LEN - 5;
    carry(&mut server, &mut client, usize::MAX);
    assert_eq!(client.heads.last(), Some(&(streams[1], owned(&head))));
    assert_eq!(client.body.get(&streams[1]), Some(&5));
    (calls, octets, sent.is_ok())
  };

  let (_, octets, _) = answer(&Heap::default(), 6_000);
  let longest = 6_000 + MOST - octets;
  // Behind most of these heads the header of the `DATA` frame passes the bound of the queue.
  for below in (0..=12).step_by(if cfg!(miri) { 6 } else { 1 }) {
    let len = longest - below;
    let (calls, octets, _) = answer(&Heap::default(), len);
    assert_eq!(octets, MOST - below);
    assert!(!calls.is_empty(), "a head of this length needs memory");
    for call in calls.clone() {
      for refused in [1, usize::MAX] {
        let heap = Heap::refusing(call, refused);
        let (_, after, at_once) = answer(&heap, len);
        assert_eq!(after, octets, "call {call}");
        // The queue asks first. Behind it comes the encoder's table, which can do without.
        assert!(at_once || call == calls.start, "call {call} of {calls:?}");
        assert!(heap.refusals.get() > 0);
      }
    }
  }
}

#[test]
fn credit_waits_for_memory() {
  let heaps = (Heap::default(), Heap::default());
  let (mut client, mut server) = pair(&heaps.0, &heaps.1, Limits::for_server());
  let head = request("POST", &[]);
  let stream = client.conn.send_request(&head.as_slice(), false);
  let stream = stream.expect("request");
  for _ in 0..3 {
    client.send_body(stream, 13_000, false).expect("body");
  }
  carry(&mut client, &mut server, usize::MAX);
  assert_eq!(server.body.get(&stream), Some(&39_000));
  // A queue that was large gives its memory back.
  let long = "~".repeat(6_000);
  let head = [(":status", "200"), ("x-long", long.as_str())];
  let answer = server.conn.send_response(stream, &head, false);
  answer.expect("answer");
  server.drain();
  server.out.clear();

  heaps.1.refuse();
  server.conn.release_data(stream, 39_000).expect("release");
  assert_eq!(server.conn.conn_recv_window_pending_update(), 39_000);
  assert!(server.conn.poll_transmit().is_none());
  heaps.1.allow();
  let frames = server.conn.poll_transmit().expect("credit");
  assert_eq!(frames.len(), 2 * 13);
  assert_eq!(server.conn.conn_recv_window_pending_update(), 0);
}
