//! One loop and three programs. Each program is written twice: as plain functions that
//! the loop calls, and as a future in a slot that is taken at the start. Neither may
//! allocate once it runs.
//!
//! ```text
//! shape <echo|relay|quote> <bare|plain|future> <messages>
//! shape sizes
//! ```
//!
//! The wire is a queue in memory: whoever gets a message answers with the next one. So
//! nothing here says what a message costs, only by how much the ways of writing a
//! program differ.

use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::{Cell, RefCell},
  collections::VecDeque,
  env,
  future::{Future, poll_fn},
  hint::black_box,
  mem::{size_of, take},
  pin::{Pin, pin},
  rc::Rc,
  sync::atomic::{AtomicU64, Ordering},
  task::{Context, Poll, Waker},
};

const CONNECTIONS: usize = 1024;
const SLOT: usize = 2048;
const MESSAGE: usize = 64;
const QUEUE: usize = 4;

type Id = usize;

// ------------------------------------------------------------------ allocations

struct Counting;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

// SAFETY: it hands everything on to the system's allocator.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    // SAFETY: the caller's.
    unsafe { System.alloc(layout) }
  }
  unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
    // SAFETY: the caller's.
    unsafe { System.dealloc(at, layout) }
  }
}

#[global_allocator]
static COUNTING: Counting = Counting;

// ------------------------------------------------------------------ buffers and the wire

struct Pool(RefCell<Vec<Box<[u8]>>>);

impl Pool {
  fn new(slots: usize) -> Rc<Self> {
    let slots = (0..slots).map(|_| vec![0; SLOT].into_boxed_slice());
    Rc::new(Self(RefCell::new(slots.collect())))
  }

  fn take(self: &Rc<Self>, len: usize) -> Buf {
    let bytes = self.0.borrow_mut().pop().expect("a free slot");
    Buf {
      bytes,
      len,
      pool: Rc::clone(self),
    }
  }
}

/// Bytes in a slot, which goes back when this is dropped.
struct Buf {
  bytes: Box<[u8]>,
  len: usize,
  pool: Rc<Pool>,
}

impl Buf {
  fn data(&self) -> &[u8] {
    &self.bytes[..self.len]
  }
}

impl Drop for Buf {
  fn drop(&mut self) {
    let bytes = take(&mut self.bytes);
    self.pool.0.borrow_mut().push(bytes);
  }
}

enum Event {
  Received(Id, Buf),
  Sent(Id),
}

struct Wire {
  pool: Rc<Pool>,
  ready: VecDeque<Event>,
  left: u64,
}

impl Wire {
  fn new(pool: &Rc<Pool>, messages: u64) -> Self {
    let mut wire = Self {
      pool: Rc::clone(pool),
      ready: VecDeque::with_capacity(8 * CONNECTIONS),
      left: messages,
    };
    for id in 0..CONNECTIONS {
      wire.speak(id);
    }
    wire
  }

  #[inline(never)]
  fn send(&mut self, id: Id, buf: Buf) {
    black_box(buf.data()[0]);
    drop(buf);
    self.ready.push_back(Event::Sent(id));
    self.speak(id);
  }

  #[inline(never)]
  fn speak(&mut self, id: Id) {
    if self.left > 0 {
      self.left -= 1;
      let buf = self.pool.take(MESSAGE);
      self.ready.push_back(Event::Received(id, buf));
    }
  }
}

// ------------------------------------------------------------------ plain functions

enum Flow {
  Done,
  /// The program could not take the message. It stays, and is offered again when the
  /// program says so.
  Wait,
}

/// A message that the loop lends to the program. The program can also take its slot.
struct Message<'a>(&'a mut Option<Buf>);

impl Message<'_> {
  fn data(&self) -> &[u8] {
    self.0.as_ref().map(Buf::data).unwrap_or_default()
  }
}

trait App: Sized {
  /// What the program keeps for a connection.
  type Conn;
  fn message(&mut self, cx: &mut Cx, id: Id, conn: &mut Self::Conn, message: Message<'_>) -> Flow;
  /// There is room again on a connection that had none.
  fn room(&mut self, cx: &mut Cx, id: Id, conn: &mut Self::Conn);
  /// The answer to an `ask`.
  fn answer(&mut self, _cx: &mut Cx, _ticket: Id) {}
}

struct Queue {
  waiting: [Option<Buf>; QUEUE],
  first: u8,
  len: u8,
  sends: bool,
  dirty: bool,
  wants_room: bool,
}

/// What a program can do, whichever connection has called it.
struct Cx {
  pool: Rc<Pool>,
  out: Vec<Queue>,
  dirty: Vec<Id>,
  again: Vec<Id>,
  asked: VecDeque<Id>,
}

impl Cx {
  fn send(&mut self, id: Id, buf: Buf) -> Result<(), Buf> {
    let queue = &mut self.out[id];
    if usize::from(queue.len) == QUEUE {
      queue.wants_room = true;
      return Err(buf);
    }
    queue.waiting[usize::from(queue.first + queue.len) % QUEUE] = Some(buf);
    queue.len += 1;
    if !queue.dirty {
      queue.dirty = true;
      self.dirty.push(id);
    }
    Ok(())
  }

  /// Hands a message on, or leaves it where it is.
  fn pass(&mut self, id: Id, message: Message<'_>) -> Flow {
    let Some(buf) = message.0.take() else {
      return Flow::Done;
    };
    match self.send(id, buf) {
      Ok(()) => Flow::Done,
      Err(buf) => {
        *message.0 = Some(buf);
        Flow::Wait
      }
    }
  }

  /// The message that waits on this connection is offered again.
  fn resume(&mut self, id: Id) {
    self.again.push(id);
  }

  /// Asks another service, which answers later.
  fn ask(&mut self, ticket: Id) {
    self.asked.push_back(ticket);
  }
}

struct Core<A: App> {
  app: A,
  conns: Vec<A::Conn>,
  held: Vec<Option<Buf>>,
  cx: Cx,
  wire: Wire,
}

impl<A: App> Core<A> {
  fn new(app: A, pool: &Rc<Pool>, messages: u64, conn: impl Fn(Id) -> A::Conn) -> Self {
    let queue = |_| Queue {
      waiting: [const { None }; QUEUE],
      first: 0,
      len: 0,
      sends: false,
      dirty: false,
      wants_room: false,
    };
    Self {
      app,
      conns: (0..CONNECTIONS).map(conn).collect(),
      held: (0..CONNECTIONS).map(|_| None).collect(),
      cx: Cx {
        pool: Rc::clone(pool),
        out: (0..CONNECTIONS).map(queue).collect(),
        dirty: Vec::with_capacity(CONNECTIONS),
        again: Vec::with_capacity(CONNECTIONS),
        asked: VecDeque::with_capacity(8 * CONNECTIONS),
      },
      wire: Wire::new(pool, messages),
    }
  }

  fn turn(&mut self) -> bool {
    let (events, asked) = (self.wire.ready.len(), self.cx.asked.len());
    if events + asked == 0 {
      return false;
    }
    for _ in 0..events {
      match self.wire.ready.pop_front() {
        Some(Event::Received(id, buf)) => self.offer(id, buf),
        Some(Event::Sent(id)) => self.sent(id),
        None => break,
      }
    }
    for _ in 0..asked {
      if let Some(ticket) = self.cx.asked.pop_front() {
        self.app.answer(&mut self.cx, ticket);
      }
    }
    while let Some(id) = self.cx.again.pop() {
      if let Some(buf) = self.held[id].take() {
        self.offer(id, buf);
      }
    }
    self.flush();
    true
  }

  fn offer(&mut self, id: Id, buf: Buf) {
    let mut message = Some(buf);
    let conn = &mut self.conns[id];
    if let Flow::Wait = self.app.message(&mut self.cx, id, conn, Message(&mut message)) {
      self.held[id] = message;
    }
  }

  fn sent(&mut self, id: Id) {
    let queue = &mut self.cx.out[id];
    queue.sends = false;
    if queue.len > 0 && !queue.dirty {
      queue.dirty = true;
      self.cx.dirty.push(id);
    }
    if take(&mut queue.wants_room) {
      self.app.room(&mut self.cx, id, &mut self.conns[id]);
    }
  }

  fn flush(&mut self) {
    for at in 0..self.cx.dirty.len() {
      let id = self.cx.dirty[at];
      let queue = &mut self.cx.out[id];
      queue.dirty = false;
      if queue.sends || queue.len == 0 {
        continue;
      }
      let buf = queue.waiting[usize::from(queue.first)].take();
      queue.first = (queue.first + 1) % QUEUE as u8;
      queue.len -= 1;
      queue.sends = true;
      if let Some(buf) = buf {
        self.wire.send(id, buf);
      }
    }
    self.cx.dirty.clear();
  }
}

/// Sends everything back.
struct Echo;

impl App for Echo {
  type Conn = ();
  fn message(&mut self, cx: &mut Cx, id: Id, _: &mut (), message: Message<'_>) -> Flow {
    cx.pass(id, message)
  }
  fn room(&mut self, cx: &mut Cx, id: Id, _: &mut ()) {
    cx.resume(id);
  }
}

/// Hands everything on to the other side.
struct Relay;

impl App for Relay {
  type Conn = Id;
  fn message(&mut self, cx: &mut Cx, _: Id, other: &mut Id, message: Message<'_>) -> Flow {
    cx.pass(*other, message)
  }
  fn room(&mut self, cx: &mut Cx, _: Id, other: &mut Id) {
    cx.resume(*other);
  }
}

/// Answers when another service has answered.
struct Quote;

impl App for Quote {
  type Conn = ();
  fn message(&mut self, cx: &mut Cx, id: Id, _: &mut (), message: Message<'_>) -> Flow {
    black_box(message.data()[0]);
    cx.ask(id);
    Flow::Done
  }
  fn room(&mut self, _: &mut Cx, _: Id, _: &mut ()) {}
  fn answer(&mut self, cx: &mut Cx, ticket: Id) {
    let buf = cx.pool.take(MESSAGE);
    // One request at a time on a connection, so there is room.
    let _ = cx.send(ticket, buf);
  }
}

// ------------------------------------------------------------------ futures, over the same loop

/// What futures and the loop share.
struct Shared {
  pool: Rc<Pool>,
  come: Vec<Cell<Option<Buf>>>,
  go: Vec<Cell<Option<Buf>>>,
  asks: Vec<Cell<bool>>,
  answered: Vec<Cell<bool>>,
}

/// A connection in the hands of a future.
struct Conn {
  id: Id,
  shared: Rc<Shared>,
}

impl Conn {
  /// The next message. The future owns its slot from now on.
  fn next(&self) -> impl Future<Output = Buf> {
    poll_fn(move |_| match self.shared.come[self.id].take() {
      Some(buf) => Poll::Ready(buf),
      None => Poll::Pending,
    })
  }

  fn send(&self, buf: Buf) -> impl Future<Output = ()> {
    let mut buf = Some(buf);
    poll_fn(move |_| {
      let place = &self.shared.go[self.id];
      match place.take() {
        None => {
          place.set(buf.take());
          Poll::Ready(())
        }
        full => {
          place.set(full);
          Poll::Pending
        }
      }
    })
  }

  fn ask(&self) -> impl Future<Output = ()> {
    self.shared.asks[self.id].set(true);
    poll_fn(move |_| match self.shared.answered[self.id].take() {
      true => Poll::Ready(()),
      false => Poll::Pending,
    })
  }
}

/// Futures of one type, each in a slot of its own. A future is polled whenever something
/// happens to one of its connections, so nobody needs a waker.
struct Tasks<F> {
  slots: Vec<Pin<Box<Option<F>>>>,
  /// How many connections each future has. They follow each other.
  each: usize,
  shared: Rc<Shared>,
}

impl<F: Future<Output = ()>> Tasks<F> {
  fn new(pool: &Rc<Pool>, each: usize, start: impl Fn(&dyn Fn(usize) -> Conn) -> F) -> Self {
    let shared = Rc::new(Shared {
      pool: Rc::clone(pool),
      come: (0..CONNECTIONS).map(|_| Cell::new(None)).collect(),
      go: (0..CONNECTIONS).map(|_| Cell::new(None)).collect(),
      asks: (0..CONNECTIONS).map(|_| Cell::new(false)).collect(),
      answered: (0..CONNECTIONS).map(|_| Cell::new(false)).collect(),
    });
    let slots = (0..CONNECTIONS / each).map(|task| {
      let conn = |index| Conn {
        id: task * each + index,
        shared: Rc::clone(&shared),
      };
      let mut slot = Box::pin(None);
      // This is what happens when a connection comes: the slot was there before.
      slot.as_mut().set(Some(start(&conn)));
      slot
    });
    Self {
      slots: slots.collect(),
      each,
      shared,
    }
  }

  fn poll(&mut self, cx: &mut Cx, id: Id) {
    let task = id / self.each;
    let mut slot = self.slots[task].as_mut();
    if let Some(future) = slot.as_mut().as_pin_mut() {
      let mut context = Context::from_waker(Waker::noop());
      if future.poll(&mut context).is_ready() {
        slot.set(None);
      }
    }
    for id in task * self.each..(task + 1) * self.each {
      if let Some(buf) = self.shared.go[id].take()
        && let Err(buf) = cx.send(id, buf)
      {
        self.shared.go[id].set(Some(buf));
      }
      if self.shared.asks[id].take() {
        cx.ask(id);
      }
    }
  }
}

impl<F: Future<Output = ()>> App for Tasks<F> {
  type Conn = ();
  fn message(&mut self, cx: &mut Cx, id: Id, _: &mut (), message: Message<'_>) -> Flow {
    let place = &self.shared.come[id];
    match place.take() {
      None => place.set(message.0.take()),
      full => {
        place.set(full);
        return Flow::Wait;
      }
    }
    self.poll(cx, id);
    Flow::Done
  }
  fn room(&mut self, cx: &mut Cx, id: Id, _: &mut ()) {
    self.poll(cx, id);
  }
  fn answer(&mut self, cx: &mut Cx, ticket: Id) {
    self.shared.answered[ticket].set(true);
    self.poll(cx, ticket);
  }
}

async fn echo(conn: Conn) {
  loop {
    let message = conn.next().await;
    conn.send(message).await;
  }
}

/// Both directions at once: a side that has no room must not keep the other one waiting.
async fn relay(client: Conn, venue: Conn) {
  let there = async {
    loop {
      let message = client.next().await;
      venue.send(message).await;
    }
  };
  let back = async {
    loop {
      let message = venue.next().await;
      client.send(message).await;
    }
  };
  both(there, back).await
}

async fn both(one: impl Future<Output = ()>, other: impl Future<Output = ()>) {
  let (mut one, mut other) = (pin!(one), pin!(other));
  poll_fn(|cx| {
    let one = one.as_mut().poll(cx);
    let other = other.as_mut().poll(cx);
    if one.is_ready() || other.is_ready() {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  })
  .await
}

async fn quote(conn: Conn) {
  loop {
    let request = conn.next().await;
    black_box(request.data()[0]);
    drop(request);
    conn.ask().await;
    let answer = conn.shared.pool.take(MESSAGE);
    conn.send(answer).await;
  }
}

// ------------------------------------------------------------------ the floor

/// The same exchange without a table, a queue or a program.
fn bare(pool: &Rc<Pool>, messages: u64, other: impl Fn(Id) -> Id) {
  let mut wire = Wire::new(pool, messages);
  while let Some(event) = wire.ready.pop_front() {
    if let Event::Received(id, buf) = event {
      wire.send(other(id), buf);
    }
  }
}

fn run<A: App>(mut core: Core<A>) {
  // The first turns fill the queues.
  for _ in 0..4 {
    core.turn();
  }
  let before = ALLOCATIONS.load(Ordering::Relaxed);
  while core.turn() {}
  assert_eq!(ALLOCATIONS.load(Ordering::Relaxed), before, "it allocates");
  assert_eq!(core.wire.left, 0, "a message was lost");
}

fn slot_of<F: Future<Output = ()>>(_: &Tasks<F>) -> usize {
  size_of::<Option<F>>()
}

fn main() {
  let words: Vec<String> = env::args().skip(1).collect();
  let words: Vec<&str> = words.iter().map(String::as_str).collect();
  let messages = words.get(2).map_or(0, |count| count.parse().expect("a number"));
  let pool = Pool::new(8 * CONNECTIONS);
  let echoes = || Tasks::new(&pool, 1, |conn| echo(conn(0)));
  let relays = || Tasks::new(&pool, 2, |conn| relay(conn(0), conn(1)));
  let quotes = || Tasks::new(&pool, 1, |conn| quote(conn(0)));
  match words[..] {
    ["sizes"] => {
      println!("a buffer: {}, a queue: {}", size_of::<Buf>(), size_of::<Queue>());
      println!("echo:  plain {}, future {}", size_of::<<Echo as App>::Conn>(), slot_of(&echoes()));
      println!("relay: plain {} for two connections, future {}",
        2 * size_of::<<Relay as App>::Conn>(), slot_of(&relays()));
      println!("quote: plain {}, future {}", size_of::<<Quote as App>::Conn>(), slot_of(&quotes()));
    }
    ["echo" | "quote", "bare", _] => bare(&pool, messages, |id| id),
    ["relay", "bare", _] => bare(&pool, messages, |id| id ^ 1),
    ["echo", "plain", _] => run(Core::new(Echo, &pool, messages, |_| ())),
    ["relay", "plain", _] => run(Core::new(Relay, &pool, messages, |id| id ^ 1)),
    ["quote", "plain", _] => run(Core::new(Quote, &pool, messages, |_| ())),
    ["echo", "future", _] => run(Core::new(echoes(), &pool, messages, |_| ())),
    ["relay", "future", _] => run(Core::new(relays(), &pool, messages, |_| ())),
    ["quote", "future", _] => run(Core::new(quotes(), &pool, messages, |_| ())),
    _ => panic!("shape <echo|relay|quote> <bare|plain|future> <messages>, or shape sizes"),
  }
}
