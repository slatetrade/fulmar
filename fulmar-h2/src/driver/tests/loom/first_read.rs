//! The first read of a request's body, in every way in which its handler can answer meanwhile, and
//! whatever the client does. The reader gets the whole body, or hears why it gets none.
//!
//! The engine, the ports, the hub, the reader and the responder are the real ones. The owner has no
//! transport: what the client sends lies in a list.

use crate::{
  Options,
  driver::{
    owner::{DriverRole, Hub, Published},
    server::{ServerBodyWriter, ServerCommand, ServerExchange, ServerPorts, ServerResponder},
  },
  engine::{Engine, Server, StreamKey},
};
use fulmar_proto::{
  Body, BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Response, StatusCode, mux::Threads,
};
use loom::{future::block_on, sync::Arc, thread};
use std::{
  future::poll_fn,
  slice,
  sync::{Arc as StdArc, Mutex as StdMutex, OnceLock},
  task::{Context, Poll, Waker},
  time::Instant,
};

/// The preface, empty settings, and the head of a `POST` on stream 1.
const HEAD: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
  \0\0\0\x04\0\0\0\0\0\
  \0\0\x06\x01\x04\0\0\0\x01\x83\x86\x84\x41\x01h";

/// `DATA`: one octet, and the end of the body.
const BODY: &[u8] = b"\0\0\x01\0\x01\0\0\0\x01x";

/// `RST_STREAM` with `CANCEL`.
const RESET: &[u8] = b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\x08";

/// The transport ends: as with a socket, nothing is read.
const END: &[u8] = b"";

/// What the client does behind the head.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Client {
  /// It sends the body.
  Sends,
  /// It sends the body, and gives the request up.
  Resets,
  /// It sends the body, and its transport ends.
  Leaves,
}

impl Client {
  const fn sent(self) -> &'static [&'static [u8]] {
    match self {
      Self::Sends => &[BODY],
      Self::Resets => &[BODY, RESET],
      Self::Leaves => &[BODY, END],
    }
  }
}

/// How the handler answers. One task of it reads the body.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
  /// Not at all. The task that reads has the responder, and lets it go in the end.
  Never,
  /// Before the same task reads, by a writer that it keeps until the end. The status has no body,
  /// so that the answer is whole all the same.
  First,
  /// On a second task: whole, along with the head.
  Whole,
  /// On a second task, by a writer that comes to its end.
  Finished,
  /// On a second task, by a writer that goes before its end.
  Cut,
}

impl Answer {
  const fn has_a_task(self) -> bool {
    matches!(self, Self::Whole | Self::Finished | Self::Cut)
  }

  /// What the second task does.
  async fn give(self, responder: ServerResponder<Threads>) -> Result<(), Error> {
    match self {
      Self::Whole => {
        let answer = Response::new(StatusCode::OK).with_body("x");
        responder.respond(answer).await
      }
      Self::Finished => start(responder, StatusCode::OK).await?.finish(None).await,
      _ => start(responder, StatusCode::OK).await.map(drop),
    }
  }
}

async fn start(
  responder: ServerResponder<Threads>,
  status: StatusCode,
) -> Result<ServerBodyWriter<Threads>, Error> {
  let head = Response::new(status).map_body(|_| ());
  responder.start(head, BodyLength::Unknown).await
}

/// The time stands still, so that each order repeats up to the point where it leaves the last one.
fn now() -> Instant {
  static START: OnceLock<Instant> = OnceLock::new();
  *START.get_or_init(Instant::now)
}

struct Owner {
  engine: Engine<Server, Bytes>,
  ports: ServerPorts<Threads>,
  hub: Arc<Hub<Server, Threads>>,
  sent: slice::Iter<'static, &'static [u8]>,
  commands: Vec<ServerCommand<Threads>>,
  pulled: Vec<StreamKey>,
  wake: Vec<Waker>,
  was_low: bool,
}

impl Owner {
  /// A connection, and the request whose head has come.
  fn accept(sent: &'static [&'static [u8]]) -> (Self, ServerExchange<Threads>) {
    let options = Options::server();
    let engine = Engine::<Server, Bytes>::new(&options, now()).unwrap();
    let published = Published {
      open: true,
      free: 0,
      queued: 0,
    };
    let hub = Hub::new(
      published,
      0,
      options.limits().send_high_water(),
      engine.stats(),
      StdArc::new(ConnectInfo::new(None)),
      now,
      || None,
    );
    let mut owner = Self {
      engine,
      ports: ServerPorts::new(options.stream_window(), None, None, 0, 1),
      hub: Arc::new(hub),
      sent: sent.iter(),
      commands: Vec::new(),
      pulled: Vec::new(),
      wake: Vec::new(),
      was_low: false,
    };
    owner.receive(HEAD);
    owner.hand_over();
    let exchange = owner
      .ports
      .pop_ready(now(), &mut owner.engine, &owner.hub)
      .unwrap();
    (owner, exchange)
  }

  fn receive(&mut self, input: &[u8]) {
    let ports = &mut self.ports;
    let info = &self.hub.info;
    self
      .engine
      .receive(now(), input, |item| ports.on_item(item, info))
      .unwrap();
    self.ports.apply_notes(now(), &mut self.engine);
  }

  fn hand_over(&mut self) -> bool {
    self.ports.hand_over(
      now(),
      &mut self.engine,
      &self.hub,
      &mut self.was_low,
      &mut self.wake,
    )
  }

  /// Goes round in the order of the real owner: the commands, the writers, the client, the readers.
  /// It is ready when nobody holds anything of the request any more, or the transport has ended.
  fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    loop {
      let mut did_work = false;
      self.hub.inbox.take(&mut self.commands);
      for command in self.commands.drain(..) {
        did_work |= <Server as DriverRole<Threads>>::handle_command(
          command,
          now(),
          &mut self.engine,
          &mut self.ports,
          &self.hub,
          &mut false,
          &mut self.wake,
        );
      }
      if self.ports.has_open_receivers() {
        self.hub.pulls.take(&mut self.pulled);
        for key in self.pulled.drain(..) {
          did_work |= self
            .ports
            .feed(key, now(), &mut self.engine, &mut self.wake);
        }
      }
      if let Some(input) = self.sent.next() {
        if input.is_empty() {
          return Poll::Ready(());
        }
        self.receive(input);
        did_work = true;
      }
      did_work |= self.hand_over();
      self.wake.drain(..).for_each(Waker::wake);

      if self.ports.is_empty() {
        return Poll::Ready(());
      }
      if !did_work && self.park(cx).is_pending() {
        return Poll::Pending;
      }
    }
  }

  fn park(&self, cx: &mut Context<'_>) -> Poll<()> {
    if self.hub.inbox.poll_park(cx).is_ready() {
      return Poll::Ready(());
    }
    if self.ports.has_open_receivers() {
      return self.hub.pulls.poll_park(cx);
    }
    Poll::Pending
  }

  /// Ends the connection as the real owner does behind the end of its transport.
  fn end(mut self) {
    let mut commands = self.hub.inbox.close().into();
    let ports = &mut self.ports;
    let info = &self.hub.info;
    self
      .engine
      .receive_end(now(), false, |item| ports.on_item(item, info));
    <Server as DriverRole<Threads>>::finish_remaining(
      &mut self.ports,
      &mut commands,
      &self.hub,
      None,
      None,
      false,
      &mut self.wake,
    );
    self.wake.drain(..).for_each(Waker::wake);
  }
}

/// Reads a body to its end, at once or piece by piece, and says how long it was.
async fn read(mut body: Body, at_once: bool) -> Result<usize, Error> {
  if at_once {
    return body.collect(usize::MAX).await.map(|all| all.len());
  }
  let mut length = 0;
  while let Some(data) = body.data().await {
    length += data?.len();
  }
  Ok(length)
}

/// The owner's thread, in one order. It says what the reader has come to.
fn run(answer: Answer, client: Client, at_once: bool) -> Result<usize, ErrorKind> {
  let (mut owner, exchange) = Owner::accept(client.sent());
  let (request, responder) = exchange.into_parts();
  let mut responder = Some(responder);
  let answerer = responder
    .take_if(|_| answer.has_a_task())
    .map(|responder| thread::spawn(move || drop(block_on(answer.give(responder)))));
  let reader = thread::spawn(move || {
    let writer = responder
      .take_if(|_| answer == Answer::First)
      .map(|responder| block_on(start(responder, StatusCode::NO_CONTENT)));
    let end = block_on(read(request.into_body(), at_once));
    drop((responder, writer));
    end.map_err(|error| error.kind())
  });

  block_on(poll_fn(|cx| owner.poll(cx)));
  owner.end();
  if let Some(answerer) = answerer {
    answerer.join().unwrap();
  }
  reader.join().unwrap()
}

/// Goes through the orders. The reader comes to each of the ends that it can have, and to no other.
fn explore(answer: Answer, client: Client, at_once: bool) {
  let mut ends = Vec::new();
  if answer != Answer::First {
    ends.push(Ok(1));
  }
  if answer != Answer::Never || client == Client::Leaves {
    ends.push(Err(ErrorKind::Closed));
  }
  if client == Client::Resets {
    ends.push(Err(ErrorKind::Reset));
  }

  let started = Instant::now();
  let world = format!("{answer:?}, {client:?}, at once: {at_once}");
  let seen = StdArc::new(StdMutex::new((0_usize, Vec::new())));
  let mut builder = loom::model::Builder::new();
  // A `collect` is among the commands that the end of the transport finds only if the threads
  // interrupt each other more often. Without a second task there are few orders even so.
  let is_deep = client == Client::Leaves && !answer.has_a_task();
  builder.preemption_bound = Some(if is_deep { 4 } else { 2 });
  builder.check({
    let (world, ends, seen) = (world.clone(), ends.clone(), StdArc::clone(&seen));
    move || {
      // The engine needs more stack than `loom` gives to a thread by itself.
      let owner = thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || run(answer, client, at_once))
        .unwrap();
      let end = owner.join().unwrap();
      assert!(ends.contains(&end), "{world}: the reader came to {end:?}");
      let mut seen = seen.lock().unwrap();
      seen.0 += 1;
      if !seen.1.contains(&end) {
        seen.1.push(end);
      }
    }
  });

  let seen = seen.lock().unwrap();
  let (orders, seen) = &*seen;
  eprintln!(
    "loom first_read {world}: {orders} orders in {:.1?}",
    started.elapsed()
  );
  assert_eq!(seen.len(), ends.len(), "{world}: only {seen:?} of {ends:?}");
}

fn against_every_client(answer: Answer) {
  for client in [Client::Sends, Client::Resets, Client::Leaves] {
    for at_once in [true, false] {
      explore(answer, client, at_once);
    }
  }
}

#[test]
fn a_read_without_an_answer() {
  against_every_client(Answer::Never);
}

#[test]
fn a_read_behind_an_answer() {
  against_every_client(Answer::First);
}

#[test]
fn a_read_beside_a_whole_answer() {
  against_every_client(Answer::Whole);
}

#[test]
fn a_read_beside_a_writer_that_ends() {
  against_every_client(Answer::Finished);
}

#[test]
fn a_read_beside_a_writer_that_goes() {
  against_every_client(Answer::Cut);
}
