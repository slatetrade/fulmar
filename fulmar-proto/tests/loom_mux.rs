//! `mux` in every order in which its threads can run:
//! `RUSTFLAGS="--cfg fulmar_loom" cargo test -p fulmar-proto --release --test loom_mux`.

#![cfg(fulmar_loom)]

use fulmar_proto::{
  Bytes,
  mux::{InboundCell, Inbox, PushError, Reply},
};
use loom::{
  future::block_on,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  thread,
};
use std::{
  collections::VecDeque,
  env,
  future::poll_fn,
  mem,
  process::Command,
  task::{Context, Poll, Wake, Waker},
  time::Instant,
};

/// Runs a model with three threads. Every order in which they are interrupted at most three times is
/// tried: all orders would take too long.
fn three_threads(model: impl Fn() + Send + Sync + 'static) {
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound = Some(3);
  builder.check(model);
}

/// Takes until `count` items have come, and sleeps when there is none.
fn take_all(inbox: &Inbox<u8>, count: usize) -> Vec<u8> {
  let mut all = Vec::new();
  let mut taken = Vec::new();
  while all.len() < count {
    inbox.take(&mut taken);
    if taken.is_empty() {
      block_on(poll_fn(|cx| inbox.poll_park(cx)));
    }
    all.append(&mut taken);
  }
  all.sort_unstable();
  all
}

#[test]
fn inbox_never_sleeps_on_an_item() {
  three_threads(|| {
    let inbox = Arc::new(Inbox::<u8>::new());
    let pushers = [1, 2].map(|item| {
      let inbox = inbox.clone();
      thread::spawn(move || inbox.push(item, None).unwrap())
    });
    assert_eq!(take_all(&inbox, 2), [1, 2]);
    for pusher in pushers {
      pusher.join().unwrap();
    }
  });
}

#[test]
fn inbox_loses_nothing_on_close() {
  three_threads(|| {
    let inbox = Arc::new(Inbox::<u8>::new());
    let pushers = [1, 2].map(|item| {
      let inbox = inbox.clone();
      thread::spawn(move || match inbox.push(item, Some(2)) {
        Ok(()) => None,
        Err(PushError::Closed(item)) => Some(item),
        Err(PushError::Full(_)) => panic!("there was room for two"),
      })
    });
    let mut all = Vec::new();
    inbox.take(&mut all);
    all.extend(inbox.close());
    // Ready, although nothing waits: nobody shall sleep in front of a closed inbox.
    block_on(poll_fn(|cx| inbox.poll_park(cx)));
    all.extend(
      pushers
        .into_iter()
        .filter_map(|pusher| pusher.join().unwrap()),
    );
    all.sort_unstable();
    assert_eq!(all, [1, 2]);
  });
}

#[test]
fn a_taker_wakes_when_the_inbox_is_closed() {
  loom::model(|| {
    let inbox = Arc::new(Inbox::<u8>::new());
    let closer = {
      let inbox = inbox.clone();
      thread::spawn(move || inbox.close())
    };
    block_on(poll_fn(|cx| inbox.poll_park(cx)));
    assert_eq!(closer.join().unwrap(), []);
  });
}

/// A value that says when it is dropped.
struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::Relaxed);
  }
}

#[test]
fn reply_wakes_or_is_found() {
  loom::model(|| {
    let reply = Reply::<u8>::new();
    let owner = {
      let reply = reply.clone();
      thread::spawn(move || {
        if let Some(waiter) = reply.put(7) {
          waiter.wake();
        }
      })
    };
    assert_eq!(block_on(poll_fn(|cx| reply.poll_take(cx))), 7);
    owner.join().unwrap();
  });

  // The waiter gives up instead: the value comes back, or it is dropped with the answer.
  loom::model(|| {
    let dropped = Arc::new(AtomicUsize::new(0));
    let reply = Reply::<Counted>::new();
    let owner = {
      let reply = reply.clone();
      let value = Counted(dropped.clone());
      thread::spawn(move || assert!(reply.put(value).is_none()))
    };
    let back = reply.give_up();
    owner.join().unwrap();
    assert_eq!(dropped.load(Ordering::Relaxed), usize::from(back.is_none()));
  });
}

#[test]
fn a_reply_that_is_made_waiting() {
  loom::model(|| {
    let mut reply = None;
    let mut owner = None;
    let value = block_on(poll_fn(|cx| match &reply {
      // The task goes to sleep, and has not looked at the reply that it has made.
      None => {
        let made = Reply::<u8>::waiting(cx.waker());
        let theirs = made.clone();
        reply = Some(made);
        owner = Some(thread::spawn(move || {
          if let Some(waiter) = theirs.put(7) {
            waiter.wake();
          }
        }));
        Poll::Pending
      }
      Some(reply) => reply.poll_take(cx),
    }));
    assert_eq!(value, 7);
    owner.unwrap().join().unwrap();
  });
}

/// Pushes one byte as soon as no reader has the lock, and wakes the reader. How many bytes were
/// collected with it.
fn push(cell: &InboundCell) -> usize {
  let mut from = VecDeque::from([Bytes::from(vec![7u8])]);
  loop {
    if let Some(pushed) = cell.push(&mut from, 0) {
      let collected = pushed.collected();
      if let Some(reader) = pushed.into_waker() {
        reader.wake();
      }
      return collected;
    }
    thread::yield_now();
  }
}

#[test]
fn a_reader_never_sleeps_on_bytes() {
  loom::model(|| {
    let cell = <InboundCell>::new(usize::MAX, Instant::now);
    let owner = {
      let cell = cell.clone();
      thread::spawn(move || push(&cell) + push(&cell))
    };
    let (mut into, mut bytes) = (VecDeque::new(), 0);
    while bytes < 2 {
      bytes += block_on(poll_fn(|cx| cell.poll_take(cx, &mut into, 1))).bytes();
    }
    owner.join().unwrap();
    assert_eq!(into.iter().map(|chunk| chunk.len()).sum::<usize>(), 2);
  });
}

#[test]
fn the_end_is_seen() {
  loom::model(|| {
    let cell = <InboundCell>::new(usize::MAX, Instant::now);
    let owner = {
      let cell = cell.clone();
      thread::spawn(move || {
        push(&cell);
        if let Some(reader) = cell.end(Ok(None)) {
          reader.wake();
        }
      })
    };
    let (mut into, mut bytes) = (VecDeque::new(), 0);
    loop {
      let taken = block_on(poll_fn(|cx| cell.poll_take(cx, &mut into, usize::MAX)));
      bytes += taken.bytes();
      if let Some(end) = taken.into_end() {
        assert!(matches!(end, Ok(None)));
        break;
      }
    }
    // It is behind the byte, whatever comes first.
    assert_eq!(bytes, 1);
    owner.join().unwrap();
  });
}

#[test]
fn a_count_is_collected_once() {
  loom::model(|| {
    let cell = <InboundCell>::new(usize::MAX, Instant::now);
    let owner = {
      let cell = cell.clone();
      thread::spawn(move || push(&cell) + cell.collect() + push(&cell) + cell.collect())
    };
    let (mut into, mut bytes) = (VecDeque::new(), 0);
    while bytes < 2 {
      bytes += block_on(poll_fn(|cx| cell.poll_take(cx, &mut into, usize::MAX))).bytes();
    }
    // What the owner has not collected by then is still there, and nothing of it twice.
    let collected = owner.join().unwrap();
    assert_eq!(collected + cell.collect(), 2);
  });
}

/// An inbox, as the models of its parking see it: the real one, or a [`Sketch`] of it.
trait Mailbox: 'static {
  fn push(&self, item: u8);
  fn take(&self, into: &mut Vec<u8>);
  fn poll_park(&self, cx: &mut Context<'_>) -> Poll<()>;
}

impl Mailbox for Inbox<u8> {
  fn push(&self, item: u8) {
    self.push(item, None).unwrap();
  }

  fn take(&self, into: &mut Vec<u8>) {
    self.take(into);
  }

  fn poll_park(&self, cx: &mut Context<'_>) -> Poll<()> {
    self.poll_park(cx)
  }
}

/// A task that counts how often it is woken.
#[derive(Default)]
struct Bell(std::sync::atomic::AtomicUsize);

impl Wake for Bell {
  fn wake(self: std::sync::Arc<Self>) {
    self.0.fetch_add(1, Ordering::Relaxed);
  }
}

impl Bell {
  fn new() -> (std::sync::Arc<Self>, Waker) {
    let bell = std::sync::Arc::new(Self::default());
    (bell.clone(), bell.into())
  }

  /// `loom` does not see this count, so nobody asks before the others have ended.
  fn rung(&self) -> usize {
    self.0.load(Ordering::Relaxed)
  }
}

/// Two others push while something else wakes the taker: it has parked, and is polled once more.
fn no_push_is_lost<M: Mailbox>(make: impl Fn() -> M + Send + Sync + 'static) {
  three_threads(move || {
    let inbox = Arc::new(make());
    let pushers = [1, 2].map(|item| {
      let inbox = inbox.clone();
      thread::spawn(move || inbox.push(item))
    });
    let (mut all, mut taken) = (Vec::new(), Vec::new());
    let mut something_else = true;
    block_on(poll_fn(|cx| {
      loop {
        inbox.take(&mut taken);
        all.append(&mut taken);
        if all.len() == 2 {
          return Poll::Ready(());
        }
        if inbox.poll_park(cx).is_pending() && !mem::take(&mut something_else) {
          return Poll::Pending;
        }
      }
    }));
    all.sort_unstable();
    assert_eq!(all, [1, 2]);
    for pusher in pushers {
      pusher.join().unwrap();
    }
  });
}

/// Something else has woken the taker, and it has taken. A push from now on wakes nobody and is
/// found by `poll_park`, or it comes behind that and wakes.
fn a_taker_at_work_is_not_woken<M: Mailbox>(make: impl Fn() -> M + Send + Sync + 'static) {
  three_threads(move || {
    let inbox = Arc::new(make());
    let (bell, waker) = Bell::new();
    let mut cx = Context::from_waker(&waker);
    let mut taken = Vec::new();
    assert!(inbox.poll_park(&mut cx).is_pending());
    inbox.take(&mut taken);
    let pusher = {
      let inbox = inbox.clone();
      thread::spawn(move || inbox.push(1))
    };
    let is_found = inbox.poll_park(&mut cx).is_ready();
    pusher.join().unwrap();
    let expected = usize::from(!is_found);
    assert_eq!(bell.rung(), expected, "a taker at work was woken");
    inbox.take(&mut taken);
    assert_eq!(taken, [1]);
  });
}

/// The taker goes to another task between two parks, and takes there first or does not. A push
/// wakes the task that has parked last.
fn the_taker_moves<M: Mailbox>(make: impl Fn() -> M + Clone + Send + Sync + 'static) {
  for takes in [true, false] {
    let make = make.clone();
    three_threads(move || {
      let inbox = Arc::new(make());
      let ((old, old_waker), (new, new_waker)) = (Bell::new(), Bell::new());
      let mut taken = Vec::new();
      let parked = inbox.poll_park(&mut Context::from_waker(&old_waker));
      assert!(parked.is_pending());
      if takes {
        inbox.take(&mut taken);
      }
      let pusher = {
        let inbox = inbox.clone();
        thread::spawn(move || inbox.push(1))
      };
      let parked = inbox.poll_park(&mut Context::from_waker(&new_waker));
      pusher.join().unwrap();
      let expected = match parked {
        Poll::Pending => (0, 1),
        // The push has come first. The old task counts as asleep until somebody takes.
        Poll::Ready(()) => (usize::from(!takes), 0),
      };
      assert_eq!(
        (old.rung(), new.rung()),
        expected,
        "the wrong task was woken"
      );
      inbox.take(&mut taken);
      assert_eq!(taken, [1]);
    });
  }
}

#[test]
fn no_push_is_lost_on_a_taker_that_something_else_wakes() {
  no_push_is_lost(Inbox::<u8>::new);
}

#[test]
fn a_push_wakes_no_taker_at_work() {
  a_taker_at_work_is_not_woken(Inbox::<u8>::new);
}

#[test]
fn a_push_wakes_the_task_that_has_parked_last() {
  the_taker_moves(Inbox::<u8>::new);
}

/// What can be wrong with an inbox.
#[derive(Clone, Copy, PartialEq)]
enum Mistake {
  /// The taker looks under the lock, lets it go, and takes it again to park.
  LooksEarly,
  /// The flag is not set when the taker parks.
  NeverSet,
  /// It is set behind the critical section, so that a push in between takes the taker for awake.
  SetLate,
  /// It is cleared only with the items, so that a taker which finds none still counts as asleep.
  ClearedLate,
  /// A park that finds it set leaves the waker of the task before.
  KeepsTheWaker,
}

/// An inbox in short, with a mistake or without.
struct Sketch {
  mistake: Option<Mistake>,
  has_items: AtomicBool,
  has_parked: AtomicBool,
  queue: Mutex<(Vec<u8>, Option<Waker>)>,
}

impl Sketch {
  fn new(mistake: Option<Mistake>) -> Self {
    Self {
      mistake,
      has_items: AtomicBool::new(false),
      has_parked: AtomicBool::new(false),
      queue: Mutex::new((Vec::new(), None)),
    }
  }

  fn has(&self, mistake: Mistake) -> bool {
    self.mistake == Some(mistake)
  }
}

impl Mailbox for Sketch {
  fn push(&self, item: u8) {
    let taker = {
      let mut queue = self.queue.lock().unwrap();
      queue.0.push(item);
      self.has_items.store(true, Ordering::Relaxed);
      let sleeps = self.has_parked.load(Ordering::Relaxed);
      sleeps.then(|| queue.1.take()).flatten()
    };
    if let Some(taker) = taker {
      taker.wake();
    }
  }

  fn take(&self, into: &mut Vec<u8>) {
    if !self.has(Mistake::ClearedLate) {
      self.has_parked.store(false, Ordering::Relaxed);
    }
    if !self.has_items.load(Ordering::Relaxed) {
      return;
    }
    let mut queue = self.queue.lock().unwrap();
    self.has_parked.store(false, Ordering::Relaxed);
    into.append(&mut queue.0);
    self.has_items.store(false, Ordering::Relaxed);
  }

  fn poll_park(&self, cx: &mut Context<'_>) -> Poll<()> {
    let mut queue = self.queue.lock().unwrap();
    if !queue.0.is_empty() {
      return Poll::Ready(());
    }
    if self.has(Mistake::LooksEarly) {
      drop(queue);
      queue = self.queue.lock().unwrap();
    }
    if self.has(Mistake::KeepsTheWaker) && self.has_parked.load(Ordering::Relaxed) {
      return Poll::Pending;
    }
    if !self.has(Mistake::NeverSet) && !self.has(Mistake::SetLate) {
      self.has_parked.store(true, Ordering::Relaxed);
    }
    queue.1 = Some(cx.waker().clone());
    drop(queue);
    if self.has(Mistake::SetLate) {
      self.has_parked.store(true, Ordering::Relaxed);
    }
    Poll::Pending
  }
}

#[test]
fn a_sketch_without_a_mistake() {
  no_push_is_lost(|| Sketch::new(None));
  a_taker_at_work_is_not_woken(|| Sketch::new(None));
  the_taker_moves(|| Sketch::new(None));
}

/// A mistake, the model that has to find it, and what that ends with.
const MISTAKES: [(&str, fn(), &str); 5] = [
  (
    "looks early",
    || no_push_is_lost(|| Sketch::new(Some(Mistake::LooksEarly))),
    "deadlock",
  ),
  (
    "never set",
    || no_push_is_lost(|| Sketch::new(Some(Mistake::NeverSet))),
    "deadlock",
  ),
  (
    "set late",
    || no_push_is_lost(|| Sketch::new(Some(Mistake::SetLate))),
    "deadlock",
  ),
  (
    "cleared late",
    || a_taker_at_work_is_not_woken(|| Sketch::new(Some(Mistake::ClearedLate))),
    "a taker at work was woken",
  ),
  (
    "keeps the waker",
    || the_taker_moves(|| Sketch::new(Some(Mistake::KeepsTheWaker))),
    "the wrong task was woken",
  ),
];

const MISTAKE: &str = "FULMAR_MUX_MISTAKE";

/// The model of one mistake. It fails, and `loom` then ends the process, so that nobody else can
/// run in it: the test below starts one for each.
#[test]
#[ignore = "it fails, and `each_mistake_is_found` runs it"]
fn a_mistake() {
  let wanted = env::var(MISTAKE).unwrap();
  let (_, model, _) = MISTAKES.iter().find(|(name, ..)| *name == wanted).unwrap();
  model();
}

#[test]
fn each_mistake_is_found() {
  for (name, _, end) in MISTAKES {
    let ran = Command::new(env::current_exe().unwrap())
      .args(["--exact", "a_mistake", "--ignored", "--nocapture"])
      .env(MISTAKE, name)
      .output()
      .unwrap();
    let printed = String::from_utf8_lossy(&ran.stderr);
    assert!(!ran.status.success(), "{name}: it has found nothing");
    assert!(printed.contains(end), "{name}: {printed}");
  }
}
