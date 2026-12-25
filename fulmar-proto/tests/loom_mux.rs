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
    atomic::{AtomicUsize, Ordering},
  },
  thread,
};
use std::{
  collections::VecDeque,
  env,
  future::poll_fn,
  process::Command,
  task::{Poll, Waker},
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

/// An inbox whose taker looks, lets the lock go, and takes it again to park.
#[derive(Default)]
struct Careless(Mutex<(Vec<u8>, Option<Waker>)>);

/// The model of such a taker. It fails, and `loom` then ends the process, so that nobody else can run
/// in it: the test below starts one for it.
#[test]
#[ignore = "it fails, and `the_parking_test_can_fail` runs it"]
fn a_careless_taker_sleeps_on_an_item() {
  loom::model(|| {
    let inbox = Arc::new(Careless::default());
    let pusher = {
      let inbox = inbox.clone();
      thread::spawn(move || {
        let taker = {
          let mut inbox = inbox.0.lock().unwrap();
          inbox.0.push(1);
          inbox.1.take()
        };
        if let Some(taker) = taker {
          taker.wake();
        }
      })
    };
    block_on(poll_fn(|cx| {
      if !inbox.0.lock().unwrap().0.is_empty() {
        return Poll::Ready(());
      }
      inbox.0.lock().unwrap().1 = Some(cx.waker().clone());
      Poll::Pending
    }));
    pusher.join().unwrap();
  });
}

#[test]
fn the_parking_test_can_fail() {
  let ran = Command::new(env::current_exe().unwrap())
    .args(["--exact", "a_careless_taker_sleeps_on_an_item"])
    .args(["--ignored", "--nocapture"])
    .output()
    .unwrap();
  let printed = String::from_utf8_lossy(&ran.stderr);
  assert!(!ran.status.success(), "it has found nothing");
  assert!(printed.contains("deadlock"), "{printed}");
}
