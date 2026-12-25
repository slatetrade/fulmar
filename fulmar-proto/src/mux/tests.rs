use super::*;
use crate::testing::task;

fn taken<S: Sharing>(inbox: &Inbox<u8, S>) -> Vec<u8> {
  let mut into = Vec::new();
  inbox.take(&mut into);
  into
}

#[test]
fn a_limit_counts_only_limited_items() {
  let inbox = Inbox::<u8>::new();
  for item in 0..3 {
    inbox.push(item, None).unwrap();
  }
  inbox.push(3, Some(1)).unwrap();
  assert_eq!(inbox.push(4, Some(1)), Err(PushError::Full(4)));
  inbox.push(5, Some(2)).unwrap();
  inbox.push(6, None).unwrap();
  assert_eq!(inbox.push(7, Some(0)), Err(PushError::Full(7)));
  assert_eq!(taken(&inbox), [0, 1, 2, 3, 5, 6]);
  // They do not wait any more, so they count no more.
  inbox.push(8, Some(1)).unwrap();
  assert_eq!(taken(&inbox), [8]);
}

/// Everything that `mux` can do, on one thread.
fn script<S: Sharing>() {
  let inbox = <S::Ref<Inbox<u8, S>>>::from(Inbox::<u8, S>::new());
  let handle = inbox.clone();
  let (bell, waker) = task();
  let (other_bell, other_waker) = task();
  let mut cx = Context::from_waker(&waker);
  let mut other = Context::from_waker(&other_waker);

  assert_eq!(taken::<S>(&inbox), []);
  assert!(inbox.poll_park(&mut other).is_pending());
  assert!(inbox.poll_park(&mut cx).is_pending());
  assert_eq!(handle.push(1, None), Ok(()));
  // The task that has parked last is woken, and once.
  assert_eq!((bell.rung(), other_bell.rung()), (1, 0));
  assert_eq!(handle.push(2, Some(1)), Ok(()));
  assert_eq!(handle.push(3, Some(1)), Err(PushError::Full(3)));
  assert_eq!(bell.rung(), 0);
  assert!(inbox.poll_park(&mut cx).is_ready());

  // An empty vector changes places with the queue, and one that is not keeps what it has.
  let mut into = Vec::with_capacity(64);
  let memory = into.as_ptr();
  inbox.take(&mut into);
  assert_eq!(into, [1, 2]);
  assert_eq!(handle.push(4, Some(1)), Ok(()));
  inbox.take(&mut into);
  assert_eq!(into, [1, 2, 4]);
  assert_eq!(handle.push(5, None), Ok(()));
  let again = taken::<S>(&inbox);
  assert_eq!((again.as_slice(), again.as_ptr()), (&[5][..], memory));

  assert!(inbox.poll_park(&mut cx).is_pending());
  assert_eq!(handle.push(6, None), Ok(()));
  assert_eq!(bell.rung(), 1);
  assert_eq!(inbox.close(), [6]);
  assert_eq!(handle.push(7, None), Err(PushError::Closed(7)));
  assert_eq!(handle.push(8, Some(9)), Err(PushError::Closed(8)));
  assert_eq!(taken::<S>(&inbox), []);
  assert!(inbox.poll_park(&mut cx).is_ready());
  assert_eq!(inbox.close(), []);

  let reply = Reply::<u8, S>::new();
  assert!(reply.put(1).is_none());
  assert_eq!(reply.poll_take(&mut cx), Poll::Ready(1));
  assert_eq!(reply.poll_take(&mut cx), Poll::Pending);
  let waiter = reply.clone().put(2).unwrap();
  assert!(waiter.will_wake(&waker));
  assert_eq!(reply.give_up(), Some(2));
  assert!(reply.put(3).is_none());
  assert_eq!(reply.give_up(), None);

  let reply = Reply::<u8, S>::waiting(&waker);
  assert!(reply.put(4).unwrap().will_wake(&waker));
  assert_eq!(reply.poll_take(&mut cx), Poll::Ready(4));

  let lock = <S::Lock<u8> as Lock<u8>>::new(1);
  assert_eq!(lock.with(|value| mem::replace(value, 2)), 1);
  assert_eq!(lock.try_with(|value| *value), Some(2));
  let flag = <S::Flag as Flag>::new(true);
  flag.set(false);
  assert!(!flag.get());
}

#[test]
fn local_and_threads_behave_alike() {
  script::<Local>();
  script::<Threads>();
}

#[test]
fn a_lock_outlives_a_panic() {
  let lock = Mutex::new(1);
  let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    lock.with(|value| {
      *value = 2;
      panic!("under the lock");
    })
  }));
  assert!(caught.is_err());
  assert_eq!(lock.with(|value| *value), 2);
  assert_eq!(lock.try_with(|value| *value), Some(2));
}

#[test]
fn a_lock_that_is_held_is_not_waited_for() {
  let lock = Mutex::new(1);
  let inner = lock.with(|_| lock.try_with(|value| *value));
  assert_eq!(inner, None);
}

#[test]
fn nothing_of_an_item_is_printed() {
  let error = PushError::Full("a secret");
  let inbox = Inbox::<&str>::new();
  inbox.push("a secret", None).unwrap();
  let reply = Reply::<&str>::new();
  let _ = reply.put("a secret");
  for text in [
    format!("{error:?} {error}"),
    format!("{inbox:?}"),
    format!("{reply:?}"),
  ] {
    assert!(!text.contains("secret"), "{text}");
  }
}
