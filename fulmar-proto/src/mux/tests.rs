use super::*;
use crate::{Bytes, Error, ErrorKind, Fields, RetryClass, testing::task};
use proptest::{collection::vec, prelude::*, sample::select};
use std::{
  collections::VecDeque,
  sync::mpsc,
  thread,
  time::{Duration, Instant},
};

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

  // Something else wakes the taker. It is awake from its next look on, and a push lets it work.
  assert!(inbox.poll_park(&mut cx).is_pending());
  assert_eq!(taken::<S>(&inbox), []);
  assert_eq!(handle.push(6, None), Ok(()));
  assert_eq!(bell.rung(), 0);
  assert!(inbox.poll_park(&mut cx).is_ready());
  assert_eq!(taken::<S>(&inbox), [6]);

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

thread_local! {
  /// The clock of the cells below. It goes by hand.
  static NOW: Cell<Instant> = Cell::new(Instant::now());
}

fn a_cell(limit: usize) -> Arc<InboundCell> {
  <InboundCell>::new(limit, || NOW.get())
}

fn queue(pieces: &[&[u8]]) -> VecDeque<Bytes> {
  let pieces = pieces.iter().map(|piece| Bytes::from(piece.to_vec()));
  pieces.collect()
}

/// Pushes pieces that hold no more than themselves.
fn push(cell: &InboundCell, pieces: &[&[u8]]) -> Pushed {
  let mut from = queue(pieces);
  let pushed = cell.push(&mut from, 0).unwrap();
  assert!(from.is_empty());
  pushed
}

/// What a reader gets that does not sleep: the chunks, and what it hears.
fn take(cell: &InboundCell, most: usize) -> (Vec<Bytes>, Option<Taken>) {
  let mut into = VecDeque::new();
  let (_, waker) = task();
  let taken = cell.poll_take(&mut Context::from_waker(&waker), &mut into, most);
  let taken = match taken {
    Poll::Ready(taken) => Some(taken),
    Poll::Pending => None,
  };
  (into.into(), taken)
}

/// So many bytes that count on from the ones before.
fn counting(from: usize, len: usize) -> Vec<u8> {
  (from..from + len).map(|at| (at % 251) as u8).collect()
}

#[derive(Clone, Debug)]
enum Step {
  Push(Vec<usize>),
  Take(usize),
  Collect,
}

fn step() -> impl Strategy<Value = Step> {
  let len = select(vec![0, 1, 2, 100, 2_000, 4_095, 4_096, 5_000]);
  prop_oneof![
    4 => vec(len, 0..5).prop_map(Step::Push),
    2 => select(vec![1, 100, usize::MAX]).prop_map(Step::Take),
    1 => Just(Step::Collect),
  ]
}

proptest! {
  #[test]
  fn the_cell_loses_and_doubles_nothing(steps in vec(step(), 0..60)) {
    let cell = a_cell(usize::MAX);
    let (mut sent, mut got) = (Vec::new(), Vec::new());
    let mut collected = 0;
    for step in steps {
      match step {
        Step::Push(lens) => {
          let mut from = VecDeque::new();
          for len in lens {
            let piece = counting(sent.len(), len);
            sent.extend_from_slice(&piece);
            from.push_back(Bytes::from(piece));
          }
          let pushed = cell.push(&mut from, 0).unwrap();
          assert!(from.is_empty());
          collected += pushed.collected();
        }
        Step::Take(most) => {
          let (chunks, taken) = take(&cell, most);
          let before = got.len();
          got.extend(chunks.iter().flat_map(|chunk| chunk.to_vec()));
          let bytes = got.len() - before;
          match taken {
            Some(taken) => {
              assert_eq!(taken.bytes(), bytes);
              assert_eq!(taken.uncollected(), got.len() - collected);
              assert!(taken.into_end().is_none());
              // Enough, or all that there is. And no chunk more than that.
              assert!(bytes >= most || got.len() == sent.len());
              assert!(bytes - chunks.last().unwrap().len() < most);
            }
            None => assert_eq!((bytes, got.len()), (0, sent.len())),
          }
        }
        Step::Collect => collected += cell.collect(),
      }
      assert!(sent.starts_with(&got));
    }

    assert!(cell.end(Ok(None)).is_none_or(|_| got.len() == sent.len()));
    let (chunks, taken) = take(&cell, usize::MAX);
    got.extend(chunks.iter().flat_map(|chunk| chunk.to_vec()));
    assert!(matches!(taken.unwrap().into_end(), Some(Ok(None))));
    assert!(got == sent);
    assert_eq!(collected + cell.collect(), sent.len());
    assert_eq!(push(&cell, &[]).room(), usize::MAX);
  }
}

#[test]
fn small_pieces_are_joined() {
  const BYTES: usize = 100_000;
  let cell = a_cell(usize::MAX);
  let sent = counting(0, BYTES);
  for byte in sent.chunks(1) {
    let _ = push(&cell, &[byte]);
  }
  let (chunks, _) = take(&cell, usize::MAX);
  assert!(chunks.len() <= BYTES.div_ceil(4_096), "{}", chunks.len());
  assert!(chunks.concat() == sent);

  // Nothing is held back until there are 4 KiB of it.
  let mut got = Vec::new();
  for (at, byte) in sent[..10_000].chunks(1).enumerate() {
    let _ = push(&cell, &[byte]);
    if at % 7 == 0 {
      got.extend(take(&cell, usize::MAX).0.concat());
      assert_eq!(got.len(), at + 1);
    }
  }
}

#[test]
fn one_small_piece_is_not_copied() {
  let cell = a_cell(usize::MAX);
  // Behind nothing, behind a large one, and in front of one.
  let large = [0; 4_096];
  let cases: [&[&[u8]]; 3] = [&[b"alone"], &[&large, b"behind"], &[b"in front", &large]];
  for pieces in cases {
    let mut from = queue(pieces);
    let places: Vec<_> = from.iter().map(|piece| piece.as_ptr()).collect();
    let _ = cell.push(&mut from, 0).unwrap();
    let (chunks, _) = take(&cell, usize::MAX);
    let taken: Vec<_> = chunks.iter().map(|chunk| chunk.as_ptr()).collect();
    assert_eq!(taken, places);
  }
}

#[test]
fn push_does_not_wait_and_collect_does() {
  let cell = a_cell(usize::MAX);
  let _ = push(&cell, &[b"abc"]);
  let _ = take(&cell, usize::MAX);

  // Somebody has the lock, until he is told to let it go.
  let (has_it, wait) = mpsc::channel();
  let (let_go, may_go) = mpsc::channel::<()>();
  let theirs = cell.clone();
  let holder = thread::spawn(move || {
    theirs.state.with(|_| {
      has_it.send(()).unwrap();
      may_go.recv().unwrap();
    });
  });
  wait.recv().unwrap();
  let mut from = queue(&[b"de", b"f"]);
  assert!(cell.push(&mut from, 0).is_none());
  let left: Vec<_> = from.iter().map(|piece| piece.to_vec()).collect();
  assert_eq!(left, [b"de".to_vec(), b"f".to_vec()]);

  let theirs = cell.clone();
  let collects = thread::spawn(move || theirs.collect());
  let theirs = cell.clone();
  let ends = thread::spawn(move || theirs.end(Ok(None)).is_none());
  // Time enough for both to come to the lock.
  thread::sleep(Duration::from_millis(50));
  let_go.send(()).unwrap();
  holder.join().unwrap();
  assert_eq!(collects.join().unwrap(), 3);
  assert!(ends.join().unwrap());
  assert!(take(&cell, 1).1.unwrap().into_end().is_some());
}

#[test]
fn since_when_a_reader_waits() {
  let start = Instant::now();
  let at = |seconds| start + Duration::from_secs(seconds);
  let cell = a_cell(usize::MAX);
  let (bell, waker) = task();
  let mut cx = Context::from_waker(&waker);
  let mut into = VecDeque::new();
  assert_eq!(cell.waiting_since(), None);

  // The second poll is of the same wait.
  for seconds in [1, 5] {
    NOW.set(at(seconds));
    assert!(cell.poll_take(&mut cx, &mut into, 1).is_pending());
    assert_eq!(cell.waiting_since(), Some(at(1)));
  }
  // Nothing has come: the reader sleeps on.
  assert!(push(&cell, &[b""]).into_waker().is_none());
  assert_eq!(cell.waiting_since(), Some(at(1)));
  // The waker is given back, and called by nobody.
  let reader = push(&cell, &[b"a"]).into_waker().unwrap();
  assert_eq!(cell.waiting_since(), None);
  assert!(!bell.has_rung() && reader.will_wake(&waker));

  assert!(cell.poll_take(&mut cx, &mut into, 1).is_ready());
  NOW.set(at(9));
  assert!(cell.poll_take(&mut cx, &mut into, 1).is_pending());
  assert_eq!(cell.waiting_since(), Some(at(9)));
  assert!(cell.end(Ok(None)).unwrap().will_wake(&waker));
  assert_eq!(cell.waiting_since(), None);
  assert!(cell.poll_take(&mut cx, &mut into, 1).is_ready());
  assert_eq!(cell.waiting_since(), None);
}

#[test]
fn behind_the_end() {
  let mut trailers = Fields::new();
  trailers.append("x-checksum", "1").unwrap();
  let cell = a_cell(usize::MAX);
  let _ = push(&cell, &[&[1; 5_000], &[2; 5_000]]);
  assert!(cell.end(Ok(Some(trailers))).is_none());
  let end = |most| take(&cell, most).1.unwrap().into_end();
  // It is behind the last byte, and comes with that.
  assert!(end(1).is_none());
  let last = end(1).unwrap().unwrap().unwrap();
  assert_eq!(last.get("x-checksum"), Some(&b"1"[..]));
  for _ in 0..2 {
    assert!(matches!(end(1), Some(Ok(None))));
  }

  let failed = || Error::new(ErrorKind::BodySource, RetryClass::Unknown);
  let cell = a_cell(usize::MAX);
  assert!(cell.end(Err(failed())).is_none());
  // A body ends once.
  assert!(cell.end(Ok(None)).is_none());
  for _ in 0..2 {
    let error = take(&cell, 1).1.unwrap().into_end().unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BodySource);
  }
}

#[test]
fn a_limit_goes_by_what_is_held() {
  let cell = a_cell(5_000);
  let push = |pieces: &[&[u8]], held| {
    let pushed = cell.push(&mut queue(pieces), held);
    pushed.unwrap().room()
  };
  assert_eq!(push(&[&[1; 10]], 4_096), 904);
  // More than fits is still taken whole.
  assert_eq!(push(&[&[2; 5_000]], 0), 0);
  let (chunks, taken) = take(&cell, usize::MAX);
  assert_eq!(chunks.len(), 2);
  let taken = taken.unwrap();
  assert_eq!((taken.bytes(), taken.owner_had_stopped()), (5_010, true));
  assert_eq!(push(&[], 0), 5_000);
  // The note is gone with the call that has given it out.
  assert_eq!(push(&[&[3]], 0), 4_999);
  assert!(!take(&cell, 1).1.unwrap().owner_had_stopped());

  // What is copied lets its buffer go. The bytes alone count then.
  assert_eq!(push(&[&[1; 10]], 4_096), 904);
  assert_eq!(push(&[&[1; 10]], 4_096), 4_980);
  // But not as long as another piece of the same buffer is here: the large one is. Then the bytes
  // that were copied are there twice.
  let _ = take(&cell, usize::MAX);
  assert_eq!(push(&[&[1; 4_096], &[1; 10]], 4_200), 800);
  assert_eq!(push(&[&[1; 10]], 0), 780);
  let _ = take(&cell, 1);
  assert_eq!(push(&[], 0), 5_000 - 20 - 104);
  let _ = take(&cell, 1);
  assert_eq!(push(&[], 0), 5_000);
}

/// A piece that says, when it is dropped, whether the lock of its cell was free.
struct Piece {
  cell: Arc<InboundCell>,
  is_free: mpsc::Sender<bool>,
}

impl AsRef<[u8]> for Piece {
  fn as_ref(&self) -> &[u8] {
    b"small"
  }
}

impl Drop for Piece {
  fn drop(&mut self) {
    let is_free = self.cell.push(&mut VecDeque::new(), 0).is_some();
    let _ = self.is_free.send(is_free);
  }
}

#[test]
fn nothing_is_dropped_under_the_lock() {
  let cell = a_cell(usize::MAX);
  let (is_free, was_free) = mpsc::channel();
  for _ in 0..3 {
    let piece = Piece {
      cell: cell.clone(),
      is_free: is_free.clone(),
    };
    let piece = Bytes::try_from_owner(piece).ok().unwrap();
    let _ = cell.push(&mut VecDeque::from([piece]), 0).unwrap();
  }
  // The second has joined the first, and the third both of them.
  assert_eq!(was_free.try_iter().collect::<Vec<_>>(), [true; 3]);
  assert_eq!(take(&cell, 1).0.concat(), b"smallsmallsmall");
}

#[test]
fn inbox_shrink_to_fit_releases_empty_buffer_and_keeps_queued_items() {
  let inbox: Inbox<u32> = Inbox::new();
  assert!(!inbox.has_spare_capacity());

  // Pushing and taking twice populates capacity in both `into` and the inbox's own queue.
  let mut into = Vec::new();
  inbox.push(1, None).unwrap();
  inbox.take(&mut into);
  assert_eq!(into, [1]);
  into.clear();
  assert!(!inbox.has_spare_capacity());

  inbox.push(2, None).unwrap();
  inbox.take(&mut into);
  assert_eq!(into, [2]);
  into.clear();
  assert!(inbox.has_spare_capacity());

  inbox.shrink_to_fit();
  assert!(!inbox.has_spare_capacity());
  inbox
    .queue
    .with(|queue| assert_eq!(queue.items.capacity(), 0));

  // Queued items are left intact when `shrink_to_fit` runs while non-empty.
  inbox.push(3, None).unwrap();
  assert!(!inbox.has_spare_capacity());
  inbox.shrink_to_fit();
  inbox.take(&mut into);
  assert_eq!(into, [3]);
}
