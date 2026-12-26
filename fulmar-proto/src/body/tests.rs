use super::*;
use crate::{
  Closed, Request,
  testing::{fixed, run, task},
};
use proptest::{collection::vec, prelude::*, sample::select};
use std::{
  collections::VecDeque,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::Waker,
};

/// What a source has been told, and asked for.
#[derive(Default)]
struct Calls {
  polls: AtomicUsize,
  trailers: AtomicUsize,
  completed: AtomicUsize,
  abandoned: AtomicUsize,
}

impl Calls {
  /// How often it was completed, and how often abandoned.
  fn ends(&self) -> (usize, usize) {
    let count = |count: &AtomicUsize| count.load(Ordering::Relaxed);
    (count(&self.completed), count(&self.abandoned))
  }
}

/// A source that does what it was told to.
struct Script {
  /// `None`: it is not ready, once.
  steps: VecDeque<Option<Bytes>>,
  is_direct: bool,
  has_length: bool,
  fails: bool,
  calls: Arc<Calls>,
}

impl Script {
  fn new(steps: &[Option<&'static [u8]>]) -> Self {
    Self {
      steps: steps.iter().map(|step| step.map(fixed)).collect(),
      is_direct: false,
      has_length: false,
      fails: false,
      calls: Arc::default(),
    }
  }

  fn into_body(self) -> (Body, Arc<Calls>) {
    let calls = self.calls.clone();
    (Body::from_source(Box::new(self)), calls)
  }
}

fn failure() -> Error {
  Error::new(ErrorKind::Reset, RetryClass::Unknown).with_code(8)
}

/// The trailers that every source and every sender of these tests has.
fn trailers() -> Fields {
  let mut trailers = Fields::new();
  trailers.append("x-checksum", "1").unwrap();
  trailers
}

impl BodySource for Script {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    self.calls.polls.fetch_add(1, Ordering::Relaxed);
    match self.steps.pop_front() {
      Some(Some(data)) => Poll::Ready(Some(Ok(data))),
      Some(None) => {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
      None if self.fails => Poll::Ready(Some(Err(failure()))),
      None => Poll::Ready(None),
    }
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    if self.is_direct { Some(self) } else { None }
  }

  fn length(&self) -> BodyLength {
    if self.has_length {
      let chunks = self.steps.iter().flatten();
      BodyLength::Exact(chunks.map(|data| data.len() as u64).sum())
    } else {
      BodyLength::Unknown
    }
  }

  fn trailers(&mut self) -> Option<Fields> {
    assert_eq!(self.calls.ends(), (0, 0), "too late for trailers");
    self.calls.trailers.fetch_add(1, Ordering::Relaxed);
    Some(trailers())
  }

  fn complete(self: Box<Self>) {
    self.calls.completed.fetch_add(1, Ordering::Relaxed);
  }

  fn abandon(self: Box<Self>) {
    self.calls.abandoned.fetch_add(1, Ordering::Relaxed);
  }
}

impl DirectRead for Script {
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    assert!(!into.is_empty());
    loop {
      match ready!(self.poll_data(cx)) {
        // 0 would be the end.
        Some(Ok(data)) if data.is_empty() => {}
        Some(Ok(data)) => {
          let len = data.len().min(into.len());
          into[..len].copy_from_slice(&data[..len]);
          if len < data.len() {
            self.steps.push_front(Some(data.slice(len..)));
          }
          return Poll::Ready(Ok(len));
        }
        Some(Err(error)) => return Poll::Ready(Err(error)),
        None => return Poll::Ready(Ok(0)),
      }
    }
  }
}

/// The kinds of a body that have the same bytes.
#[derive(Clone, Copy, Debug)]
enum Kind {
  Known,
  Channel,
  Chunks,
  Direct,
  /// Taken apart, and put together as a source.
  Again,
}

const KINDS: [Kind; 5] = [
  Kind::Known,
  Kind::Channel,
  Kind::Chunks,
  Kind::Direct,
  Kind::Again,
];

fn body_of(kind: Kind, steps: &[Option<Vec<u8>>], has_length: bool) -> Body {
  let steps = steps.iter().cloned().map(|step| step.map(Bytes::from));
  match kind {
    Kind::Known => {
      let all: Vec<u8> = steps.flatten().flat_map(|data| data.to_vec()).collect();
      Body::full_with_trailers(all, trailers())
    }
    Kind::Channel => {
      let (mut sender, body) = Body::channel(usize::MAX);
      for data in steps.flatten() {
        run(sender.send(data)).unwrap();
      }
      sender.finish(Some(trailers()));
      body
    }
    Kind::Chunks | Kind::Direct | Kind::Again => {
      let body = Body::from_source(Box::new(Script {
        steps: steps.collect(),
        is_direct: !matches!(kind, Kind::Chunks),
        has_length,
        fails: false,
        calls: Arc::default(),
      }));
      match kind {
        Kind::Again => Body::from_source(body.into_parts().into_source()),
        _ => body,
      }
    }
  }
}

/// How to read a body on.
#[derive(Clone, Copy, Debug)]
enum Way {
  Data,
  Read(usize),
  /// Take it apart, and go on with what comes out.
  Parts,
}

fn way() -> impl Strategy<Value = Way> {
  prop_oneof![
    3 => Just(Way::Data),
    6 => select(vec![0, 1, 7, 65_536]).prop_map(Way::Read),
    1 => Just(Way::Parts),
  ]
}

/// Reads to the end, in these ways and over again.
async fn read_out(mut body: Body, ways: &[Way]) -> (Vec<u8>, Option<Fields>) {
  let mut all = Vec::new();
  let mut into = vec![0; 65_536];
  // Each time that it is taken apart it can be wrapped once more, so that is for the first round.
  let again = ways.iter().filter(|way| !matches!(way, Way::Parts));
  for way in ways.iter().chain(again.cycle()) {
    let is_known = body.length();
    let before = all.len();
    match *way {
      Way::Data => match body.data().await {
        Some(data) => {
          let data = data.unwrap();
          assert!(!data.is_empty());
          all.extend_from_slice(&data);
        }
        None => break,
      },
      Way::Read(0) => assert_eq!(body.read(&mut []).await.unwrap(), 0),
      Way::Read(len) => match body.read(&mut into[..len]).await.unwrap() {
        0 => break,
        read => all.extend_from_slice(&into[..read]),
      },
      Way::Parts => body = Body::from_source(body.into_parts().into_source()),
    }
    if let (BodyLength::Exact(before_it), BodyLength::Exact(after_it)) = (is_known, body.length()) {
      assert_eq!(before_it - after_it, (all.len() - before) as u64);
    }
  }
  assert!(body.is_end());
  let trailers = body.trailers();
  assert!(body.trailers().is_none(), "they come once");
  assert!(body.data().await.is_none());
  (all, trailers)
}

/// Chunks of any size, with a `None` where the source is not ready. The bytes count on through all of
/// them, so one that is lost, or comes twice, shows.
fn steps() -> impl Strategy<Value = Vec<Option<Vec<u8>>>> {
  let len = prop_oneof![
    1 => Just(None),
    1 => Just(Some(0)),
    4 => (1..40usize).prop_map(Some),
    1 => (60_000..70_000usize).prop_map(Some),
  ];
  vec(len, 0..8).prop_map(|steps| {
    let mut bytes = (0..=250u8).cycle();
    let mut chunk = |len| bytes.by_ref().take(len).collect();
    steps.into_iter().map(|len| len.map(&mut chunk)).collect()
  })
}

proptest! {
  #[test]
  fn every_way_of_reading_gives_the_same_bytes(
    steps in steps(),
    ways in vec(way(), 1..8).prop_map(|mut ways| {
      // Something in it has to go on.
      ways.push(Way::Read(7));
      ways
    }),
    has_length in any::<bool>(),
  ) {
    let expected: Vec<u8> = steps.iter().flatten().flatten().copied().collect();
    for kind in KINDS {
      let body = || body_of(kind, &steps, has_length);
      let (all, end) = run(read_out(body(), &ways));
      assert!(all == expected, "{kind:?}");
      assert_eq!(end.unwrap().get("x-checksum"), Some(&b"1"[..]));
      assert!(run(body().collect(expected.len())).unwrap() == expected, "{kind:?}");

      // What was read before is not there any more, and the rest is.
      let mut body = body();
      let mut first = [0; 5];
      let read = run(body.read(&mut first)).unwrap();
      let rest = run(body.collect(usize::MAX >> 1)).unwrap();
      assert!([&first[..read], &rest].concat() == expected, "{kind:?}");
    }
  }
}

#[test]
fn complete_and_abandon_are_called_once() {
  let steps = [Some(&b"ab"[..]), None, Some(b""), Some(b"cde"), None];
  for is_direct in [false, true] {
    let script = || Script {
      is_direct,
      ..Script::new(&steps)
    };
    // To the end.
    let (mut body, calls) = script().into_body();
    let mut all = Vec::new();
    let mut into = [0; 3];
    loop {
      let read = run(body.read(&mut into)).unwrap();
      all.extend_from_slice(&into[..read]);
      if read == 0 {
        break;
      }
      assert_eq!(calls.ends(), (0, 0));
    }
    assert_eq!((all.as_slice(), calls.ends()), (&b"abcde"[..], (1, 0)));
    assert_eq!(run(body.read(&mut into)).unwrap(), 0);
    drop(body);
    assert_eq!(calls.ends(), (1, 0));

    // Dropped at every step before that.
    for polls in 0..steps.len() {
      let (mut body, calls) = script().into_body();
      let (_, waker) = task();
      let mut cx = Context::from_waker(&waker);
      for _ in 0..polls {
        let _ = body.poll_read(&mut cx, &mut into);
      }
      assert_eq!(calls.ends(), (0, 0), "{polls}");
      drop(body);
      assert_eq!(calls.ends(), (0, 1), "{polls}");
    }

    // After an error, at once.
    let mut failing = script();
    failing.fails = true;
    let (mut body, calls) = failing.into_body();
    while run(body.read(&mut into)).is_ok() {}
    assert_eq!(calls.ends(), (0, 1));
    drop(body);
    assert_eq!(calls.ends(), (0, 1));

    // Taken apart, it is the caller's.
    let (body, calls) = script().into_body();
    let BodyParts::Source(source) = body.into_parts() else {
      panic!("it is a source");
    };
    assert_eq!(calls.ends(), (0, 0));
    source.abandon();
    assert_eq!(calls.ends(), (0, 1));

    // With bytes that were kept the source is wrapped, and hears the same.
    let (mut body, calls) = Script::new(&steps).into_body();
    assert_eq!(run(body.read(&mut [0])).unwrap(), 1);
    drop(body.into_parts());
    assert_eq!(calls.ends(), (0, 1));

    // `collect` and `discard`: at the end, over a limit, and dropped while they wait.
    let (body, calls) = script().into_body();
    assert_eq!(run(body.collect(5)).unwrap(), b"abcde");
    assert_eq!(calls.ends(), (1, 0));
    let (body, calls) = script().into_body();
    assert!(run(body.collect(4)).is_err());
    assert_eq!(calls.ends(), (0, 1));
    let (body, calls) = script().into_body();
    run(body.discard(5)).unwrap();
    assert_eq!(calls.ends(), (1, 0));
    let (body, calls) = script().into_body();
    let (_, waker) = task();
    let mut collect = Box::pin(body.collect(5));
    assert!(
      collect
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending()
    );
    drop(collect);
    assert_eq!(calls.ends(), (0, 1));
  }
}

#[test]
fn trailers_are_taken_before_complete() {
  let (mut body, calls) = Script::new(&[Some(b"a")]).into_body();
  assert!(run(body.data()).is_some());
  // Not before the end, although nothing more comes.
  assert!(body.trailers().is_none());
  assert!(run(body.data()).is_none());
  assert_eq!(calls.ends(), (1, 0));
  assert_eq!(calls.trailers.load(Ordering::Relaxed), 1);
  assert_eq!(body.trailers().map(|trailers| trailers.len()), Some(1));
  assert!(body.trailers().is_none());

  let mut body = Body::full_with_trailers(fixed(b"a"), trailers());
  assert!(body.trailers().is_none());
  assert!(run(body.data()).is_some());
  assert!(body.trailers().is_some());
}

#[test]
fn an_error_stays() {
  let check = |mut body: Body| {
    assert_eq!(run(body.data()).unwrap().unwrap(), "ab");
    for _ in 0..3 {
      let error = run(body.data()).unwrap().unwrap_err();
      assert_eq!((error.kind(), error.code()), (ErrorKind::Reset, Some(8)));
      let error = run(body.read(&mut [0; 4])).unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Reset);
      assert!(!body.is_end());
      assert!(body.trailers().is_none());
    }
    // Neither does taking it apart make it an end.
    let mut again = Body::from_source(body.into_parts().into_source());
    assert_eq!(
      run(again.data()).unwrap().unwrap_err().kind(),
      ErrorKind::Reset
    );
    assert_eq!(run(again.collect(9)).unwrap_err().kind(), ErrorKind::Reset);
  };
  for is_direct in [false, true] {
    let mut script = Script::new(&[Some(b"ab")]);
    (script.fails, script.is_direct) = (true, is_direct);
    check(script.into_body().0);
  }
  let (mut sender, body) = Body::channel(9);
  run(sender.send(fixed(b"ab"))).unwrap();
  sender.fail(failure());
  check(body);
}

#[test]
fn no_empty_chunk_comes_out() {
  let empty = vec![Some(&b""[..]); EMPTY_CHUNKS - 1];
  let (mut body, calls) = Script::new(&[&empty[..], &[Some(b"a")]].concat()).into_body();
  let (bell, waker) = task();
  let mut cx = Context::from_waker(&waker);
  assert!(body.poll_data(&mut cx).is_ready());
  assert_eq!(calls.polls.load(Ordering::Relaxed), EMPTY_CHUNKS);

  // One more, and other tasks get their turn.
  let empty = vec![Some(&b""[..]); EMPTY_CHUNKS];
  let (mut body, calls) = Script::new(&[&empty[..], &[Some(b"a")]].concat()).into_body();
  assert!(body.poll_data(&mut cx).is_pending());
  assert_eq!(calls.polls.load(Ordering::Relaxed), EMPTY_CHUNKS);
  assert!(bell.has_rung());
  assert!(body.poll_data(&mut cx).is_ready());
}

#[test]
fn limits_are_exact() {
  const LEN: usize = 100_000;
  let steps = [Some(vec![1; 30_000]), None, Some(vec![2; LEN - 30_000])];
  let is_refused = |error: Error| error.kind() == ErrorKind::Refused(Limit::Collect);
  for kind in KINDS {
    for has_length in [false, true] {
      let body = || body_of(kind, &steps, has_length);
      assert_eq!(run(body().collect(LEN)).unwrap().len(), LEN, "{kind:?}");
      assert_eq!(run(body().collect(LEN + 1)).unwrap().len(), LEN);
      assert!(is_refused(run(body().collect(LEN - 1)).unwrap_err()));
      assert!(is_refused(run(body().collect(0)).unwrap_err()));
      let len = LEN as u64;
      assert!(run(body().discard(len)).is_ok(), "{kind:?}");
      assert!(run(body().discard(len + 1)).is_ok());
      assert!(is_refused(run(body().discard(len - 1)).unwrap_err()));
      assert!(is_refused(run(body().discard(0)).unwrap_err()));
    }
    assert_eq!(run(body_of(kind, &[], false).collect(0)).unwrap(), []);
    assert!(run(body_of(kind, &[], false).discard(0)).is_ok());
  }
}

/// A source that gathers by itself, or cannot.
struct Gathers {
  answer: Option<Vec<u8>>,
  left: Script,
}

impl BodySource for Gathers {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    assert!(self.answer.is_none(), "it can do that by itself");
    self.left.poll_data(cx)
  }

  fn poll_collect(
    &mut self,
    cx: &mut Context<'_>,
    _: usize,
  ) -> Option<Poll<Result<Vec<u8>, Error>>> {
    if let Some(None) = self.left.steps.front() {
      self.left.steps.pop_front();
      cx.waker().wake_by_ref();
      return Some(Poll::Pending);
    }
    self.answer.clone().map(|all| Poll::Ready(Ok(all)))
  }

  fn complete(self: Box<Self>) {
    Box::new(self.left).complete();
  }

  fn abandon(self: Box<Self>) {
    Box::new(self.left).abandon();
  }
}

#[test]
fn collect_asks_the_source_first() {
  let body = |answer: Option<&[u8]>| {
    let left = Script::new(&[None, Some(b"ab"), Some(b"c")]);
    let calls = left.calls.clone();
    let answer = answer.map(<[u8]>::to_vec);
    (Body::from_source(Box::new(Gathers { answer, left })), calls)
  };
  let (whole, calls) = body(Some(b"xyz"));
  assert_eq!(run(whole.collect(3)).unwrap(), b"xyz");
  assert_eq!(calls.ends(), (1, 0));
  // A source that forgets the limit is no way around it.
  let (whole, calls) = body(Some(b"xyz"));
  assert!(run(whole.collect(2)).is_err());
  assert_eq!(calls.ends(), (0, 1));
  // One that cannot is read chunk by chunk.
  let (chunks, calls) = body(None);
  assert_eq!(run(chunks.collect(3)).unwrap(), b"abc");
  assert_eq!(calls.ends(), (1, 0));
}

#[test]
fn collect_does_not_copy_known_bytes() {
  let data = vec![7u8; 1_000];
  let memory = data.as_ptr();
  let all = run(Body::from(data).collect(1_000)).unwrap();
  assert_eq!((all.as_ptr(), all.len()), (memory, 1_000));
}

#[test]
fn into_parts_gives_the_kept_bytes_first() {
  let steps = [Some(b"abcdef".to_vec()), None, Some(b"gh".to_vec())];
  for kind in KINDS {
    let mut body = body_of(kind, &steps, true);
    let mut into = [0; 4];
    assert_eq!(run(body.read(&mut into)).unwrap(), 4);
    let mut rest = match body.into_parts() {
      BodyParts::Known { data, trailers } => {
        assert!(matches!(kind, Kind::Known));
        assert_eq!(data, "efgh");
        assert!(trailers.is_some());
        continue;
      }
      BodyParts::Channel(receiver) => {
        assert!(matches!(kind, Kind::Channel));
        Body::with_rest(Rest::Channel(receiver))
      }
      BodyParts::Source(source) => Body::from_source(source),
    };
    let first = run(rest.data()).unwrap().unwrap();
    assert_eq!(first, "ef", "{kind:?}");
    assert_eq!(run(rest.collect(9)).unwrap(), b"gh");
  }
}

#[test]
fn known_bodies_know_their_end() {
  let mut body = Body::from("abcde");
  assert_eq!(body.length(), BodyLength::Exact(5));
  assert_eq!(run(body.read(&mut [0; 2])).unwrap(), 2);
  assert_eq!(
    (body.length(), body.is_end()),
    (BodyLength::Exact(3), false)
  );
  assert_eq!(run(body.data()).unwrap().unwrap(), "cde");
  assert_eq!((body.length(), body.is_end()), (BodyLength::Exact(0), true));
  assert!(run(body.data()).is_none());
  assert!(body.is_end());

  // A source that is used up is at its end, but not over.
  let mut script = Script::new(&[Some(b"ab"), Some(b"c")]);
  script.has_length = true;
  let (mut body, calls) = script.into_body();
  assert_eq!(body.length(), BodyLength::Exact(3));
  assert_eq!(run(body.read(&mut [0; 1])).unwrap(), 1);
  assert_eq!(body.length(), BodyLength::Exact(2));
  assert!(run(body.data()).is_some() && run(body.data()).is_some());
  assert!(body.is_end());
  drop(body);
  assert_eq!(calls.ends(), (0, 1));

  // A channel knows it when its sender has finished without trailers.
  let (mut sender, body) = Body::channel(1);
  run(sender.send(fixed(b"abc"))).unwrap();
  assert_eq!(body.length(), BodyLength::Unknown);
  sender.finish(None);
  assert_eq!(body.length(), BodyLength::Exact(3));

  // A finished channel with trailers stays unknown so drivers frame it for trailers,
  // and keeps its channel representation across `into_parts()` -> `Body::from`.
  let (mut sender, body) = Body::channel(1);
  run(sender.send(fixed(b"abc"))).unwrap();
  sender.finish(Some(trailers()));
  assert_eq!(body.length(), BodyLength::Unknown);
  let rebuilt = Body::from(body.into_parts());
  assert_eq!(rebuilt.length(), BodyLength::Unknown);
  assert!(matches!(rebuilt.into_parts(), BodyParts::Channel(_)));

  let (_, body) = Body::channel(1);
  assert_eq!((body.length(), body.is_end()), (BodyLength::Unknown, false));
}

/// Polls a future once, and says whether it is ready.
fn step<F: Future + Unpin>(future: &mut F, waker: &Waker) -> Poll<F::Output> {
  std::pin::Pin::new(future).poll(&mut Context::from_waker(waker))
}

#[test]
fn the_channel_holds_its_reader_and_its_writer() {
  let (reader_bell, reader) = task();
  let (sender_bell, sender_waker) = task();
  let chunk = |len| Bytes::from(vec![1u8; len]);
  for (most, large) in [(4, 9), (0, 1)] {
    let (mut sender, mut body) = Body::channel(most);
    let mut cx = Context::from_waker(&reader);
    assert!(body.poll_data(&mut cx).is_pending());
    // A chunk of any size goes in if none is there, and wakes the reader.
    assert_eq!(
      step(&mut Box::pin(sender.send(chunk(large))), &sender_waker),
      Poll::Ready(Ok(()))
    );
    assert!(reader_bell.has_rung());
    let mut second = Box::pin(sender.send(chunk(1)));
    assert_eq!(step(&mut second, &sender_waker), Poll::Pending);
    assert!(!sender_bell.has_rung());
    assert!(body.poll_data(&mut cx).is_ready());
    assert!(sender_bell.has_rung());
    assert_eq!(step(&mut second, &sender_waker), Poll::Ready(Ok(())));
  }

  // Up to the mark, at it, and below it again.
  let (mut sender, mut body) = Body::channel(4);
  let mut cx = Context::from_waker(&reader);
  for len in [2, 1, 3] {
    assert!(step(&mut Box::pin(sender.send(chunk(len))), &sender_waker).is_ready());
  }
  {
    let mut waits = Box::pin(sender.send(chunk(1)));
    assert!(step(&mut waits, &sender_waker).is_pending());
    assert!(body.poll_data(&mut cx).is_ready());
    assert!(!sender_bell.has_rung(), "4 bytes still wait");
    assert!(body.poll_data(&mut cx).is_ready());
    assert!(sender_bell.has_rung());
    // It is dropped, and so nothing of it is sent.
  }
  sender.finish(None);
  assert_eq!(body.length(), BodyLength::Exact(3));
}

#[test]
fn either_end_may_go_at_any_step() {
  let (bell, waker) = task();
  let mut cx = Context::from_waker(&waker);

  // The reader goes: before anything, while `send` waits, and while `closed` does.
  let (mut sender, body) = Body::channel(1);
  drop(body);
  assert_eq!(run(sender.send(fixed(b"a"))), Err(Closed));
  assert_eq!(run(sender.send(Bytes::new())), Err(Closed));
  run(sender.closed());
  let (mut sender, body) = Body::channel(1);
  run(sender.send(fixed(b"a"))).unwrap();
  let mut waits = Box::pin(sender.send(fixed(b"b")));
  assert!(step(&mut waits, &waker).is_pending());
  drop(body);
  assert!(bell.has_rung());
  assert_eq!(step(&mut waits, &waker), Poll::Ready(Err(Closed)));
  let (mut sender, mut body) = Body::channel(1);
  run(sender.send(fixed(b"a"))).unwrap();
  let mut closed = Box::pin(sender.closed());
  assert!(step(&mut closed, &waker).is_pending());
  // To read is no reason to wake it.
  assert!(run(body.data()).is_some());
  assert!(!bell.has_rung());
  drop(body);
  assert!(bell.has_rung());
  assert!(step(&mut closed, &waker).is_ready());

  // The sender goes: with chunks that wait, and while the reader does.
  let (mut sender, mut body) = Body::channel(1);
  run(sender.send(fixed(b"a"))).unwrap();
  drop(sender);
  assert_eq!(run(body.data()).unwrap().unwrap(), "a");
  let error = run(body.data()).unwrap().unwrap_err();
  assert_eq!(error.kind(), ErrorKind::BodySource);
  assert_eq!(error.retry_class(), RetryClass::Unknown);
  let (sender, mut body) = Body::channel(1);
  assert!(body.poll_data(&mut cx).is_pending());
  drop(sender);
  assert!(bell.has_rung());
  assert!(run(body.data()).unwrap().is_err());
  let (sender, mut body) = Body::channel(1);
  assert!(body.poll_data(&mut cx).is_pending());
  sender.finish(None);
  assert!(bell.has_rung());
  assert!(run(body.data()).is_none());
}

/// A waker holds the memory of its task.
#[test]
fn a_half_that_is_gone_leaves_no_waker() {
  let (bell, waker) = task();
  let mut cx = Context::from_waker(&waker);
  let own = Arc::strong_count(&bell);

  // The reader has slept, and the sender lives on.
  let (sender, mut body) = Body::channel(1);
  assert!(body.poll_data(&mut cx).is_pending());
  assert!(Arc::strong_count(&bell) > own);
  drop(body);
  assert_eq!(Arc::strong_count(&bell), own);
  drop(sender);

  // A `send` and a `closed` have slept and were dropped, and the reader lives on.
  let (mut sender, body) = Body::channel(1);
  run(sender.send(fixed(b"a"))).unwrap();
  assert!(step(&mut Box::pin(sender.send(fixed(b"b"))), &waker).is_pending());
  assert!(step(&mut Box::pin(sender.closed()), &waker).is_pending());
  assert!(Arc::strong_count(&bell) > own);
  sender.finish(None);
  assert_eq!(Arc::strong_count(&bell), own);
  drop(body);

  // `poll_failed` parks a waker and releases it on clean end and receiver drop.
  let (sender, body) = Body::channel(1);
  let BodyParts::Channel(mut rx) = body.into_parts() else {
    panic!("channel");
  };
  assert!(rx.poll_failed(&mut cx).is_pending());
  assert!(Arc::strong_count(&bell) > own);
  drop(rx);
  assert_eq!(Arc::strong_count(&bell), own);
  drop(sender);
}

#[test]
fn poll_failed_wakes_only_on_sender_failure() {
  let (bell, waker) = task();
  let mut cx = Context::from_waker(&waker);

  // Chunks and `finish()` must NOT wake `poll_failed`.
  let (mut sender, body) = Body::channel(16);
  let BodyParts::Channel(mut rx) = body.into_parts() else {
    panic!("channel");
  };
  assert!(rx.poll_failed(&mut cx).is_pending());
  run(sender.send(fixed(b"hello"))).unwrap();
  assert!(!bell.has_rung(), "chunk push must not wake poll_failed");
  assert!(rx.poll_failed(&mut cx).is_pending());
  sender.finish(None);
  assert!(!bell.has_rung(), "finish() must not wake poll_failed");
  assert!(rx.poll_failed(&mut cx).is_pending());

  // Dropping `BodySender` without `finish()` wakes `poll_failed` with `BodySource`.
  let (mut sender, body) = Body::channel(16);
  let BodyParts::Channel(mut rx) = body.into_parts() else {
    panic!("channel");
  };
  run(sender.send(fixed(b"queued"))).unwrap();
  assert!(rx.poll_failed(&mut cx).is_pending());
  drop(sender);
  assert!(bell.has_rung(), "dropped sender must wake poll_failed");
  let Poll::Ready(err) = rx.poll_failed(&mut cx) else {
    panic!("poll_failed must be ready after drop");
  };
  assert_eq!(err.kind(), ErrorKind::BodySource);
  assert_eq!(err.retry_class(), RetryClass::Unknown);

  // Explicit `fail(err)` wakes `poll_failed` with that error.
  let (mut sender, body) = Body::channel(16);
  let BodyParts::Channel(mut rx) = body.into_parts() else {
    panic!("channel");
  };
  run(sender.send(fixed(b"queued"))).unwrap();
  assert!(rx.poll_failed(&mut cx).is_pending());
  sender.fail(failure());
  assert!(bell.has_rung(), "fail() must wake poll_failed");
  let Poll::Ready(err) = rx.poll_failed(&mut cx) else {
    panic!("poll_failed must be ready after fail()");
  };
  assert_eq!(err.kind(), ErrorKind::Reset);
  assert_eq!(err.code(), Some(8));
}

#[test]
fn body_is_send_and_sync() {
  fn check<T: Send + Sync + Unpin + 'static>() {}
  fn sends<T: Send>(_: T) {}
  check::<Body>();
  check::<Request>();
  check::<BodySender>();
  check::<BodyReceiver>();
  let request = Request::get("https://h/").unwrap();
  sends(&request);
  let mut body = Body::empty();
  sends(body.data());
  sends(body.read(&mut []));
  sends(body.collect(1));
  sends(Body::empty().discard(1));
}

#[test]
fn a_stream_has_no_second_copy() {
  let request = |body: Body| Request::post("https://h/").unwrap().with_body(body);
  assert!(request(Body::from("a")).try_clone().is_some());
  assert!(request(Body::channel(1).1).try_clone().is_none());
  assert!(
    request(Script::new(&[]).into_body().0)
      .try_clone()
      .is_none()
  );
}

#[test]
fn a_body_prints_no_byte_of_itself() {
  let bodies = [
    Body::full_with_trailers(fixed(b"a secret"), trailers()),
    Script::new(&[Some(b"a secret")]).into_body().0,
    body_of(Kind::Channel, &[Some(b"a secret".to_vec())], false),
  ];
  for body in bodies {
    let mut text = format!("{body:?} {body:#?}");
    text += &format!("{:?}", body.into_parts());
    assert!(
      !text.contains("secret") && !text.contains("checksum"),
      "{text}"
    );
  }
}
