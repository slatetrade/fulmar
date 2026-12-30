//! What becomes of a dial when its request goes.

use super::*;
use crate::{pool::checkout::LATE, testing::CountingRuntime};
use fulmar_proto::pool::PoolStats;
use tokio::{
  runtime::{Builder, Runtime},
  time::sleep,
};

type Pool = PoolCore<RuntimeTasks<TokioRuntime>, MockProto>;
type Made = Result<Established<MockProto>, Error>;
/// What a dial waits for. The dial has one handle to it, and the test has the other one.
type Dial = Arc<Gate<Made>>;

/// A pool that speaks to no origin yet. Each of `dials` is what one connection waits for, in this
/// order.
fn new_pool(limits: PoolLimits, only_exclusive: bool, dials: &[&Dial]) -> (Pool, Arc<MockCounts>) {
  let counts = MockCounts::new();
  let proto = MockProto {
    only_exclusive,
    counts: Arc::clone(&counts),
    script: Mutex::new(VecDeque::new()),
    default_shared: None,
  };
  for dial in dials {
    proto.push_gated(Arc::clone(dial));
  }
  let timeouts = Timeouts::client().with_pool_wait(None);
  (Pool::new(proto, limits, &timeouts), counts)
}

fn is_under_way(dial: &Dial) -> bool {
  Arc::strong_count(dial) > 1
}

fn exclusive(ctrl: &Arc<MockExclusiveCtrl>) -> Made {
  Ok(Established::Exclusive(MockExclusive::new(Arc::clone(ctrl))))
}

fn shared(ctrl: &Arc<MockSharedCtrl>) -> Made {
  Ok(Established::Shared(MockShared::new(Arc::clone(ctrl))))
}

fn failed() -> Made {
  Err(Error::new(ErrorKind::Tls, RetryClass::Unprocessed))
}

/// Polls a request once. Nobody hears if something happens to it.
fn poll_once<F: Future + ?Sized>(request: Pin<&mut F>) -> Poll<F::Output> {
  request.poll(&mut Context::from_waker(Waker::noop()))
}

/// A request dials, and goes.
fn dial_and_go(pool: &Pool, to: &Origin, want: Want) {
  let request = pin!(pool.checkout(to, want));
  assert!(poll_once(request).is_pending());
}

type Request = tokio::task::JoinHandle<Result<Lease<MockProto>, Error>>;

/// A request that waits for as long as it takes.
fn request(pool: &Pool, to: &Origin) -> Request {
  let (pool, to) = (pool.clone(), to.clone());
  tokio::spawn(async move { pool.checkout(&to, Want::new()).await })
}

/// The number of the connection that a request has got, and whether it was used before.
async fn got(request: Request) -> (usize, bool) {
  match request.await.unwrap().unwrap() {
    Lease::Exclusive { connection, home } => (connection.ctrl.id, home.is_reused()),
    Lease::Shared { connection, reused } => (connection.id(), reused),
  }
}

/// Nothing is left of a pool: no connection, no dial, and no permit.
async fn assert_all_is_closed(pool: Pool, counts: &MockCounts, dials: &[&Dial]) {
  let permits = Arc::clone(&pool.inner.permits);
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
  assert!(dials.iter().all(|dial| !is_under_way(dial)));
  assert_eq!(permits.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_late_dial_brings_an_exclusive_connection() {
  let to = origin("late-exclusive.example");

  // Nobody waits: it is idle, and the next request takes it.
  let dial = Gate::new();
  let (pool, counts) = new_pool(PoolLimits::default(), false, &[&dial]);
  dial_and_go(&pool, &to, Want::new());
  yield_many().await;
  assert_eq!(pool.stats(), PoolStats::default().with_dialing(1));
  let made = MockExclusiveCtrl::new(Arc::clone(&counts));
  dial.send(exclusive(&made));
  yield_many().await;
  assert_eq!(pool.stats(), PoolStats::default().with_idle(1));
  assert_eq!(pool.inner.permits.used(), 1);
  assert_eq!(got(request(&pool, &to)).await, (made.id, true));
  assert_eq!(counts.dials(), 1);
  assert_all_is_closed(pool, &counts, &[&dial]).await;

  // The next request dials itself, and has the one that comes first. Nobody has used it.
  let dials = [Gate::new(), Gate::new()];
  let (pool, counts) = new_pool(PoolLimits::default(), true, &[&dials[0], &dials[1]]);
  dial_and_go(&pool, &to, Want::new());
  let next = request(&pool, &to);
  yield_many().await;
  assert_eq!(counts.dials(), 2);
  let made = MockExclusiveCtrl::new(Arc::clone(&counts));
  dials[0].send(exclusive(&made));
  assert_eq!(got(next).await, (made.id, false));
  // Its own dial is not a late one, and does not end with the pool.
  dials[1].send(failed());
  yield_many().await;
  assert_all_is_closed(pool, &counts, &[&dials[0], &dials[1]]).await;

  // The peer has closed it before anybody could have it. That is a failure, and nobody hears of it.
  let dials = [Gate::new(), Gate::new()];
  let (pool, counts) = new_pool(PoolLimits::default(), true, &[&dials[0], &dials[1]]);
  dial_and_go(&pool, &to, Want::new());
  let next = request(&pool, &to);
  yield_many().await;
  let dead = MockExclusiveCtrl::new(Arc::clone(&counts));
  dead.spoil_silently();
  dials[0].send(exclusive(&dead));
  yield_many().await;
  assert!(dead.is_closed());
  assert_eq!(pool.stats(), PoolStats::default().with_dialing(1));
  let made = MockExclusiveCtrl::new(Arc::clone(&counts));
  dials[1].send(exclusive(&made));
  assert_eq!(got(next).await, (made.id, false));
  assert_all_is_closed(pool, &counts, &[&dials[0], &dials[1]]).await;
}

#[tokio::test(start_paused = true)]
async fn a_late_dial_brings_a_shared_connection() {
  let to = origin("late-shared.example");
  let dials = [Gate::new(), Gate::new()];
  let (pool, counts) = new_pool(PoolLimits::default(), false, &[&dials[0], &dials[1]]);
  dial_and_go(&pool, &to, Want::new());
  // The first one dials as well, and the others wait for that.
  let first = request(&pool, &to);
  yield_many().await;
  let others = [request(&pool, &to), request(&pool, &to)];
  yield_many().await;
  assert_eq!(counts.dials(), 2);
  assert_eq!(
    pool.stats(),
    PoolStats::default().with_dialing(2).with_waiting(2)
  );

  // The late one is first, and is for everybody who waits.
  let [made, second] = [(); 2].map(|()| MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 9));
  dials[0].send(shared(&made));
  for other in others {
    assert_eq!(got(other).await, (made.id, false));
  }
  // So the other one is one too many.
  dials[1].send(shared(&second));
  assert_eq!(got(first).await, (made.id, false));
  yield_many().await;
  assert!(second.is_closed());
  assert_eq!(pool.stats(), PoolStats::default().with_shared(1));
  // The janitor listens to it, as to every other one.
  made.push_change(Change::Ended);
  yield_many().await;
  assert_eq!(pool.stats(), PoolStats::default());
  assert_all_is_closed(pool, &counts, &[&dials[0], &dials[1]]).await;

  // It can be the late one that is one too many.
  let dials = [Gate::new(), Gate::new()];
  let (pool, counts) = new_pool(PoolLimits::default(), false, &[&dials[0], &dials[1]]);
  dial_and_go(&pool, &to, Want::new());
  let first = request(&pool, &to);
  yield_many().await;
  let [made, late] = [(); 2].map(|()| MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 9));
  dials[1].send(shared(&made));
  assert_eq!(got(first).await, (made.id, false));
  dials[0].send(shared(&late));
  yield_many().await;
  assert!(late.is_closed());
  assert_eq!(pool.stats(), PoolStats::default().with_shared(1));
  assert_eq!(pool.inner.permits.used(), 1);
  assert_all_is_closed(pool, &counts, &[&dials[0], &dials[1]]).await;
}

/// Neither of its own error nor of the end of its time.
#[tokio::test(start_paused = true)]
async fn nobody_hears_of_a_late_dial_that_fails() {
  let to = origin("late-failure.example");
  for by_its_clock in [false, true] {
    let dials = [Gate::new(), Gate::new()];
    let (pool, counts) = new_pool(PoolLimits::default(), false, &[&dials[0], &dials[1]]);
    dial_and_go(&pool, &to, Want::new());
    let first = request(&pool, &to);
    yield_many().await;
    let other = request(&pool, &to);
    yield_many().await;

    if by_its_clock {
      sleep(LATE - Duration::from_millis(1)).await;
      assert!(is_under_way(&dials[0]));
      sleep(Duration::from_millis(2)).await;
    } else {
      dials[0].send(failed());
    }
    yield_many().await;
    assert!(!is_under_way(&dials[0]), "by its clock: {by_its_clock}");
    let stats = PoolStats::default().with_dialing(1).with_waiting(1);
    assert_eq!(pool.stats(), stats, "by its clock: {by_its_clock}");
    assert_eq!(pool.inner.permits.used(), 1);

    let made = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 9);
    dials[1].send(shared(&made));
    assert_eq!(got(first).await, (made.id, false));
    assert_eq!(got(other).await, (made.id, false));
    assert_eq!(counts.dials(), 2);
    assert_all_is_closed(pool, &counts, &[&dials[0], &dials[1]]).await;
  }
}

#[tokio::test(start_paused = true)]
async fn how_many_dials_go_on() {
  let to = origin("late-limits.example");
  let http1 = Want::new().with_at_most(Version::Http11);
  let places = |places| PoolLimits::default().with_max_connections_per_origin(places);
  // The limits, the requests that dial and go, and which of their dials go on.
  let any = Want::new();
  for (limits, wants, go_on) in [
    // Two of a kind.
    (places(9), vec![any, any, any], vec![true, true, false]),
    (
      places(9),
      vec![any, http1, any, http1, http1, any],
      vec![true, true, true, true, false, false],
    ),
    // One place has to be left, and so nothing changes for a limit of one connection.
    (places(1), vec![any], vec![false]),
    (places(2), vec![any, any], vec![true, false]),
    // And one permit, for whatever origin.
    (
      places(9).with_max_connections(1),
      vec![any, any],
      vec![false, false],
    ),
    (
      places(9).with_max_connections(2),
      vec![any, any],
      vec![true, false],
    ),
  ] {
    let dials: Vec<Dial> = wants.iter().map(|_| Gate::new()).collect();
    let script: Vec<&Dial> = dials.iter().collect();
    let (pool, counts) = new_pool(limits, false, &script);
    for want in wants {
      dial_and_go(&pool, &to, want);
    }
    yield_many().await;
    let under_way: Vec<bool> = dials.iter().map(is_under_way).collect();
    assert_eq!(under_way, go_on, "{limits:?}");
    let late = go_on.iter().filter(|goes_on| **goes_on).count();
    assert_eq!(pool.stats(), PoolStats::default().with_dialing(late));
    assert_eq!(pool.inner.permits.used(), late);
    assert_all_is_closed(pool, &counts, &script).await;
  }
}

/// A request that dials was given a connection, and goes before it knows. Both are for others.
#[tokio::test(start_paused = true)]
async fn a_gift_and_a_dial_are_left_behind() {
  let to = origin("late-gift.example");
  let dials = [Gate::new(), Gate::new()];
  let (pool, counts) = new_pool(PoolLimits::default(), true, &[&dials[0], &dials[1]]);
  let [first, second] = [(); 2].map(|()| MockExclusiveCtrl::new(Arc::clone(&counts)));
  let begun = request(&pool, &to);
  yield_many().await;
  dials[0].send(exclusive(&first));
  let Lease::Exclusive { connection, home } = begun.await.unwrap().unwrap() else {
    panic!("expected an exclusive lease");
  };

  {
    let gone = pin!(pool.checkout(&to, Want::new()));
    assert!(poll_once(gone).is_pending());
    home.park(connection, None);
    assert_eq!(
      pool.stats(),
      PoolStats::default().with_dialing(1).with_busy(1)
    );
  }
  assert_eq!(
    pool.stats(),
    PoolStats::default().with_dialing(1).with_idle(1)
  );
  dials[1].send(exclusive(&second));
  yield_many().await;
  assert_eq!(pool.stats(), PoolStats::default().with_idle(2));
  assert_all_is_closed(pool, &counts, &[&dials[0], &dials[1]]).await;
}

#[tokio::test(start_paused = true)]
async fn the_pool_goes_while_a_late_dial_is_under_way() {
  let to = origin("late-end.example");
  for the_janitor_has_it in [false, true] {
    let dial = Gate::new();
    let (pool, counts) = new_pool(PoolLimits::default(), false, &[&dial]);
    // The janitor has begun, and waits.
    pool.inner.ensure_janitor::<RuntimeTasks<TokioRuntime>>();
    yield_many().await;
    dial_and_go(&pool, &to, Want::new());
    if the_janitor_has_it {
      yield_many().await;
    }
    assert!(is_under_way(&dial));
    assert_all_is_closed(pool, &counts, &[&dial]).await;
  }
}

fn runtime() -> Runtime {
  Builder::new_current_thread().enable_all().build().unwrap()
}

/// On a thread that knows no runtime nothing can be spawned.
#[test]
fn a_request_goes_outside_of_its_runtime() {
  let to = origin("late-thread.example");
  let dials = [(); 5].map(|()| Gate::new());
  let script: Vec<&Dial> = dials.iter().collect();
  let (pool, counts) = new_pool(PoolLimits::default(), true, &script);
  let begin = |rt: &Runtime| {
    let mut request = Box::pin(pool.checkout(&to, Want::new()));
    rt.block_on(async { assert!(poll_once(request.as_mut()).is_pending()) });
    request
  };
  let on_another_thread = |request| {
    std::thread::scope(|scope| scope.spawn(move || drop(request)).join().unwrap());
  };

  // The runtime is there, but not on this thread. The dial goes on as soon as it runs again.
  let rt = runtime();
  on_another_thread(begin(&rt));
  assert!(is_under_way(&dials[0]));
  let made = MockExclusiveCtrl::new(Arc::clone(&counts));
  dials[0].send(exclusive(&made));
  rt.block_on(yield_many());
  assert_eq!(pool.stats(), PoolStats::default().with_idle(1));
  let Poll::Ready(Ok(lease)) = rt.block_on(async {
    let request = pin!(pool.checkout(&to, Want::new()));
    poll_once(request)
  }) else {
    panic!("a connection is idle");
  };
  drop(lease);

  // The runtime has gone before the request, and the janitor with it.
  let request = begin(&rt);
  drop(rt);
  on_another_thread(request);
  assert!(!is_under_way(&dials[1]));

  // It goes while the dial is on its way to the janitor, and when the janitor has it.
  for (at, the_janitor_has_it) in [(2, false), (3, true)] {
    let rt = runtime();
    drop(begin(&rt));
    if the_janitor_has_it {
      rt.block_on(yield_many());
    }
    assert!(is_under_way(&dials[at]));
    drop(rt);
    assert!(!is_under_way(&dials[at]));
  }
  assert_eq!(pool.stats(), PoolStats::default());
  assert_eq!(pool.inner.permits.used(), 0);

  // The next runtime has a janitor of its own, and that one takes what is begun there.
  let rt = runtime();
  drop(begin(&rt));
  let made = MockExclusiveCtrl::new(Arc::clone(&counts));
  dials[4].send(exclusive(&made));
  rt.block_on(yield_many());
  assert_eq!(pool.stats(), PoolStats::default().with_idle(1));
  drop(pool);
  drop(rt);
  assert_eq!(counts.opened(), counts.closed());
}

/// tokio behind a [`RuntimeLite`] of the application's own, which tells the pool nothing of that.
struct OwnTasks;

impl Tasks for OwnTasks {
  type Sleep = RuntimeSleep<TokioRuntime>;

  fn now() -> Instant {
    RuntimeTasks::<TokioRuntime>::now()
  }

  fn sleep_until(at: Instant) -> Self::Sleep {
    RuntimeTasks::<TokioRuntime>::sleep_until(at)
  }

  fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    RuntimeTasks::<TokioRuntime>::spawn(task);
  }

  fn runtime() -> Option<RuntimeId> {
    RuntimeTasks::<CountingRuntime>::runtime()
  }
}

/// The clocks of a dial are those of the runtime that it was begun on, and tokio's panic when they
/// are polled after its end. So the janitor of another runtime does not take it.
#[test]
fn a_dial_stays_on_its_runtime() {
  stays_on_its_runtime::<RuntimeTasks<TokioRuntime>>();
  stays_on_its_runtime::<OwnTasks>();
}

fn stays_on_its_runtime<T: Tasks>() {
  let (to, elsewhere) = (origin("late-one.example"), origin("late-two.example"));
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let pool = PoolCore::<T, _>::new(proto, PoolLimits::default(), &Timeouts::client());
  let first = runtime();
  let lease = first.block_on(async {
    let lease = pool.checkout(&to, Want::new()).await.unwrap();
    yield_many().await;
    lease
  });
  for the_request_goes_first in [true, false] {
    let clock = Arc::new(());
    let token = Arc::clone(&clock);
    pool.inner.protocol.push_factory(move |_, _| {
      let token = Arc::clone(&token);
      Box::pin(async move {
        sleep(Duration::from_secs(3_600)).await;
        drop(token);
        failed()
      })
    });
    let second = runtime();
    let mut request = Box::pin(pool.checkout(&elsewhere, Want::new()));
    second.block_on(async { assert!(poll_once(request.as_mut()).is_pending()) });
    if the_request_goes_first {
      drop(request);
      drop(second);
    } else {
      drop(second);
      drop(request);
    }
    first.block_on(yield_many());
    assert_eq!(Arc::strong_count(&clock), 1, "the dial has ended");
    assert!(pool.inner.janitor.is_running(), "the janitor has panicked");
    assert_eq!(pool.stats(), PoolStats::default().with_busy(1));
  }
  drop(lease);
  drop(pool);
  first.block_on(yield_many());
  assert_eq!(counts.opened(), counts.closed());
}
