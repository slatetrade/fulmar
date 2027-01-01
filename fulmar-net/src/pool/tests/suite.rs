//! Tokio-based behavioral tests for [`ClientPool`].

mod late;

use super::super::{
  ClientPool, Home, Lease, RuntimeId, RuntimeSleep, RuntimeTasks, Tasks, checkout::PoolCore,
};
use crate::{Change, Established, Exclusive, LazyTimer, Parking, Protocol, SharedConnection};
use agnostic_lite::{RuntimeLite, tokio::TokioRuntime};
use fulmar_proto::{
  Error, ErrorKind, Origin, Phase, RetryClass, Timeouts, Version,
  pool::{PoolLimits, Shared, Want},
};
use futures_util::task::AtomicWaker;
use std::{
  collections::VecDeque,
  future::{Future, poll_fn},
  pin::{Pin, pin},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::{Duration, Instant},
};

/// Single-value async gate implemented without `tokio::sync`.
struct Gate<T> {
  value: Mutex<Option<T>>,
  waker: AtomicWaker,
}

impl<T> Gate<T> {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      value: Mutex::new(None),
      waker: AtomicWaker::new(),
    })
  }

  fn send(&self, value: T) {
    *self.value.lock().unwrap() = Some(value);
    self.waker.wake();
  }

  async fn recv(&self) -> T {
    poll_fn(|cx| {
      if let Some(value) = self.value.lock().unwrap().take() {
        return Poll::Ready(value);
      }
      self.waker.register(cx.waker());
      match self.value.lock().unwrap().take() {
        Some(value) => Poll::Ready(value),
        None => Poll::Pending,
      }
    })
    .await
  }
}

/// Shared connection and dial counters for the mock protocol.
struct MockCounts {
  opened: AtomicUsize,
  closed: AtomicUsize,
  current_open: AtomicUsize,
  max_open: AtomicUsize,
  dials: AtomicUsize,
  next_id: AtomicUsize,
  events: Mutex<Vec<String>>,
  record_events: AtomicBool,
}

impl MockCounts {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      opened: AtomicUsize::new(0),
      closed: AtomicUsize::new(0),
      current_open: AtomicUsize::new(0),
      max_open: AtomicUsize::new(0),
      dials: AtomicUsize::new(0),
      next_id: AtomicUsize::new(0),
      events: Mutex::new(Vec::new()),
      record_events: AtomicBool::new(false),
    })
  }

  fn note_open(&self) {
    self.opened.fetch_add(1, Ordering::SeqCst);
    let now = self.current_open.fetch_add(1, Ordering::SeqCst) + 1;
    self.max_open.fetch_max(now, Ordering::SeqCst);
  }

  fn note_close(&self) {
    self.current_open.fetch_sub(1, Ordering::SeqCst);
    self.closed.fetch_add(1, Ordering::SeqCst);
  }

  fn record(&self, event: String) {
    if self.record_events.load(Ordering::Relaxed) {
      self.events.lock().unwrap().push(event);
    }
  }

  fn opened(&self) -> usize {
    self.opened.load(Ordering::SeqCst)
  }

  fn closed(&self) -> usize {
    self.closed.load(Ordering::SeqCst)
  }

  fn max_open(&self) -> usize {
    self.max_open.load(Ordering::SeqCst)
  }

  fn dials(&self) -> usize {
    self.dials.load(Ordering::SeqCst)
  }
}

/// Control handle for a mock exclusive connection.
struct MockExclusiveCtrl {
  id: usize,
  spoiled: AtomicBool,
  closed: AtomicBool,
  poll_count: AtomicUsize,
  waker: AtomicWaker,
  on_poll: Mutex<Option<Box<dyn FnMut() + Send>>>,
  on_drop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  counts: Arc<MockCounts>,
}

impl MockExclusiveCtrl {
  fn new(counts: Arc<MockCounts>) -> Arc<Self> {
    let id = counts.next_id.fetch_add(1, Ordering::SeqCst);
    Arc::new(Self {
      id,
      spoiled: AtomicBool::new(false),
      closed: AtomicBool::new(false),
      poll_count: AtomicUsize::new(0),
      waker: AtomicWaker::new(),
      on_poll: Mutex::new(None),
      on_drop: Mutex::new(None),
      counts,
    })
  }

  fn spoil(&self) {
    self.spoiled.store(true, Ordering::SeqCst);
    self.waker.wake();
  }

  fn spoil_silently(&self) {
    self.spoiled.store(true, Ordering::SeqCst);
  }

  fn signal_spurious(&self) {
    self.waker.wake();
  }

  fn is_closed(&self) -> bool {
    self.closed.load(Ordering::SeqCst)
  }

  fn poll_count(&self) -> usize {
    self.poll_count.load(Ordering::SeqCst)
  }

  fn reset_poll_count(&self) {
    self.poll_count.store(0, Ordering::SeqCst);
  }

  fn set_on_poll(&self, hook: impl FnMut() + Send + 'static) {
    *self.on_poll.lock().unwrap() = Some(Box::new(hook));
  }

  fn set_on_drop(&self, hook: impl FnOnce() + Send + 'static) {
    *self.on_drop.lock().unwrap() = Some(Box::new(hook));
  }
}

struct MockExclusive {
  ctrl: Arc<MockExclusiveCtrl>,
}

impl MockExclusive {
  fn new(ctrl: Arc<MockExclusiveCtrl>) -> Self {
    ctrl.counts.note_open();
    Self { ctrl }
  }
}

impl Exclusive for MockExclusive {
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.ctrl.poll_count.fetch_add(1, Ordering::SeqCst);
    self.ctrl.waker.register(cx.waker());
    let hook = self.ctrl.on_poll.lock().unwrap().take();
    if let Some(mut hook) = hook {
      hook();
    }
    if self.ctrl.spoiled.load(Ordering::SeqCst) {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  }
}

impl Drop for MockExclusive {
  fn drop(&mut self) {
    self.ctrl.counts.record(format!("close:{}", self.ctrl.id));
    self.ctrl.counts.note_close();
    self.ctrl.closed.store(true, Ordering::SeqCst);
    let hook = self.ctrl.on_drop.lock().unwrap().take();
    if let Some(hook) = hook {
      hook();
    }
  }
}

/// Control handle for a mock shared connection.
struct MockSharedCtrl {
  id: usize,
  version: Version,
  open: AtomicBool,
  free_streams: AtomicUsize,
  queued: AtomicUsize,
  closed: AtomicBool,
  changes: Mutex<VecDeque<Change>>,
  waker: AtomicWaker,
  on_poll_change: Mutex<Option<Box<dyn FnMut() + Send>>>,
  on_drop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  counts: Arc<MockCounts>,
}

impl MockSharedCtrl {
  fn new(counts: Arc<MockCounts>, version: Version, free_streams: usize) -> Arc<Self> {
    let id = counts.next_id.fetch_add(1, Ordering::SeqCst);
    Arc::new(Self {
      id,
      version,
      open: AtomicBool::new(true),
      free_streams: AtomicUsize::new(free_streams),
      queued: AtomicUsize::new(0),
      closed: AtomicBool::new(false),
      changes: Mutex::new(VecDeque::new()),
      waker: AtomicWaker::new(),
      on_poll_change: Mutex::new(None),
      on_drop: Mutex::new(None),
      counts,
    })
  }

  fn push_change(&self, change: Change) {
    match change {
      Change::Open => self.open.store(true, Ordering::SeqCst),
      Change::NotOpen | Change::Ended => self.open.store(false, Ordering::SeqCst),
    }
    self.changes.lock().unwrap().push_back(change);
    self.waker.wake();
  }

  fn is_closed(&self) -> bool {
    self.closed.load(Ordering::SeqCst)
  }

  fn set_on_poll_change(&self, hook: impl FnMut() + Send + 'static) {
    *self.on_poll_change.lock().unwrap() = Some(Box::new(hook));
  }

  fn set_on_drop(&self, hook: impl FnOnce() + Send + 'static) {
    *self.on_drop.lock().unwrap() = Some(Box::new(hook));
  }
}

struct MockSharedDrop {
  ctrl: Arc<MockSharedCtrl>,
}

impl Drop for MockSharedDrop {
  fn drop(&mut self) {
    self
      .ctrl
      .counts
      .record(format!("close_shared:{}", self.ctrl.id));
    self.ctrl.counts.note_close();
    self.ctrl.closed.store(true, Ordering::SeqCst);
    let hook = self.ctrl.on_drop.lock().unwrap().take();
    if let Some(hook) = hook {
      hook();
    }
  }
}

#[derive(Clone)]
struct MockShared {
  drop_guard: Arc<MockSharedDrop>,
}

impl MockShared {
  fn new(ctrl: Arc<MockSharedCtrl>) -> Self {
    ctrl.counts.note_open();
    Self {
      drop_guard: Arc::new(MockSharedDrop { ctrl }),
    }
  }

  fn id(&self) -> usize {
    self.drop_guard.ctrl.id
  }
}

impl Shared for MockShared {
  fn version(&self) -> Version {
    self.drop_guard.ctrl.version
  }

  fn is_open(&self) -> bool {
    self.drop_guard.ctrl.open.load(Ordering::SeqCst)
  }

  fn free_streams(&self) -> usize {
    self.drop_guard.ctrl.free_streams.load(Ordering::SeqCst)
  }

  fn queued(&self) -> usize {
    self.drop_guard.ctrl.queued.load(Ordering::SeqCst)
  }
}

impl SharedConnection for MockShared {
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    let ctrl = &self.drop_guard.ctrl;
    ctrl.waker.register(cx.waker());
    let hook = ctrl.on_poll_change.lock().unwrap().take();
    if let Some(mut hook) = hook {
      hook();
    }
    match ctrl.changes.lock().unwrap().pop_front() {
      Some(change) => Poll::Ready(change),
      None => Poll::Pending,
    }
  }
}

type BoxConnectFuture = Pin<Box<dyn Future<Output = Result<Established<MockProto>, Error>> + Send>>;
type BoxLeaseFuture = Pin<Box<dyn Future<Output = Lease<MockProto>> + Send>>;
type DialFactory = Box<dyn Fn(&Origin, Version) -> BoxConnectFuture + Send + Sync>;

struct MockProto {
  only_exclusive: bool,
  counts: Arc<MockCounts>,
  script: Mutex<VecDeque<DialFactory>>,
  default_shared: Option<(Version, usize)>,
}

impl MockProto {
  fn exclusive(counts: Arc<MockCounts>) -> Self {
    Self {
      only_exclusive: true,
      counts,
      script: Mutex::new(VecDeque::new()),
      default_shared: None,
    }
  }

  fn shared(counts: Arc<MockCounts>, version: Version, free_streams: usize) -> Self {
    Self {
      only_exclusive: false,
      counts,
      script: Mutex::new(VecDeque::new()),
      default_shared: Some((version, free_streams)),
    }
  }

  fn push_factory(&self, f: impl Fn(&Origin, Version) -> BoxConnectFuture + Send + Sync + 'static) {
    self.script.lock().unwrap().push_back(Box::new(f));
  }

  fn push_exclusive(&self, ctrl: Arc<MockExclusiveCtrl>) {
    self.push_factory(move |_, _| {
      let ctrl = Arc::clone(&ctrl);
      Box::pin(std::future::ready(Ok(Established::Exclusive(
        MockExclusive::new(ctrl),
      ))))
    });
  }

  fn push_shared(&self, ctrl: Arc<MockSharedCtrl>) {
    self.push_factory(move |_, _| {
      let ctrl = Arc::clone(&ctrl);
      Box::pin(std::future::ready(Ok(Established::Shared(
        MockShared::new(ctrl),
      ))))
    });
  }

  fn push_gated(&self, gate: Arc<Gate<Result<Established<MockProto>, Error>>>) {
    self.push_factory(move |_, _| {
      let gate = Arc::clone(&gate);
      Box::pin(async move { gate.recv().await })
    });
  }

  fn push_delayed_exclusive(&self, delay: Duration, ctrl: Arc<MockExclusiveCtrl>) {
    self.push_factory(move |_, _| {
      let ctrl = Arc::clone(&ctrl);
      Box::pin(async move {
        tokio::time::sleep(delay).await;
        Ok(Established::Exclusive(MockExclusive::new(ctrl)))
      })
    });
  }
}

impl Protocol for MockProto {
  type Exclusive = MockExclusive;
  type Shared = MockShared;

  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    self.counts.dials.fetch_add(1, Ordering::SeqCst);
    self.counts.record(format!("dial:{}", to.host()));
    if let Some(factory) = self.script.lock().unwrap().pop_front() {
      return factory(to, at_most);
    }
    if let Some((version, free_streams)) = self.default_shared {
      let ctrl = MockSharedCtrl::new(Arc::clone(&self.counts), version, free_streams);
      return Box::pin(std::future::ready(Ok(Established::Shared(
        MockShared::new(ctrl),
      ))));
    }
    let ctrl = MockExclusiveCtrl::new(Arc::clone(&self.counts));
    Box::pin(std::future::ready(Ok(Established::Exclusive(
      MockExclusive::new(ctrl),
    ))))
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    self.only_exclusive
  }
}

fn origin(host: &str) -> Origin {
  Origin::parse(&format!("http://{host}")).unwrap()
}

/// Flushes Tokio's paused timer wheel and yields to background tasks without advancing the clock.
async fn flush_timers() {
  for _ in 0..12 {
    tokio::time::sleep(Duration::ZERO).await;
    tokio::task::yield_now().await;
  }
}

async fn yield_many() {
  for _ in 0..12 {
    tokio::task::yield_now().await;
  }
}

#[tokio::test]
async fn sixty_four_tasks_and_four_places() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let limits = PoolLimits::default()
    .with_max_connections_per_origin(4)
    .with_max_connections(4);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = Arc::new(origin("load.example"));

  let mut handles = Vec::with_capacity(64);
  for task_id in 0..64usize {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    handles.push(tokio::spawn(async move {
      let mut got = 0usize;
      for iter in 0..100usize {
        let Lease::Exclusive { connection, home } =
          pool.checkout(&target, Want::new()).await.unwrap()
        else {
          panic!("expected exclusive lease");
        };
        got += 1;
        tokio::task::yield_now().await;
        // Mix parking and closing so the wire limit is tested on both paths.
        if (task_id + iter).is_multiple_of(5) {
          drop(connection);
          drop(home);
        } else {
          home.park(connection, None);
        }
      }
      got
    }));
  }

  let mut total = 0usize;
  for handle in handles {
    total += handle.await.unwrap();
  }
  assert_eq!(total, 6_400);
  assert!(
    counts.max_open() <= 4,
    "opened {} connections at once, limit is 4",
    counts.max_open()
  );
  let stats = pool.stats();
  assert_eq!(stats.waiting(), 0);
  assert_eq!(stats.busy(), 0);
  assert_eq!(stats.dialing(), 0);
  assert_eq!(counts.opened() - counts.closed(), stats.idle());

  drop(pool);
  yield_many().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn the_dialler_is_dropped_while_a_hundred_wait() {
  let counts = MockCounts::new();
  let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 200);
  let gate1 = Gate::new();
  let gate2 = Gate::new();
  proto.push_gated(Arc::clone(&gate1));
  proto.push_gated(Arc::clone(&gate2));
  let s2 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 200);
  let s2_id = s2.id;

  let limits = PoolLimits::default()
    .with_max_connections_per_origin(1)
    .with_max_shared_per_origin(1)
    .with_max_waiters_per_origin(256);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = Arc::new(origin("dialler-drop.example"));

  // First caller starts dial #1 and hangs on `gate1`.
  let mut dialler = Box::pin(pool.checkout(&target, Want::new()));
  let mut cx = Context::from_waker(Waker::noop());
  assert!(dialler.as_mut().poll(&mut cx).is_pending());
  assert_eq!(pool.stats().dialing(), 1);

  // 100 other callers queue up waiting for dial #1.
  let mut waiters = Vec::with_capacity(100);
  for _ in 0..100 {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    waiters.push(tokio::spawn(async move {
      let Lease::Shared { connection, .. } = pool.checkout(&target, Want::new()).await.unwrap()
      else {
        panic!("expected shared lease");
      };
      connection.id()
    }));
  }
  yield_many().await;
  assert_eq!(pool.stats().waiting(), 100);
  assert_eq!(counts.dials(), 1);

  // Drop the dialler: the first waiter takes over dial #2.
  drop(dialler);
  yield_many().await;
  assert_eq!(counts.dials(), 2);

  // Complete dial #2 with one shared connection: all 100 waiters receive it.
  gate2.send(Ok(Established::Shared(MockShared::new(Arc::clone(&s2)))));
  let mut ids = Vec::with_capacity(100);
  for waiter in waiters {
    ids.push(waiter.await.unwrap());
  }
  assert_eq!(ids.len(), 100);
  assert!(ids.iter().all(|&id| id == s2_id));
  assert_eq!(counts.dials(), 2);
  assert_eq!(pool.stats().waiting(), 0);
  assert_eq!(pool.stats().shared(), 1);

  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn a_dial_that_lost_its_race() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let gate2 = Gate::new();
  proto.push_exclusive(Arc::clone(&c1));
  proto.push_gated(Arc::clone(&gate2));

  let limits = PoolLimits::default()
    .with_max_connections_per_origin(2)
    .with_max_connections(2);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = Arc::new(origin("lost-race.example"));

  let Lease::Exclusive {
    connection: conn1,
    home: home1,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive lease");
  };

  // Second request begins dialling and waits `Beside`.
  let req2 = {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
  };
  yield_many().await;
  assert_eq!(pool.stats().dialing(), 1);

  // Park `conn1`: `req2` takes `conn1` and detaches its dial.
  home1.park(conn1, None);
  let Lease::Exclusive {
    connection: taken,
    home: taken_home,
  } = req2.await.unwrap()
  else {
    panic!("expected exclusive lease");
  };
  assert!(taken_home.is_reused());
  assert_eq!(taken.ctrl.id, c1.id);

  // The detached dial now finishes with `c2` and parks it with its mark.
  gate2.send(Ok(Established::Exclusive(MockExclusive::new(Arc::clone(
    &c2,
  )))));
  yield_many().await;
  assert_eq!(pool.stats().idle(), 1);
  assert!(!c2.is_closed());

  // Peer closes `c2`: the janitor must hear of it and close `c2` immediately.
  c2.spoil();
  yield_many().await;
  assert!(c2.is_closed());
  assert_eq!(pool.stats().idle(), 0);

  drop(taken);
  drop(taken_home);
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn a_dead_connection_costs_no_turn() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c3 = MockExclusiveCtrl::new(Arc::clone(&counts));
  proto.push_exclusive(Arc::clone(&c1));
  proto.push_exclusive(Arc::clone(&c2));
  proto.push_exclusive(Arc::clone(&c3));

  let limits = PoolLimits::default()
    .with_max_connections_per_origin(3)
    .with_max_connections(3);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = Arc::new(origin("dead-turn.example"));

  // Open 3 connections and park all 3 idle.
  let Lease::Exclusive {
    connection: conn1,
    home: home1,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  let Lease::Exclusive {
    connection: conn2,
    home: home2,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  let Lease::Exclusive {
    connection: conn3,
    home: home3,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  home1.park(conn1, None);
  home2.park(conn2, None);
  home3.park(conn3, None);
  assert_eq!(pool.stats().idle(), 3);

  // Mark all 3 dead silently so checkout discovers them one after another (LIFO: c3, c2, c1).
  c1.spoil_silently();
  c2.spoil_silently();
  c3.spoil_silently();

  // While checkout inspects the third dead connection (`c1`, outside of all locks), fill the other
  // two places and queue a later waiter (`waiter_later`). `pool.again` must give our request the
  // freed place to dial BEFORE `waiter_later`.
  let holder_slot = Arc::new(Mutex::new(Vec::new()));
  let waiter_later_fut: Arc<Mutex<Option<BoxLeaseFuture>>> = Arc::new(Mutex::new(None));
  {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    let holder_slot = Arc::clone(&holder_slot);
    let waiter_later_fut = Arc::clone(&waiter_later_fut);
    c1.set_on_poll(move || {
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..2 {
        let mut f = pin!(pool.checkout(&target, Want::new()));
        let Poll::Ready(Ok(lease)) = f.as_mut().poll(&mut cx) else {
          panic!("expected immediate dial for filler place");
        };
        holder_slot.lock().unwrap().push(lease);
      }
      let p2 = pool.clone();
      let t2 = Arc::clone(&target);
      let mut later: BoxLeaseFuture =
        Box::pin(async move { p2.checkout(&t2, Want::new()).await.unwrap() });
      assert!(later.as_mut().poll(&mut cx).is_pending());
      *waiter_later_fut.lock().unwrap() = Some(later);
    });
  }

  // Gate the dial that our request wins so we can verify `waiter_later` is still waiting.
  let gate_win = Gate::new();
  let c_win = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c_win_id = c_win.id;
  // Two immediate dials for the two fillers spawned inside `c1.on_poll`, then the gated dial for A.
  let f1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let f2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  pool.protocol().push_exclusive(f1);
  pool.protocol().push_exclusive(f2);
  pool.protocol().push_gated(Arc::clone(&gate_win));

  let req_a = {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
  };
  yield_many().await;

  assert!(c1.is_closed() && c2.is_closed() && c3.is_closed());
  assert_eq!(pool.stats().waiting(), 1);
  assert_eq!(pool.stats().dialing(), 1);

  gate_win.send(Ok(Established::Exclusive(MockExclusive::new(c_win))));
  let Lease::Exclusive {
    connection: won,
    home: won_home,
  } = req_a.await.unwrap()
  else {
    panic!("expected exclusive lease");
  };
  assert_eq!(won.ctrl.id, c_win_id);
  assert!(!won_home.is_reused());

  // The later waiter is still waiting until a connection is released.
  assert_eq!(pool.stats().waiting(), 1);
  let later = waiter_later_fut.lock().unwrap().take().unwrap();
  won_home.park(won, None);
  let later_lease = later.await;
  drop(later_lease);
  holder_slot.lock().unwrap().clear();
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn a_failed_dial_beside_an_open_connection() {
  // Part 1: protocol dial error beside an open (full) shared connection -> P10b routes caller and
  // Dial waiter into the open shared connection.
  {
    let counts = MockCounts::new();
    let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 0);
    let s1 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 0);
    let s1_id = s1.id;
    let gate2 = Gate::new();
    proto.push_shared(Arc::clone(&s1));
    proto.push_gated(Arc::clone(&gate2));

    let limits = PoolLimits::default()
      .with_max_connections_per_origin(4)
      .with_max_shared_per_origin(2)
      .with_max_connections(4);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = Arc::new(origin("p10b-err.example"));

    let l0 = pool.checkout(&target, Want::new()).await.unwrap();
    drop(l0);

    // `s1` has 0 free streams and `max_shared_per_origin == 2`, so req1 dials and req2 waits for it.
    let req1 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await })
    };
    yield_many().await;
    let req2 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await })
    };
    yield_many().await;
    assert_eq!(pool.stats().dialing(), 1);
    assert_eq!(pool.stats().waiting(), 1);

    gate2.send(Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed)));

    let Lease::Shared { connection: r1, .. } = req1.await.unwrap().unwrap() else {
      panic!("req1 should fall back to open shared connection");
    };
    let Lease::Shared { connection: r2, .. } = req2.await.unwrap().unwrap() else {
      panic!("req2 should fall back to open shared connection");
    };
    assert_eq!(r1.id(), s1_id);
    assert_eq!(r2.id(), s1_id);
    drop((r1, r2, pool));
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }

  // Part 2: `PoolFull` permit failure beside an open (full) shared connection -> P10b routes into
  // the open shared connection instead of returning `PoolFull`.
  {
    let counts = MockCounts::new();
    let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 0);
    let s1 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 0);
    let s1_id = s1.id;
    proto.push_shared(Arc::clone(&s1));

    let limits = PoolLimits::default()
      .with_max_connections_per_origin(2)
      .with_max_shared_per_origin(2)
      .with_max_connections(1);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = origin("p10b-poolfull.example");

    let l0 = pool.checkout(&target, Want::new()).await.unwrap();
    drop(l0);

    // Permit 1/1 is held by `s1` and nothing is idle, so a dial is ordered, finds the pool full, and
    // the request goes into `s1`.
    let Lease::Shared { connection, reused } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected fallback to open shared connection");
    };
    assert_eq!(connection.id(), s1_id);
    assert!(reused);
    drop((connection, pool));
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }
}

#[tokio::test(start_paused = true)]
async fn sixty_four_origins_and_a_sixty_fifth() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let mut ctrls = Vec::with_capacity(64);
  for _ in 0..64 {
    let ctrl = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_exclusive(Arc::clone(&ctrl));
    ctrls.push(ctrl);
  }
  let c65 = MockExclusiveCtrl::new(Arc::clone(&counts));
  proto.push_exclusive(Arc::clone(&c65));

  let limits = PoolLimits::default()
    .with_max_connections(64)
    .with_max_idle(256);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());

  for idx in 0..64 {
    let to = origin(&format!("origin-{idx}.example"));
    let Lease::Exclusive { connection, home } = pool.checkout(&to, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    home.park(connection, None);
    tokio::time::advance(Duration::from_millis(10)).await;
  }
  assert_eq!(pool.stats().idle(), 64);

  counts.record_events.store(true, Ordering::SeqCst);
  let origin_65 = origin("origin-64.example");
  let lease65 = pool.checkout(&origin_65, Want::new()).await.unwrap();

  assert!(ctrls[0].is_closed(), "longest-idle origin 0 must close");
  assert!(
    counts.max_open() <= 64,
    "never more than 64 connections open at once (saw {})",
    counts.max_open()
  );

  let events = counts.events.lock().unwrap().clone();
  let close_pos = events
    .iter()
    .position(|e| e == &format!("close:{}", ctrls[0].id))
    .expect("close event recorded");
  let dial_pos = events
    .iter()
    .position(|e| e == "dial:origin-64.example")
    .expect("dial event recorded");
  assert!(
    close_pos < dial_pos,
    "evicted connection must close BEFORE the new dial begins: {events:?}"
  );

  drop(lease65);
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn an_overload_asks_no_other_slot() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let limits = PoolLimits::default().with_max_connections(8);
  let pool =
    PoolCore::<RuntimeTasks<TokioRuntime>, MockProto>::new(proto, limits, &Timeouts::client());

  let mut origins = Vec::with_capacity(8);
  let mut leases = Vec::with_capacity(8);
  for idx in 0..8 {
    let to = origin(&format!("busy-{idx}.example"));
    let lease = pool.checkout(&to, Want::new()).await.unwrap();
    origins.push(to);
    leases.push(lease);
  }
  flush_timers().await;

  let before_locks: Vec<usize> = origins
    .iter()
    .map(|o| pool.inner.slot_lock_count(o).unwrap())
    .collect();

  let ninth = origin("ninth.example");
  for _ in 0..1_000 {
    let err = pool.checkout(&ninth, Want::new()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PoolFull);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }

  for (idx, o) in origins.iter().enumerate() {
    let after = pool.inner.slot_lock_count(o).unwrap();
    assert_eq!(
      after, before_locks[idx],
      "overload must not lock busy origin slot {idx}"
    );
  }
  assert_eq!(
    pool.inner.origins_len(),
    8,
    "ninth slot must retire after failing"
  );

  drop(leases);
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn pool_wait_ends_or_does_not() {
  // 1. Timeout(PoolWait) after 30,000 ms, Unprocessed.
  {
    let counts = MockCounts::new();
    let proto = MockProto::exclusive(Arc::clone(&counts));
    let limits = PoolLimits::default().with_max_connections_per_origin(1);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = Arc::new(origin("wait-timeout.example"));

    let lease1 = pool.checkout(&target, Want::new()).await.unwrap();
    let waiter = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await })
    };
    flush_timers().await;
    assert_eq!(pool.stats().waiting(), 1);

    tokio::time::advance(Duration::from_millis(29_999)).await;
    flush_timers().await;
    assert!(!waiter.is_finished());

    tokio::time::advance(Duration::from_millis(1)).await;
    flush_timers().await;
    let err = waiter.await.unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::PoolWait));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    drop(lease1);
    drop(pool);
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }

  // 2. A gift that arrives in the same instant as the timeout is taken.
  {
    let counts = MockCounts::new();
    let proto = MockProto::exclusive(Arc::clone(&counts));
    let limits = PoolLimits::default().with_max_connections_per_origin(1);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = origin("wait-same-instant.example");

    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };

    let mut fut = Box::pin(pool.checkout(&target, Want::new()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(fut.as_mut().poll(&mut cx).is_pending());

    // Advance to the exact 30,000 ms deadline and park `conn1` at that instant before polling.
    tokio::time::advance(Duration::from_millis(30_000)).await;
    home1.park(conn1, None);
    let Lease::Exclusive { connection, home } = fut.await.unwrap() else {
      panic!("expected gifted connection at deadline instant");
    };
    assert!(home.is_reused());
    drop(connection);
    drop(home);

    drop(pool);
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }

  // 3. A request told to dial after 29,000 ms gets the full time of its dial.
  {
    let counts = MockCounts::new();
    let proto = MockProto::exclusive(Arc::clone(&counts));
    let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
    let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_exclusive(c1);
    proto.push_delayed_exclusive(Duration::from_millis(5_000), c2);

    let limits = PoolLimits::default().with_max_connections_per_origin(1);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = Arc::new(origin("wait-then-dial.example"));

    let lease1 = pool.checkout(&target, Want::new()).await.unwrap();
    let waiter = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await })
    };
    flush_timers().await;

    tokio::time::advance(Duration::from_millis(29_000)).await;
    flush_timers().await;
    assert_eq!(pool.stats().waiting(), 1);

    // Closing `lease1` orders `waiter` to dial at t = 29,000 ms; its dial finishes at t = 34,000 ms.
    drop(lease1);
    flush_timers().await;
    assert_eq!(pool.stats().dialing(), 1);

    tokio::time::advance(Duration::from_millis(5_000)).await;
    flush_timers().await;
    let lease2 = waiter.await.unwrap().unwrap();
    drop(lease2);
    drop(pool);
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }
}

/// Custom waker whose `wake`, `wake_by_ref`, and `Drop` all call `pool.stats()`, deadlocking if
/// any pool lock is held while waking or dropping a replaced waker.
struct StatsCheckingWaker {
  pool: ClientPool<TokioRuntime, MockProto>,
  woken: AtomicBool,
}

impl Wake for StatsCheckingWaker {
  fn wake(self: Arc<Self>) {
    self.wake_by_ref();
  }

  fn wake_by_ref(self: &Arc<Self>) {
    let _ = self.pool.stats();
    self.woken.store(true, Ordering::SeqCst);
  }
}

impl Drop for StatsCheckingWaker {
  fn drop(&mut self) {
    let _ = self.pool.stats();
  }
}

#[tokio::test(start_paused = true)]
async fn nothing_is_closed_or_woken_under_a_lock() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  proto.push_exclusive(Arc::clone(&c1));
  proto.push_exclusive(Arc::clone(&c2));

  let limits = PoolLimits::default()
    .with_max_connections_per_origin(1)
    .with_max_connections(1);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = origin("no-lock-hooks.example");

  {
    let p = pool.clone();
    c1.set_on_drop(move || {
      let _ = p.stats();
    });
  }
  {
    let p = pool.clone();
    c2.set_on_drop(move || {
      let _ = p.stats();
    });
  }

  let Lease::Exclusive {
    connection: conn1,
    home: home1,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };

  // Poll a waiter with `waker_a`, then replace it with `waker_b` so `waker_a` is dropped outside
  // the slot lock, and finally wake `waker_b` via `home1.park`.
  let mut waiter = Box::pin(pool.checkout(&target, Want::new()));
  let waker_a_state = Arc::new(StatsCheckingWaker {
    pool: pool.clone(),
    woken: AtomicBool::new(false),
  });
  let waker_a = Waker::from(waker_a_state);
  let mut cx_a = Context::from_waker(&waker_a);
  assert!(waiter.as_mut().poll(&mut cx_a).is_pending());
  drop(waker_a);

  let waker_b_state = Arc::new(StatsCheckingWaker {
    pool: pool.clone(),
    woken: AtomicBool::new(false),
  });
  let waker_b = Waker::from(Arc::clone(&waker_b_state));
  let mut cx_b = Context::from_waker(&waker_b);
  // Replacing `waker_a` drops the last strong ref to `StatsCheckingWaker` (calling `pool.stats()`).
  assert!(waiter.as_mut().poll(&mut cx_b).is_pending());

  // Parking wakes `waker_b` (calling `pool.stats()`).
  home1.park(conn1, None);
  assert!(waker_b_state.woken.load(Ordering::SeqCst));

  // Take `conn1`, then drop it without parking (closes `c1` calling `pool.stats()`).
  let lease_w = waiter.await.unwrap();
  drop(lease_w);
  assert!(c1.is_closed());

  // Park `c2` and let the janitor expire it (closes `c2` calling `pool.stats()`).
  let Lease::Exclusive {
    connection: conn2,
    home: home2,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  home2.park(conn2, None);
  tokio::time::advance(Duration::from_millis(30_000)).await;
  flush_timers().await;
  assert!(c2.is_closed());

  // Also test dropping a shared connection on rejected `offer`.
  let s_rej = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 1);
  {
    let p = pool.clone();
    s_rej.set_on_drop(move || {
      let _ = p.stats();
    });
  }
  s_rej.open.store(false, Ordering::SeqCst);
  pool.offer(
    &target,
    Established::Shared(MockShared::new(Arc::clone(&s_rej))),
  );
  assert!(s_rej.is_closed());

  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn the_janitor_closes_the_old_and_the_dead() {
  // 1. Default idle 30,000 ms, hint 5 s -> closed at 4,000 ms, and peer close at once.
  {
    let counts = MockCounts::new();
    let proto = MockProto::exclusive(Arc::clone(&counts));
    let c_default = MockExclusiveCtrl::new(Arc::clone(&counts));
    let c_hint = MockExclusiveCtrl::new(Arc::clone(&counts));
    let c_peer = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_exclusive(Arc::clone(&c_default));
    proto.push_exclusive(Arc::clone(&c_hint));
    proto.push_exclusive(Arc::clone(&c_peer));

    let pool =
      ClientPool::<TokioRuntime, MockProto>::new(proto, PoolLimits::default(), &Timeouts::client());
    let target = origin("janitor-old-dead.example");

    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    let Lease::Exclusive {
      connection: conn2,
      home: home2,
    } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    let Lease::Exclusive {
      connection: conn3,
      home: home3,
    } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };

    home1.park(conn1, None);
    home2.park(conn2, Some(Duration::from_secs(5)));
    home3.park(conn3, None);
    flush_timers().await;
    assert_eq!(pool.stats().idle(), 3);

    // Peer close happens immediately without advancing time.
    c_peer.spoil();
    flush_timers().await;
    assert!(c_peer.is_closed());
    assert_eq!(pool.stats().idle(), 2);

    // Hint of 5 s expires 1 s earlier -> closed at 4,000 ms.
    tokio::time::advance(Duration::from_millis(3_999)).await;
    flush_timers().await;
    assert!(!c_hint.is_closed());
    tokio::time::advance(Duration::from_millis(1)).await;
    flush_timers().await;
    assert!(c_hint.is_closed());
    assert!(!c_default.is_closed());

    // Default idle expires at 30,000 ms (26,000 ms later).
    tokio::time::advance(Duration::from_millis(25_999)).await;
    flush_timers().await;
    assert!(!c_default.is_closed());
    tokio::time::advance(Duration::from_millis(1)).await;
    flush_timers().await;
    assert!(c_default.is_closed());
    assert_eq!(pool.stats().idle(), 0);

    drop(pool);
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }

  // 2. A connection parked WHILE the janitor is mid-round must still expire on its 4,000 ms
  // deadline, proving the janitor published wake-for-anything before scanning slots.
  {
    let counts = MockCounts::new();
    let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 4);
    let s_trigger = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 4);
    let c_long = MockExclusiveCtrl::new(Arc::clone(&counts));
    let c_mid = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_shared(Arc::clone(&s_trigger));
    proto.push_exclusive(Arc::clone(&c_long));
    proto.push_exclusive(Arc::clone(&c_mid));

    let pool =
      ClientPool::<TokioRuntime, MockProto>::new(proto, PoolLimits::default(), &Timeouts::client());
    let o_shared = origin("mid-shared.example");
    let o_excl = origin("mid-excl.example");

    let ls = pool.checkout(&o_shared, Want::new()).await.unwrap();
    let Lease::Exclusive {
      connection: conn_long,
      home: home_long,
    } = pool
      .checkout(&o_excl, Want::new().with_at_most(Version::Http11))
      .await
      .unwrap()
    else {
      panic!("expected exclusive");
    };
    let Lease::Exclusive {
      connection: conn_mid,
      home: home_mid,
    } = pool
      .checkout(&o_excl, Want::new().with_at_most(Version::Http11))
      .await
      .unwrap()
    else {
      panic!("expected exclusive");
    };
    home_long.park(conn_long, None);
    flush_timers().await;

    // Install a hook in `s_trigger.poll_change` (which runs mid-round outside all locks) that
    // parks `conn_mid` with a 5 s hint (4,000 ms deadline).
    let parked_mid = Arc::new(Mutex::new(Some((conn_mid, home_mid))));
    {
      let parked_mid = Arc::clone(&parked_mid);
      s_trigger.set_on_poll_change(move || {
        if let Some((conn, home)) = parked_mid.lock().unwrap().take() {
          home.park(conn, Some(Duration::from_secs(5)));
        }
      });
    }
    // Wake the janitor via a change on `s_trigger` so the hook fires mid-round.
    s_trigger.push_change(Change::Open);
    flush_timers().await;
    assert!(parked_mid.lock().unwrap().is_none());
    assert_eq!(pool.stats().idle(), 2);

    tokio::time::advance(Duration::from_millis(3_999)).await;
    flush_timers().await;
    assert!(!c_mid.is_closed());

    tokio::time::advance(Duration::from_millis(1)).await;
    flush_timers().await;
    assert!(
      c_mid.is_closed(),
      "connection parked mid-round must expire at 4,000 ms"
    );
    assert!(!c_long.is_closed());

    drop(ls);
    drop(pool);
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }
}

#[tokio::test(start_paused = true)]
async fn the_janitor_looks_only_at_marked_ones() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let mut ctrls = Vec::with_capacity(100);
  for _ in 0..100 {
    let ctrl = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_exclusive(Arc::clone(&ctrl));
    ctrls.push(ctrl);
  }

  let limits = PoolLimits::default()
    .with_max_connections_per_origin(128)
    .with_max_connections(128)
    .with_max_idle(128);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = origin("hundred-idle.example");

  let mut leases = Vec::with_capacity(100);
  for _ in 0..100 {
    let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    leases.push((connection, home));
  }
  for (connection, home) in leases {
    home.park(connection, None);
  }
  flush_timers().await;
  assert_eq!(pool.stats().idle(), 100);

  for ctrl in &ctrls {
    ctrl.reset_poll_count();
  }

  ctrls[42].spoil();
  flush_timers().await;
  assert!(ctrls[42].is_closed());

  let total_polls: usize = ctrls.iter().map(|c| c.poll_count()).sum();
  assert_eq!(
    total_polls, 1,
    "janitor must poll only the one marked connection"
  );
  assert_eq!(ctrls[42].poll_count(), 1);
  assert_eq!(pool.stats().idle(), 99);

  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn an_event_that_is_no_end() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  proto.push_exclusive(Arc::clone(&c1));

  let pool =
    ClientPool::<TokioRuntime, MockProto>::new(proto, PoolLimits::default(), &Timeouts::client());
  let target = origin("session-ticket.example");

  let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  home.park(connection, None);
  flush_timers().await;
  c1.reset_poll_count();

  // First event: non-fatal (like a TLS session ticket), `poll_spoiled` returns `Pending`.
  c1.signal_spurious();
  flush_timers().await;
  assert_eq!(c1.poll_count(), 1);
  assert!(!c1.is_closed());
  assert_eq!(pool.stats().idle(), 1);

  // Second event: peer closes later. If the janitor had polled with its own waker instead of the
  // connection's mark, this close would never be observed.
  c1.spoil();
  flush_timers().await;
  assert!(c1.is_closed());
  assert_eq!(pool.stats().idle(), 0);

  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn shared_connections_tell_their_changes() {
  let counts = MockCounts::new();
  let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 4);
  let s1 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 4);
  let s1_id = s1.id;
  let s2 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 4);
  let s2_id = s2.id;
  proto.push_shared(Arc::clone(&s1));
  proto.push_shared(Arc::clone(&s2));

  let limits = PoolLimits::default()
    .with_max_connections_per_origin(1)
    .with_max_shared_per_origin(1)
    .with_max_draining_per_origin(1)
    .with_max_connections(1);
  let pool =
    PoolCore::<RuntimeTasks<TokioRuntime>, MockProto>::new(proto, limits, &Timeouts::client());
  let target = Arc::new(origin("shared-changes.example"));

  let Lease::Shared { connection, .. } = pool.checkout(&target, Want::new()).await.unwrap() else {
    panic!("expected shared");
  };
  assert_eq!(connection.id(), s1_id);
  drop(connection);
  flush_timers().await;
  assert_eq!(pool.stats().shared(), 1);

  // Transition to `NotOpen`: becomes draining (`max_draining_per_origin == 1` blocks new dials).
  s1.push_change(Change::NotOpen);
  flush_timers().await;
  assert_eq!(pool.stats().shared(), 0);
  assert_eq!(pool.stats().draining(), 1);

  // A request arriving while draining waits for a place.
  let waiter = {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
  };
  flush_timers().await;
  assert_eq!(pool.stats().waiting(), 1);

  // Transition back to `Open`: the waiter is immediately told and gets `s1`.
  s1.push_change(Change::Open);
  flush_timers().await;
  let Lease::Shared { connection, .. } = waiter.await.unwrap() else {
    panic!("expected shared lease after Open");
  };
  assert_eq!(connection.id(), s1_id);
  drop(connection);
  assert_eq!(pool.stats().shared(), 1);
  assert_eq!(pool.stats().waiting(), 0);

  // Transition to `NotOpen` again, queue a waiter, then `Ended`: waiter dials `s2` with the
  // returned permit (`max_connections == 1` proves `s1`'s permit came back).
  s1.push_change(Change::NotOpen);
  flush_timers().await;
  let waiter2 = {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
  };
  flush_timers().await;
  assert_eq!(pool.stats().waiting(), 1);

  s1.push_change(Change::Ended);
  flush_timers().await;
  let Lease::Shared { connection, .. } = waiter2.await.unwrap() else {
    panic!("expected shared lease on s2 after Ended");
  };
  assert_eq!(connection.id(), s2_id);
  assert!(s1.is_closed());
  assert_eq!(pool.stats().shared(), 1);
  assert_eq!(pool.stats().draining(), 0);
  assert_eq!(pool.inner.permits.used(), 1);

  drop(connection);
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn offers() {
  let counts = MockCounts::new();
  let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 4);
  let h2 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 4);
  let h2_id = h2.id;
  proto.push_shared(Arc::clone(&h2));

  let limits = PoolLimits::default()
    .with_max_shared_per_origin(1)
    .with_max_connections(2);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let origin_a = origin("offer-a.example");
  let origin_b = origin("offer-b.example");

  // Establish H2 on origin_a (permit 1/2).
  let lease = pool.checkout(&origin_a, Want::new()).await.unwrap();
  drop(lease);
  flush_timers().await;

  // Offer H3 on origin_a (permit 2/2): higher version is used at once.
  let h3 = MockSharedCtrl::new(Arc::clone(&counts), Version::H3, 4);
  let h3_id = h3.id;
  pool.offer(
    &origin_a,
    Established::Shared(MockShared::new(Arc::clone(&h3))),
  );
  let Lease::Shared { connection, reused } = pool.checkout(&origin_a, Want::new()).await.unwrap()
  else {
    panic!("expected shared");
  };
  assert_eq!(connection.id(), h3_id);
  assert!(reused);
  drop(connection);

  // Requests restricted to H2 still use H2.
  let Lease::Shared { connection, .. } = pool
    .checkout(&origin_a, Want::new().with_at_most(Version::H2))
    .await
    .unwrap()
  else {
    panic!("expected H2");
  };
  assert_eq!(connection.id(), h2_id);
  drop(connection);

  // Offer without a permit (2/2 permits in use): closed immediately.
  let no_permit = MockSharedCtrl::new(Arc::clone(&counts), Version::H3, 4);
  pool.offer(
    &origin_b,
    Established::Shared(MockShared::new(Arc::clone(&no_permit))),
  );
  assert!(no_permit.is_closed());

  // End H2 so permit 2 is free again, then test surplus (too many H3) and exclusive offers.
  h2.push_change(Change::Ended);
  flush_timers().await;
  assert!(h2.is_closed());

  let h3_surplus = MockSharedCtrl::new(Arc::clone(&counts), Version::H3, 4);
  pool.offer(
    &origin_a,
    Established::Shared(MockShared::new(Arc::clone(&h3_surplus))),
  );
  assert!(h3_surplus.is_closed());

  let excl = MockExclusiveCtrl::new(Arc::clone(&counts));
  pool.offer(
    &origin_a,
    Established::Exclusive(MockExclusive::new(Arc::clone(&excl))),
  );
  assert!(excl.is_closed());

  // Offer when no permit is free even with an idle exclusive connection: idle is NOT evicted.
  let idle_ctrl = MockExclusiveCtrl::new(Arc::clone(&counts));
  pool.protocol().push_exclusive(Arc::clone(&idle_ctrl));
  let Lease::Exclusive { connection, home } = pool
    .checkout(&origin_b, Want::new().with_at_most(Version::Http11))
    .await
    .unwrap()
  else {
    panic!("expected exclusive");
  };
  home.park(connection, None);
  let blocked_offer = MockSharedCtrl::new(Arc::clone(&counts), Version::H3, 4);
  pool.offer(
    &origin_b,
    Established::Shared(MockShared::new(Arc::clone(&blocked_offer))),
  );
  assert!(blocked_offer.is_closed());
  assert!(!idle_ctrl.is_closed());

  // Retired slot is looked up again: close the idle connection on origin_b (retiring its slot),
  // then offer a shared connection on origin_b and verify checkout finds it.
  idle_ctrl.spoil();
  flush_timers().await;
  assert!(idle_ctrl.is_closed());
  let after_retire = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 4);
  let after_retire_id = after_retire.id;
  pool.offer(
    &origin_b,
    Established::Shared(MockShared::new(Arc::clone(&after_retire))),
  );
  let Lease::Shared { connection, .. } = pool.checkout(&origin_b, Want::new()).await.unwrap()
  else {
    panic!("expected offered connection on fresh slot");
  };
  assert_eq!(connection.id(), after_retire_id);
  drop(connection);

  // Also test retiring a slot concurrently with `offer` across origins.
  {
    let counts_r = MockCounts::new();
    let proto_r = MockProto::shared(Arc::clone(&counts_r), Version::H2, 4);
    let pool_r =
      PoolCore::<RuntimeTasks<TokioRuntime>, MockProto>::new(proto_r, limits, &Timeouts::client());
    let origin_c = origin("offer-retire-race.example");
    // Retire the empty slot, then offer on the same origin and verify a fresh slot accepts it.
    let slot_old = pool_r.inner.lookup_slot(&origin_c);
    pool_r.inner.try_retire(&slot_old);
    let offered = MockSharedCtrl::new(Arc::clone(&counts_r), Version::H3, 4);
    let offered_id = offered.id;
    pool_r.offer(
      &origin_c,
      Established::Shared(MockShared::new(Arc::clone(&offered))),
    );
    let Lease::Shared { connection, .. } = pool_r.checkout(&origin_c, Want::new()).await.unwrap()
    else {
      panic!("expected offered shared connection");
    };
    assert_eq!(connection.id(), offered_id);
    drop((connection, pool_r));
    flush_timers().await;
    assert_eq!(counts_r.opened(), counts_r.closed());
  }

  // WeakClientPool::upgrade works while alive and returns None after drop.
  let weak = pool.downgrade();
  assert!(weak.upgrade().is_some());
  drop(pool);
  assert!(weak.upgrade().is_none());
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn reused_means_used() {
  // Exclusive: own dial is not reused; connection dialled during wait and used by another request
  // IS reused.
  {
    let counts = MockCounts::new();
    let proto = MockProto::exclusive(Arc::clone(&counts));
    let gate1 = Gate::new();
    let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_gated(Arc::clone(&gate1));

    let limits = PoolLimits::default().with_max_connections_per_origin(1);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = Arc::new(origin("reused-excl.example"));

    let req1 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
    };
    yield_many().await;

    // Request 2 starts waiting while Request 1 is still dialling.
    let req2 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
    };
    yield_many().await;

    gate1.send(Ok(Established::Exclusive(MockExclusive::new(c1))));
    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = req1.await.unwrap()
    else {
      panic!("expected exclusive");
    };
    assert!(!home1.is_reused(), "own dial must not be reused");

    // Request 1 finishes its exchange and parks `conn1`, handing it to Request 2.
    home1.park(conn1, None);
    let Lease::Exclusive {
      connection: conn2,
      home: home2,
    } = req2.await.unwrap()
    else {
      panic!("expected exclusive");
    };
    assert!(
      home2.is_reused(),
      "connection used by another request during wait must be reused"
    );
    drop((conn2, home2, pool));
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }

  // Exclusive: a dialled-beside connection that lost its race and waited idle counts as reused.
  {
    let counts = MockCounts::new();
    let proto = MockProto::exclusive(Arc::clone(&counts));
    let gate1 = Gate::new();
    let gate2 = Gate::new();
    let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
    let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
    let c2_id = c2.id;
    proto.push_gated(Arc::clone(&gate1));
    proto.push_gated(Arc::clone(&gate2));

    let limits = PoolLimits::default().with_max_connections_per_origin(2);
    let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
    let target = Arc::new(origin("reused-race-idle.example"));

    let req1 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
    };
    yield_many().await;
    gate1.send(Ok(Established::Exclusive(MockExclusive::new(c1))));
    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = req1.await.unwrap()
    else {
      panic!("expected exclusive");
    };
    assert!(!home1.is_reused());

    // Origin is now known exclusive: Request 2 dials beside while waiting for a parked connection.
    let req2 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
    };
    yield_many().await;
    assert_eq!(pool.stats().dialing(), 1);

    // Request 1 parks `conn1`, winning the race for Request 2 and detaching `gate2`.
    home1.park(conn1, None);
    let Lease::Exclusive {
      connection: conn2,
      home: home2,
    } = req2.await.unwrap()
    else {
      panic!("expected exclusive");
    };
    assert!(home2.is_reused());
    drop((conn2, home2));
    yield_many().await;

    // The losing dial finishes with no waiter and rests idle in the pool.
    gate2.send(Ok(Established::Exclusive(MockExclusive::new(c2))));
    yield_many().await;
    assert_eq!(pool.stats().idle(), 1);

    // Request 3 pops that never-used connection from `idle`: it MUST be marked reused.
    let Lease::Exclusive {
      connection: conn3,
      home: home3,
    } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    assert_eq!(conn3.ctrl.id, c2_id);
    assert!(
      home3.is_reused(),
      "exclusive connection popped from idle after losing a race must count as reused"
    );
    drop((conn3, home3, pool));
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }

  // Shared: reused by its age relative to checkout start.
  {
    let counts = MockCounts::new();
    let proto = MockProto::shared(Arc::clone(&counts), Version::H2, 8);
    let gate = Gate::new();
    let s1 = MockSharedCtrl::new(Arc::clone(&counts), Version::H2, 8);
    proto.push_gated(Arc::clone(&gate));

    let pool =
      ClientPool::<TokioRuntime, MockProto>::new(proto, PoolLimits::default(), &Timeouts::client());
    let target = Arc::new(origin("reused-shared.example"));

    let req1 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
    };
    yield_many().await;
    tokio::time::advance(Duration::from_millis(5)).await;
    let req2 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
    };
    yield_many().await;

    tokio::time::advance(Duration::from_millis(5)).await;
    gate.send(Ok(Established::Shared(MockShared::new(s1))));

    let Lease::Shared { reused: r1, .. } = req1.await.unwrap() else {
      panic!("expected shared");
    };
    let Lease::Shared { reused: r2, .. } = req2.await.unwrap() else {
      panic!("expected shared");
    };
    assert!(!r1, "dialler's own shared connection is not reused");
    assert!(
      !r2,
      "waiter that began before dial ended does not see reused"
    );

    tokio::time::advance(Duration::from_millis(1)).await;
    let Lease::Shared { reused: r3, .. } = pool.checkout(&target, Want::new()).await.unwrap()
    else {
      panic!("expected shared");
    };
    assert!(r3, "checkout after connection was born sees reused");

    drop(pool);
    flush_timers().await;
    assert_eq!(counts.opened(), counts.closed());
  }
}

#[tokio::test(start_paused = true)]
async fn max_idle_over_all_origins() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let mut ctrls = Vec::with_capacity(4);
  for _ in 0..4 {
    let ctrl = MockExclusiveCtrl::new(Arc::clone(&counts));
    proto.push_exclusive(Arc::clone(&ctrl));
    ctrls.push(ctrl);
  }

  let limits = PoolLimits::default()
    .with_max_connections(10)
    .with_max_idle(3);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());

  for idx in 0..4 {
    let to = origin(&format!("max-idle-{idx}.example"));
    let Lease::Exclusive { connection, home } = pool.checkout(&to, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    home.park(connection, None);
    tokio::time::advance(Duration::from_millis(10)).await;
  }

  assert_eq!(pool.stats().idle(), 3);
  assert!(ctrls[0].is_closed(), "oldest idle origin 0 must be evicted");
  assert!(!ctrls[1].is_closed());
  assert!(!ctrls[2].is_closed());
  assert!(!ctrls[3].is_closed());

  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn nothing_may_be_idle() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c3 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let gate3 = Gate::new();
  proto.push_exclusive(Arc::clone(&c1));
  proto.push_exclusive(Arc::clone(&c2));
  proto.push_gated(Arc::clone(&gate3));

  let timeouts = Timeouts::client().with_idle(Some(Duration::ZERO));
  let pool =
    PoolCore::<RuntimeTasks<TokioRuntime>, MockProto>::new(proto, PoolLimits::default(), &timeouts);
  let target = Arc::new(origin("no-idle.example"));

  // 1. Parked connection closes before `park` returns, without involving the janitor.
  let Lease::Exclusive {
    connection: conn1,
    home: home1,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  flush_timers().await;
  let rounds_before = pool.inner.janitor.rounds();
  home1.park(conn1, None);
  assert!(c1.is_closed(), "parked connection must close synchronously");
  assert_eq!(pool.stats().idle(), 0);
  flush_timers().await;
  assert_eq!(
    pool.inner.janitor.rounds(),
    rounds_before,
    "janitor must have no part in closing parked conn with idle == 0"
  );

  // 2. A lost dial's connection also closes before settling returns, without involving the janitor.
  let Lease::Exclusive {
    connection: conn2,
    home: home2,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  let req_race = {
    let pool = pool.clone();
    let target = Arc::clone(&target);
    tokio::spawn(async move { pool.checkout(&target, Want::new()).await.unwrap() })
  };
  yield_many().await;
  // Hand `conn2` to `req_race`, detaching dial #3.
  home2.park(conn2, None);
  let lease_race = req_race.await.unwrap();

  let rounds_before_lost = pool.inner.janitor.rounds();
  gate3.send(Ok(Established::Exclusive(MockExclusive::new(Arc::clone(
    &c3,
  )))));
  yield_many().await;
  assert!(
    c3.is_closed(),
    "lost dial connection must close immediately"
  );
  assert_eq!(pool.stats().idle(), 0);
  assert_eq!(
    pool.inner.janitor.rounds(),
    rounds_before_lost,
    "janitor must have no part in closing lost dial conn with idle == 0"
  );

  drop(lease_race);
  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[test]
fn dropped_on_a_plain_thread() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let limits = PoolLimits::default().with_max_connections_per_origin(1);
  let pool = ClientPool::<TokioRuntime, MockProto>::new(proto, limits, &Timeouts::client());
  let target = origin("plain-thread.example");

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();

  let lease1 = rt.block_on(async { pool.checkout(&target, Want::new()).await.unwrap() });
  let mut waiter_fut = Box::pin(pool.checkout(&target, Want::new()));
  rt.block_on(async {
    let mut cx = Context::from_waker(Waker::noop());
    assert!(waiter_fut.as_mut().poll(&mut cx).is_pending());
  });

  // End the runtime completely BEFORE dropping waiter, lease, and pool on plain threads.
  drop(rt);

  drop(waiter_fut);
  std::thread::spawn(move || {
    drop(lease1);
  })
  .join()
  .unwrap();
  std::thread::spawn(move || {
    drop(pool);
  })
  .join()
  .unwrap();

  assert_eq!(counts.opened(), counts.closed());
}

#[test]
fn a_client_that_outlives_its_runtime() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  proto.push_exclusive(Arc::clone(&c1));
  proto.push_exclusive(Arc::clone(&c2));

  let pool =
    ClientPool::<TokioRuntime, MockProto>::new(proto, PoolLimits::default(), &Timeouts::client());
  let origin_a = origin("rt1.example");
  let origin_b = origin("rt2.example");

  let rt1 = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  rt1.block_on(async {
    let Lease::Exclusive { connection, home } =
      pool.checkout(&origin_a, Want::new()).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    home.park(connection, None);
    yield_many().await;
  });
  // Shut down runtime 1, then spoil `c1` while no runtime/janitor exists (leaving its mark set).
  drop(rt1);
  c1.spoil();
  assert!(!c1.is_closed());

  // Runtime 2 starts a fresh janitor on the next checkout and closes `c1`.
  let rt2 = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  rt2.block_on(async {
    let lease2 = pool.checkout(&origin_b, Want::new()).await.unwrap();
    yield_many().await;
    assert!(
      c1.is_closed(),
      "new janitor in rt2 must close spoiled conn from rt1"
    );
    drop(lease2);
  });
  drop(pool);
  drop(rt2);
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn the_last_handle_closes_the_idle_ones() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let c1 = MockExclusiveCtrl::new(Arc::clone(&counts));
  let c2 = MockExclusiveCtrl::new(Arc::clone(&counts));
  proto.push_exclusive(Arc::clone(&c1));
  proto.push_exclusive(Arc::clone(&c2));

  let limits = PoolLimits::default().with_max_connections_per_origin(2);
  let pool =
    PoolCore::<RuntimeTasks<TokioRuntime>, MockProto>::new(proto, limits, &Timeouts::client());
  let janitor = Arc::clone(&pool.inner.janitor);
  let target = origin("same-origin-drop.example");

  let Lease::Exclusive {
    connection: conn1,
    home: home1,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  let Lease::Exclusive {
    connection: conn2,
    home: home2,
  } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  // `c1` is idle while `c2` is still out on the SAME origin.
  home1.park(conn1, None);
  flush_timers().await;
  assert!(janitor.is_running());
  assert!(!c1.is_closed());
  assert!(!c2.is_closed());

  // Drop the last handle while `(conn2, home2)` is still out.
  let weak = pool.downgrade();
  drop(pool);
  assert!(weak.upgrade().is_none());
  assert!(
    c1.is_closed(),
    "idle connection of the same origin must close immediately when last handle drops"
  );
  assert!(!c2.is_closed());

  flush_timers().await;
  assert!(
    !janitor.is_running(),
    "janitor must end after last handle drops"
  );

  // Parking `conn2` after the pool is gone closes it and does not keep it alive.
  home2.park(conn2, None);
  assert!(c2.is_closed());
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test]
async fn the_types_can_name_each_other() {
  struct RecursiveConn<H> {
    home: Option<H>,
  }

  impl<H: Send + 'static> Exclusive for RecursiveConn<H> {
    fn poll_spoiled(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
      Poll::Pending
    }
  }

  #[derive(Clone)]
  enum NoShared {}

  impl Shared for NoShared {
    fn version(&self) -> Version {
      match *self {}
    }

    fn is_open(&self) -> bool {
      match *self {}
    }

    fn free_streams(&self) -> usize {
      match *self {}
    }

    fn queued(&self) -> usize {
      match *self {}
    }
  }

  impl SharedConnection for NoShared {
    fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
      match *self {}
    }
  }

  struct RecursiveProto;

  impl Protocol for RecursiveProto {
    type Exclusive = RecursiveConn<Home<Self>>;
    type Shared = NoShared;

    fn connect(
      &self,
      _to: &Origin,
      _at_most: Version,
    ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
      Box::pin(std::future::ready(Ok(Established::Exclusive(
        RecursiveConn { home: None },
      ))))
    }

    fn only_exclusive(&self, _to: &Origin) -> bool {
      true
    }
  }

  fn assert_send_sync<T: Send + Sync>() {}
  fn assert_send<T: Send>(_: &T) {}

  assert_send_sync::<ClientPool<TokioRuntime, RecursiveProto>>();

  let pool = ClientPool::<TokioRuntime, RecursiveProto>::new(
    RecursiveProto,
    PoolLimits::default(),
    &Timeouts::client(),
  );
  let target = origin("recursive.example");
  let fut = pool.checkout(&target, Want::new());
  assert_send(&fut);
  let Lease::Exclusive {
    mut connection,
    home,
  } = fut.await.unwrap();
  connection.home = Some(home);
  let home = connection.home.take().unwrap();
  home.park(connection, None);
}

static WARM_TEST_SPAWNS: AtomicUsize = AtomicUsize::new(0);

struct CountingTokioTasks;

impl Tasks for CountingTokioTasks {
  type Sleep = RuntimeSleep<TokioRuntime>;

  fn now() -> Instant {
    LazyTimer::<TokioRuntime>::now()
  }

  fn sleep_until(at: Instant) -> Self::Sleep {
    RuntimeTasks::<TokioRuntime>::sleep_until(at)
  }

  fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    WARM_TEST_SPAWNS.fetch_add(1, Ordering::SeqCst);
    TokioRuntime::spawn_detach(task);
  }

  fn runtime() -> Option<RuntimeId> {
    RuntimeTasks::<TokioRuntime>::runtime()
  }
}

#[tokio::test(start_paused = true)]
async fn a_warm_checkout_costs_two_locks() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(Arc::clone(&counts));
  let pool = PoolCore::<CountingTokioTasks, MockProto>::new(
    proto,
    PoolLimits::default(),
    &Timeouts::client(),
  );
  let target = origin("warm-locks.example");

  // Warmup: dial once, park, and let the janitor publish its 30 s sleep deadline.
  let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  home.park(connection, None);
  flush_timers().await;

  let reads_before = pool.inner.map_reads();
  let writes_before = pool.inner.map_writes();
  let slot_locks_before = pool.inner.slot_lock_count(&target).unwrap();
  let spawns_before = WARM_TEST_SPAWNS.load(Ordering::SeqCst);
  let wakes_before = pool.inner.janitor.wakes();
  let rounds_before = pool.inner.janitor.rounds();

  let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive");
  };
  assert!(home.is_reused());
  home.park(connection, None);

  assert_eq!(pool.inner.map_reads() - reads_before, 1, "map read once");
  assert_eq!(pool.inner.map_writes() - writes_before, 0, "no map write");
  assert_eq!(
    pool.inner.slot_lock_count(&target).unwrap() - slot_locks_before,
    2,
    "slot locked twice (checkout + park)"
  );
  assert_eq!(
    WARM_TEST_SPAWNS.load(Ordering::SeqCst) - spawns_before,
    0,
    "nothing spawned"
  );
  assert_eq!(
    pool.inner.janitor.wakes() - wakes_before,
    0,
    "janitor not woken"
  );
  yield_many().await;
  assert_eq!(
    pool.inner.janitor.rounds() - rounds_before,
    0,
    "janitor did not run"
  );

  drop(pool);
  flush_timers().await;
  assert_eq!(counts.opened(), counts.closed());
}

#[tokio::test(start_paused = true)]
async fn snapshot_slots_returns_origins_in_creation_order() {
  let counts = MockCounts::new();
  let proto = MockProto::exclusive(counts);
  let pool = ClientPool::<TokioRuntime, _>::new(proto, PoolLimits::default(), &Timeouts::client());
  let expected: Vec<Origin> = (0..32)
    .map(|i| origin(&format!("slot-order-{i:02}.example")))
    .collect();
  for target in &expected {
    let _ = pool.core.inner.lookup_slot(target);
  }
  let got: Vec<Origin> = pool
    .core
    .inner
    .snapshot_slots()
    .into_iter()
    .map(|slot| slot.origin.clone())
    .collect();
  assert_eq!(got, expected);
}
