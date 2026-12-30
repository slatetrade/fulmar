//! Exhaustive concurrency models of the async pool under `loom`.

use super::super::{
  Lease, RuntimeId, Tasks,
  checkout::PoolCore,
  state::Faults,
  sync::{AtomicBool, AtomicWaker, Ordering},
};
use crate::{Change, Established, Exclusive, Parking, Protocol, SharedConnection};
use fulmar_proto::{
  Error, Origin, Timeouts, Version,
  pool::{PoolLimits, Shared, Want},
};
use loom::{future::block_on, sync::Notify, thread};
use std::{
  cell::RefCell,
  collections::VecDeque,
  env,
  future::{Future, Pending, poll_fn},
  pin::{Pin, pin},
  process::Command,
  sync::{
    Arc, Mutex as StdMutex, OnceLock,
    atomic::{AtomicUsize as StdAtomicUsize, Ordering as StdOrdering},
  },
  task::{Context, Poll, Waker},
  time::Instant,
};

type BoxTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

thread_local! {
  /// Tasks spawned through [`LoomTasks::spawn`] during the current loom execution.
  static SPAWNED: RefCell<VecDeque<BoxTask>> = const { RefCell::new(VecDeque::new()) };
}

fn clear_spawned() {
  let tasks: VecDeque<BoxTask> = SPAWNED.with(|q| std::mem::take(&mut *q.borrow_mut()));
  drop(tasks);
}

fn pop_spawned() -> Option<BoxTask> {
  SPAWNED.with(|q| q.borrow_mut().pop_front())
}

/// Manual [`Tasks`] implementation for `loom` models.
struct LoomTasks;

impl Tasks for LoomTasks {
  type Sleep = Pending<()>;

  fn now() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
  }

  fn sleep_until(_at: Instant) -> Self::Sleep {
    std::future::pending()
  }

  fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    SPAWNED.with(|q| q.borrow_mut().push_back(Box::pin(task)));
  }

  fn runtime() -> Option<RuntimeId> {
    None
  }
}

/// Runs a `loom` model with a preemption bound of 3.
fn check_model(model: impl Fn() + Send + Sync + 'static) {
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound = Some(3);
  builder.check(move || {
    clear_spawned();
    model();
    clear_spawned();
  });
}

/// Shared counters for a mock protocol under `loom` (test bookkeeping only, not synchronized by
/// `loom` so they do not add spurious preemption points).
struct Counts {
  opened: StdAtomicUsize,
  closed: StdAtomicUsize,
  polled: StdAtomicUsize,
}

impl Counts {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      opened: StdAtomicUsize::new(0),
      closed: StdAtomicUsize::new(0),
      polled: StdAtomicUsize::new(0),
    })
  }

  fn opened(&self) -> usize {
    self.opened.load(StdOrdering::SeqCst)
  }

  fn closed(&self) -> usize {
    self.closed.load(StdOrdering::SeqCst)
  }
}

/// Control handle for a mock exclusive connection under `loom`.
struct LoomExclusiveCtrl {
  spoiled: AtomicBool,
  closed: AtomicBool,
  waker: AtomicWaker,
  closed_waker: AtomicWaker,
  counts: Arc<Counts>,
}

impl LoomExclusiveCtrl {
  fn new(counts: Arc<Counts>) -> Arc<Self> {
    Arc::new(Self {
      spoiled: AtomicBool::new(false),
      closed: AtomicBool::new(false),
      waker: AtomicWaker::new(),
      closed_waker: AtomicWaker::new(),
      counts,
    })
  }

  fn spoil(&self) {
    self.spoiled.store(true, Ordering::SeqCst);
    self.waker.wake();
  }

  fn signal_spurious(&self) {
    self.waker.wake();
  }

  async fn wait_closed(&self) {
    poll_fn(|cx| {
      if self.closed.load(Ordering::SeqCst) {
        return Poll::Ready(());
      }
      self.closed_waker.register_by_ref(cx.waker());
      if self.closed.load(Ordering::SeqCst) {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }
}

struct LoomExclusive {
  ctrl: Arc<LoomExclusiveCtrl>,
}

impl Exclusive for LoomExclusive {
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.ctrl.counts.polled.fetch_add(1, StdOrdering::SeqCst);
    self.ctrl.waker.register_by_ref(cx.waker());
    if self.ctrl.spoiled.load(Ordering::SeqCst) {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  }
}

impl Drop for LoomExclusive {
  fn drop(&mut self) {
    self.ctrl.counts.closed.fetch_add(1, StdOrdering::SeqCst);
    self.ctrl.closed.store(true, Ordering::SeqCst);
    self.ctrl.closed_waker.wake();
  }
}

/// Control handle for a mock shared connection under `loom`.
struct LoomSharedCtrl {
  open: AtomicBool,
  ended: AtomicBool,
  reported_ended: AtomicBool,
  registered: AtomicBool,
  closed: AtomicBool,
  waker: AtomicWaker,
  registered_waker: AtomicWaker,
  closed_waker: AtomicWaker,
  counts: Arc<Counts>,
}

impl LoomSharedCtrl {
  fn new(counts: Arc<Counts>) -> Arc<Self> {
    Arc::new(Self {
      open: AtomicBool::new(true),
      ended: AtomicBool::new(false),
      reported_ended: AtomicBool::new(false),
      registered: AtomicBool::new(false),
      closed: AtomicBool::new(false),
      waker: AtomicWaker::new(),
      registered_waker: AtomicWaker::new(),
      closed_waker: AtomicWaker::new(),
      counts,
    })
  }

  fn end(&self) {
    self.open.store(false, Ordering::SeqCst);
    self.ended.store(true, Ordering::SeqCst);
    self.waker.wake();
  }

  async fn wait_registered(&self) {
    poll_fn(|cx| {
      if self.registered.load(Ordering::SeqCst) {
        return Poll::Ready(());
      }
      self.registered_waker.register_by_ref(cx.waker());
      if self.registered.load(Ordering::SeqCst) {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }

  async fn wait_closed(&self) {
    poll_fn(|cx| {
      if self.closed.load(Ordering::SeqCst) {
        return Poll::Ready(());
      }
      self.closed_waker.register_by_ref(cx.waker());
      if self.closed.load(Ordering::SeqCst) {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }
}

struct LoomSharedDrop {
  ctrl: Arc<LoomSharedCtrl>,
}

impl Drop for LoomSharedDrop {
  fn drop(&mut self) {
    self.ctrl.counts.closed.fetch_add(1, StdOrdering::SeqCst);
    self.ctrl.closed.store(true, Ordering::SeqCst);
    self.ctrl.closed_waker.wake();
  }
}

#[derive(Clone)]
struct LoomShared {
  drop_guard: Arc<LoomSharedDrop>,
}

impl Shared for LoomShared {
  fn version(&self) -> Version {
    Version::H2
  }

  fn is_open(&self) -> bool {
    self.drop_guard.ctrl.open.load(Ordering::SeqCst)
  }

  fn free_streams(&self) -> usize {
    4
  }

  fn queued(&self) -> usize {
    0
  }
}

impl SharedConnection for LoomShared {
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    let ctrl = &self.drop_guard.ctrl;
    ctrl.counts.polled.fetch_add(1, StdOrdering::SeqCst);
    ctrl.waker.register_by_ref(cx.waker());
    ctrl.registered.store(true, Ordering::SeqCst);
    ctrl.registered_waker.wake();
    if ctrl.ended.load(Ordering::SeqCst) && !ctrl.reported_ended.swap(true, Ordering::SeqCst) {
      return Poll::Ready(Change::Ended);
    }
    Poll::Pending
  }
}

/// A dial that is ready when it is polled for the second time: by its request, or by somebody who
/// goes on with it.
struct Second {
  was_polled: bool,
  made: Option<Established<LoomProto>>,
}

impl Future for Second {
  type Output = Result<Established<LoomProto>, Error>;

  fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
    if !self.was_polled {
      self.was_polled = true;
      return Poll::Pending;
    }
    Poll::Ready(Ok(self.made.take().expect("polled after its end")))
  }
}

enum LoomDialPlan {
  Exclusive(Arc<LoomExclusiveCtrl>),
  /// The same, from the second poll on.
  Second(Arc<LoomExclusiveCtrl>),
  Shared(Arc<LoomSharedCtrl>),
  Pending,
}

struct LoomProto {
  only_exclusive: bool,
  counts: Arc<Counts>,
  plans: StdMutex<VecDeque<LoomDialPlan>>,
}

impl LoomProto {
  fn new(only_exclusive: bool, counts: Arc<Counts>, plans: Vec<LoomDialPlan>) -> Self {
    Self {
      only_exclusive,
      counts,
      plans: StdMutex::new(plans.into()),
    }
  }
}

impl Protocol for LoomProto {
  type Exclusive = LoomExclusive;
  type Shared = LoomShared;

  fn connect(
    &self,
    _to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let next = self.plans.lock().unwrap().pop_front();
    match next {
      Some(LoomDialPlan::Exclusive(ctrl)) => {
        self.counts.opened.fetch_add(1, StdOrdering::SeqCst);
        Box::pin(std::future::ready(Ok(Established::Exclusive(
          LoomExclusive { ctrl },
        ))))
      }
      Some(LoomDialPlan::Second(ctrl)) => {
        self.counts.opened.fetch_add(1, StdOrdering::SeqCst);
        Box::pin(Second {
          was_polled: false,
          made: Some(Established::Exclusive(LoomExclusive { ctrl })),
        })
      }
      Some(LoomDialPlan::Shared(ctrl)) => {
        self.counts.opened.fetch_add(1, StdOrdering::SeqCst);
        Box::pin(std::future::ready(Ok(Established::Shared(LoomShared {
          drop_guard: Arc::new(LoomSharedDrop { ctrl }),
        }))))
      }
      Some(LoomDialPlan::Pending) => Box::pin(std::future::pending()),
      None => {
        self.counts.opened.fetch_add(1, StdOrdering::SeqCst);
        let ctrl = LoomExclusiveCtrl::new(Arc::clone(&self.counts));
        Box::pin(std::future::ready(Ok(Established::Exclusive(
          LoomExclusive { ctrl },
        ))))
      }
    }
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    self.only_exclusive
  }
}

fn origin(host: &str) -> Origin {
  Origin::parse(&format!("http://{host}")).unwrap()
}

fn no_timeouts() -> Timeouts {
  Timeouts::client().with_pool_wait(None).with_idle(None)
}

fn assert_clean_stats(pool: &PoolCore<LoomTasks, LoomProto>, counts: &Counts, check_permits: bool) {
  let stats = pool.stats();
  assert_eq!(stats.waiting(), 0, "waiting != 0: {stats:?}");
  assert_eq!(stats.busy(), 0, "busy != 0: {stats:?}");
  assert_eq!(stats.dialing(), 0, "dialing != 0: {stats:?}");
  assert_eq!(stats.shared(), 0, "shared != 0: {stats:?}");
  assert_eq!(stats.draining(), 0, "draining != 0: {stats:?}");
  assert_eq!(
    counts.opened() - counts.closed(),
    stats.idle(),
    "open connections != idle: opened={} closed={} stats={stats:?}",
    counts.opened(),
    counts.closed(),
  );
  if check_permits {
    assert_eq!(pool.inner.permits.used(), stats.idle());
  }
}

/// One-shot signal resistant to spurious wakeups from `loom::sync::Notify`.
struct Latch {
  ready: AtomicBool,
  notify: Notify,
}

impl Latch {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      ready: AtomicBool::new(false),
      notify: Notify::new(),
    })
  }

  fn set(&self) {
    self.ready.store(true, Ordering::Release);
    self.notify.notify();
  }

  fn wait(&self) {
    while !self.ready.load(Ordering::Acquire) {
      self.notify.wait();
    }
  }
}

fn run_hand_over_against_a_drop(faults: Faults) {
  check_model(move || {
    let counts = Counts::new();
    let c1 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(true, Arc::clone(&counts), vec![LoomDialPlan::Exclusive(c1)]);
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(1)
      .with_max_connections(2);
    let pool =
      PoolCore::<LoomTasks, LoomProto>::new_with_faults(proto, limits, &no_timeouts(), faults);
    let target = Arc::new(origin("handover.example"));

    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = block_on(pool.checkout(&target, Want::new())).unwrap()
    else {
      panic!("expected exclusive lease");
    };

    let queued = Latch::new();
    let waiter = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      let queued = Arc::clone(&queued);
      thread::spawn(move || {
        let mut fut = pin!(pool.checkout(&target, Want::new()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        queued.set();
        drop(fut);
      })
    };

    queued.wait();
    home1.park(conn1, None);
    waiter.join().unwrap();

    assert_clean_stats(&pool, &counts, true);
    assert_eq!(pool.stats().idle(), 1);
    drop(pool);
    clear_spawned();
    assert_eq!(counts.opened(), counts.closed());
  });
}

fn run_order_to_dial_against_a_drop(faults: Faults) {
  check_model(move || {
    let counts = Counts::new();
    let c2 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(
      false,
      Arc::clone(&counts),
      vec![LoomDialPlan::Pending, LoomDialPlan::Exclusive(c2)],
    );
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(1)
      .with_max_connections(2);
    let pool =
      PoolCore::<LoomTasks, LoomProto>::new_with_faults(proto, limits, &no_timeouts(), faults);
    let target = Arc::new(origin("dial-drop.example"));

    let dial1_started = Latch::new();
    let w2_queued = Latch::new();
    let w3_queued_for_d1 = Latch::new();
    let w3_queued_for_w2 = Latch::new();

    let t1 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      let dial1_started = Arc::clone(&dial1_started);
      let w3_queued_for_d1 = Arc::clone(&w3_queued_for_d1);
      thread::spawn(move || {
        let mut fut = pin!(pool.checkout(&target, Want::new()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        dial1_started.set();
        w3_queued_for_d1.wait();
        drop(fut);
      })
    };

    let t2 = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      let dial1_started = Arc::clone(&dial1_started);
      let w2_queued = Arc::clone(&w2_queued);
      let w3_queued_for_w2 = Arc::clone(&w3_queued_for_w2);
      thread::spawn(move || {
        dial1_started.wait();
        let mut fut = pin!(pool.checkout(&target, Want::new()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        w2_queued.set();
        w3_queued_for_w2.wait();
        drop(fut);
      })
    };

    w2_queued.wait();
    let lease3 = {
      let mut fut3 = pin!(pool.checkout(&target, Want::new()));
      let mut cx = Context::from_waker(Waker::noop());
      assert!(fut3.as_mut().poll(&mut cx).is_pending());
      w3_queued_for_d1.set();
      w3_queued_for_w2.set();
      block_on(fut3).unwrap()
    };
    t1.join().unwrap();
    t2.join().unwrap();
    drop(lease3);

    assert_clean_stats(&pool, &counts, true);
    assert_eq!(pool.stats().idle(), 0);
    drop(pool);
    clear_spawned();
    assert_eq!(counts.opened(), counts.closed());
  });
}

fn run_retiring_slot_against_a_checkout(faults: Faults) {
  check_model(move || {
    let counts = Counts::new();
    let c1 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let c2 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(
      true,
      Arc::clone(&counts),
      vec![LoomDialPlan::Exclusive(c1), LoomDialPlan::Exclusive(c2)],
    );
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(2)
      .with_max_connections(2);
    let pool =
      PoolCore::<LoomTasks, LoomProto>::new_with_faults(proto, limits, &no_timeouts(), faults);
    let target = Arc::new(origin("retire.example"));

    let lease1 = block_on(pool.checkout(&target, Want::new())).unwrap();

    let closer = thread::spawn(move || {
      drop(lease1);
    });

    let Lease::Exclusive {
      connection: conn2,
      home: home2,
    } = block_on(pool.checkout(&target, Want::new())).unwrap()
    else {
      panic!("expected exclusive lease");
    };

    closer.join().unwrap();

    assert_eq!(pool.stats().busy(), 1);
    home2.park(conn2, None);

    assert_clean_stats(&pool, &counts, true);
    assert_eq!(pool.stats().idle(), 1);
    drop(pool);
    clear_spawned();
    assert_eq!(counts.opened(), counts.closed());
  });
}

#[test]
fn a_hand_over_against_a_drop() {
  run_hand_over_against_a_drop(Faults::default());
}

#[test]
fn an_order_to_dial_against_a_drop() {
  run_order_to_dial_against_a_drop(Faults::default());
}

#[test]
fn a_retiring_slot_against_a_checkout() {
  run_retiring_slot_against_a_checkout(Faults::default());
}

#[test]
fn a_mark_between_parking_and_the_lock() {
  check_model(|| {
    let counts = Counts::new();
    let c1 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(
      true,
      Arc::clone(&counts),
      vec![LoomDialPlan::Exclusive(Arc::clone(&c1))],
    );
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(1)
      .with_max_connections(1);
    let pool = PoolCore::<LoomTasks, LoomProto>::new(proto, limits, &no_timeouts());
    let permits = Arc::clone(&pool.inner.permits);
    let target = origin("mark-park.example");

    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = block_on(pool.checkout(&target, Want::new())).unwrap()
    else {
      panic!("expected exclusive lease");
    };

    let janitor_task = pop_spawned().expect("janitor was spawned");
    let janitor = thread::spawn(move || block_on(janitor_task));

    let parker = thread::spawn(move || {
      home1.park(conn1, None);
    });

    c1.spoil();
    block_on(c1.wait_closed());
    parker.join().unwrap();

    assert_clean_stats(&pool, &counts, false);
    assert_eq!(pool.stats().idle(), 0);
    drop(pool);
    janitor.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
  });
}

#[test]
fn a_mark_between_clearing_and_polling() {
  check_model(|| {
    let counts = Counts::new();
    let c1 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(
      true,
      Arc::clone(&counts),
      vec![LoomDialPlan::Exclusive(Arc::clone(&c1))],
    );
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(1)
      .with_max_connections(1);
    let pool = PoolCore::<LoomTasks, LoomProto>::new(proto, limits, &no_timeouts());
    let permits = Arc::clone(&pool.inner.permits);
    let target = origin("mark-clear.example");

    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = block_on(pool.checkout(&target, Want::new())).unwrap()
    else {
      panic!("expected exclusive lease");
    };
    home1.park(conn1, None);
    // Trigger an initial non-fatal event so the janitor visits this connection.
    c1.signal_spurious();

    let janitor_task = pop_spawned().expect("janitor was spawned");
    let janitor = thread::spawn(move || block_on(janitor_task));

    c1.spoil();
    block_on(c1.wait_closed());

    assert_clean_stats(&pool, &counts, false);
    assert_eq!(pool.stats().idle(), 0);
    drop(pool);
    janitor.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
  });
}

#[test]
fn ended_against_a_share() {
  check_model(|| {
    let counts = Counts::new();
    let s1 = LoomSharedCtrl::new(Arc::clone(&counts));
    let s2 = LoomSharedCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(
      false,
      Arc::clone(&counts),
      vec![
        LoomDialPlan::Shared(Arc::clone(&s1)),
        LoomDialPlan::Shared(Arc::clone(&s2)),
      ],
    );
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(2)
      .with_max_shared_per_origin(1)
      .with_max_connections(2);
    let pool = PoolCore::<LoomTasks, LoomProto>::new(proto, limits, &no_timeouts());
    let permits = Arc::clone(&pool.inner.permits);
    let target = Arc::new(origin("ended-share.example"));

    let lease1 = block_on(pool.checkout(&target, Want::new())).unwrap();
    assert!(matches!(lease1, Lease::Shared { reused: false, .. }));
    drop(lease1);

    let janitor_task = pop_spawned().expect("janitor was spawned");
    let janitor = thread::spawn(move || block_on(janitor_task));
    block_on(s1.wait_registered());

    let checker = {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      thread::spawn(move || {
        let lease = block_on(pool.checkout(&target, Want::new())).unwrap();
        drop(lease);
      })
    };

    s1.end();
    checker.join().unwrap();
    block_on(s1.wait_closed());

    let stats = pool.stats();
    assert_eq!(stats.waiting(), 0);
    assert_eq!(stats.busy(), 0);
    assert_eq!(stats.dialing(), 0);
    assert_eq!(stats.idle(), 0);
    assert_eq!(stats.draining(), 0);
    assert!(stats.shared() <= 1);
    assert_eq!(counts.opened() - counts.closed(), stats.shared());

    drop(pool);
    janitor.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
    assert!(s1.closed.load(Ordering::SeqCst));
  });
}

#[test]
fn a_janitor_that_starts_again() {
  check_model(|| {
    let counts = Counts::new();
    let c1 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let c2 = LoomExclusiveCtrl::new(Arc::clone(&counts));
    let proto = LoomProto::new(
      true,
      Arc::clone(&counts),
      vec![
        LoomDialPlan::Exclusive(Arc::clone(&c1)),
        LoomDialPlan::Exclusive(Arc::clone(&c2)),
      ],
    );
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(2)
      .with_max_connections(2);
    let pool = PoolCore::<LoomTasks, LoomProto>::new(proto, limits, &no_timeouts());
    let permits = Arc::clone(&pool.inner.permits);
    let target_a = origin("janitor-a.example");
    let target_b = origin("janitor-b.example");

    let Lease::Exclusive {
      connection: conn1,
      home: home1,
    } = block_on(pool.checkout(&target_a, Want::new())).unwrap()
    else {
      panic!("expected exclusive lease");
    };
    home1.park(conn1, None);

    let mut janitor1 = pop_spawned().expect("first janitor was spawned");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(janitor1.as_mut().poll(&mut cx).is_pending());

    let dropper = thread::spawn(move || {
      drop(janitor1);
    });
    let spoiler = {
      let c1 = Arc::clone(&c1);
      thread::spawn(move || {
        c1.spoil();
      })
    };
    dropper.join().unwrap();
    spoiler.join().unwrap();

    // Next checkout starts a replacement janitor, which must process the mark set meanwhile.
    let lease2 = block_on(pool.checkout(&target_b, Want::new())).unwrap();
    let janitor2_task = pop_spawned().expect("second janitor was spawned");
    let janitor2 = thread::spawn(move || block_on(janitor2_task));

    block_on(c1.wait_closed());
    drop(lease2);

    assert_clean_stats(&pool, &counts, false);
    assert_eq!(pool.stats().idle(), 0);
    drop(pool);
    janitor2.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
  });
}

/// A request that can go to another thread. It has begun its dial.
fn begun(pool: &PoolCore<LoomTasks, LoomProto>, target: &Arc<Origin>) -> BoxTask {
  let (pool, target) = (pool.clone(), Arc::clone(target));
  let mut request: BoxTask = Box::pin(async move {
    let _ = pool.checkout(&target, Want::new()).await;
  });
  let mut cx = Context::from_waker(Waker::noop());
  assert!(request.as_mut().poll(&mut cx).is_pending());
  request
}

/// A pool with room for four connections, whose dials are `plans`.
fn late_dials(
  only_exclusive: bool,
  plans: impl Fn(&Arc<Counts>) -> Vec<LoomDialPlan>,
) -> (PoolCore<LoomTasks, LoomProto>, Arc<Counts>, Arc<Origin>) {
  let counts = Counts::new();
  let plans = plans(&counts);
  let proto = LoomProto::new(only_exclusive, Arc::clone(&counts), plans);
  let limits = PoolLimits::default()
    .with_max_connections_per_origin(4)
    .with_max_connections(4);
  let pool = PoolCore::<LoomTasks, LoomProto>::new(proto, limits, &no_timeouts());
  (pool, counts, Arc::new(origin("late.example")))
}

#[test]
fn a_dialler_goes_while_a_waiter_comes() {
  check_model(|| {
    let (pool, counts, target) = late_dials(false, |counts| {
      let [first, second] = [(); 2].map(|()| LoomExclusiveCtrl::new(Arc::clone(counts)));
      vec![LoomDialPlan::Second(first), LoomDialPlan::Exclusive(second)]
    });
    let permits = Arc::clone(&pool.inner.permits);
    let request = begun(&pool, &target);
    let janitor_task = pop_spawned().expect("janitor was spawned");
    let janitor = thread::spawn(move || block_on(janitor_task));
    let goes = thread::spawn(move || drop(request));

    // It waits for the dial that is under way, and dials when that is late, or dials at once. In the
    // end it has a connection, of whatever dial.
    let lease = block_on(pool.checkout(&target, Want::new())).unwrap();
    goes.join().unwrap();
    drop(lease);

    drop(pool);
    janitor.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
  });
}

#[test]
fn a_dialler_goes_while_the_pool_ends() {
  check_model(|| {
    let (pool, counts, target) = late_dials(true, |counts| {
      vec![LoomDialPlan::Second(LoomExclusiveCtrl::new(Arc::clone(
        counts,
      )))]
    });
    let permits = Arc::clone(&pool.inner.permits);
    let request = begun(&pool, &target);
    let janitor_task = pop_spawned().expect("janitor was spawned");
    let janitor = thread::spawn(move || block_on(janitor_task));
    let goes = thread::spawn(move || drop(request));
    drop(pool);
    goes.join().unwrap();
    janitor.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
  });
}

#[test]
fn a_dialler_goes_while_a_late_dial_ends() {
  check_model(|| {
    let (pool, counts, target) = late_dials(true, |counts| {
      let first = LoomExclusiveCtrl::new(Arc::clone(counts));
      vec![LoomDialPlan::Second(first), LoomDialPlan::Pending]
    });
    let permits = Arc::clone(&pool.inner.permits);
    let requests = [begun(&pool, &target), begun(&pool, &target)];
    let janitor_task = pop_spawned().expect("janitor was spawned");
    let [first, second] = requests;
    drop(first);
    // The janitor finds the connection of the first one, and at the same time the second one goes.
    let janitor = thread::spawn(move || block_on(janitor_task));
    let goes = thread::spawn(move || drop(second));
    goes.join().unwrap();
    let stats = pool.stats();
    assert_eq!(stats.dialing() + stats.idle(), 2, "{stats:?}");
    assert_eq!(stats.busy(), 0, "{stats:?}");
    assert_eq!(permits.used(), 2);

    drop(pool);
    janitor.join().unwrap();
    assert_eq!(permits.used(), 0);
    assert_eq!(counts.opened(), counts.closed());
  });
}

/// The runtime ends, and the janitor with it. No dial stays behind on the way to it.
#[test]
fn a_dialler_goes_while_the_janitor_ends() {
  check_model(|| {
    let (pool, counts, target) = late_dials(true, |_| vec![LoomDialPlan::Pending]);
    let request = begun(&pool, &target);
    let mut janitor = pop_spawned().expect("janitor was spawned");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(janitor.as_mut().poll(&mut cx).is_pending());
    let ends = thread::spawn(move || drop(janitor));
    let goes = thread::spawn(move || drop(request));
    ends.join().unwrap();
    goes.join().unwrap();
    assert_clean_stats(&pool, &counts, true);
  });
}

#[test]
fn the_tests_can_fail() {
  if let Ok(mutant) = env::var("FULMAR_LOOM_MUTANT") {
    match mutant.as_str() {
      "fill_after_unlock" => run_hand_over_against_a_drop(Faults {
        fill_after_unlock: true,
        ..Faults::default()
      }),
      "drop_forgets_connection" => run_hand_over_against_a_drop(Faults {
        drop_forgets_entry: true,
        ..Faults::default()
      }),
      "drop_forgets_order" => run_order_to_dial_against_a_drop(Faults {
        drop_forgets_entry: true,
        ..Faults::default()
      }),
      "retire_without_mark" => run_retiring_slot_against_a_checkout(Faults {
        retire_without_mark: true,
        ..Faults::default()
      }),
      other => panic!("unknown loom mutant: {other}"),
    }
    return;
  }

  for mutant in [
    "fill_after_unlock",
    "drop_forgets_connection",
    "drop_forgets_order",
    "retire_without_mark",
  ] {
    let ran = Command::new(env::current_exe().unwrap())
      .env("FULMAR_LOOM_MUTANT", mutant)
      .args([
        "--exact",
        "pool::tests::loom::the_tests_can_fail",
        "--nocapture",
      ])
      .output()
      .unwrap();
    let stdout = String::from_utf8_lossy(&ran.stdout);
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(
      stdout.contains("running 1 test"),
      "mutant `{mutant}` did not execute the expected test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
      !ran.status.success(),
      "mutant `{mutant}` unexpectedly passed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
  }
}
