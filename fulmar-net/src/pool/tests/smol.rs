//! Smol-based tests for [`ClientPool`]: the `+` twins and loopback `Watch` wakeup check.

use super::super::{ClientPool, Lease, RuntimeTasks, checkout::PoolCore};
use crate::{
  Change, ConnectInfo, Established, Exclusive, NetStream, Parking, Protocol, SharedConnection,
  Watch,
};
use agnostic_lite::smol::SmolRuntime;
use fulmar_proto::{
  Error, ErrorKind, Origin, RetryClass, Timeouts, Version,
  pool::{PoolLimits, Shared, Want},
};
use futures_util::task::AtomicWaker;
use std::{
  collections::VecDeque,
  future::Future,
  net::SocketAddr,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll},
  time::Duration,
};

struct SmolCounts {
  opened: AtomicUsize,
  closed: AtomicUsize,
  current_open: AtomicUsize,
  max_open: AtomicUsize,
}

impl SmolCounts {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      opened: AtomicUsize::new(0),
      closed: AtomicUsize::new(0),
      current_open: AtomicUsize::new(0),
      max_open: AtomicUsize::new(0),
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

  fn opened(&self) -> usize {
    self.opened.load(Ordering::SeqCst)
  }

  fn closed(&self) -> usize {
    self.closed.load(Ordering::SeqCst)
  }

  fn max_open(&self) -> usize {
    self.max_open.load(Ordering::SeqCst)
  }
}

struct SmolExclCtrl {
  spoiled: AtomicBool,
  closed: AtomicBool,
  waker: AtomicWaker,
  counts: Arc<SmolCounts>,
}

impl SmolExclCtrl {
  fn new(counts: Arc<SmolCounts>) -> Arc<Self> {
    Arc::new(Self {
      spoiled: AtomicBool::new(false),
      closed: AtomicBool::new(false),
      waker: AtomicWaker::new(),
      counts,
    })
  }

  fn spoil(&self) {
    self.spoiled.store(true, Ordering::SeqCst);
    self.waker.wake();
  }

  fn is_closed(&self) -> bool {
    self.closed.load(Ordering::SeqCst)
  }
}

struct SmolExcl {
  ctrl: Arc<SmolExclCtrl>,
}

impl SmolExcl {
  fn new(ctrl: Arc<SmolExclCtrl>) -> Self {
    ctrl.counts.note_open();
    Self { ctrl }
  }
}

impl Exclusive for SmolExcl {
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.ctrl.waker.register(cx.waker());
    if self.ctrl.spoiled.load(Ordering::SeqCst) {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  }
}

impl Drop for SmolExcl {
  fn drop(&mut self) {
    self.ctrl.counts.note_close();
    self.ctrl.closed.store(true, Ordering::SeqCst);
  }
}

struct SmolSharedCtrl {
  changes: Mutex<VecDeque<Change>>,
  waker: AtomicWaker,
  on_poll_change: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl SmolSharedCtrl {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      changes: Mutex::new(VecDeque::new()),
      waker: AtomicWaker::new(),
      on_poll_change: Mutex::new(None),
    })
  }

  fn push_change(&self, change: Change) {
    self.changes.lock().unwrap().push_back(change);
    self.waker.wake();
  }

  fn set_on_poll_change(&self, hook: impl FnMut() + Send + 'static) {
    *self.on_poll_change.lock().unwrap() = Some(Box::new(hook));
  }
}

#[derive(Clone)]
struct SmolShared {
  ctrl: Arc<SmolSharedCtrl>,
}

impl Shared for SmolShared {
  fn version(&self) -> Version {
    Version::H2
  }

  fn is_open(&self) -> bool {
    true
  }

  fn free_streams(&self) -> usize {
    4
  }

  fn queued(&self) -> usize {
    0
  }
}

impl SharedConnection for SmolShared {
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    self.ctrl.waker.register(cx.waker());
    let hook = self.ctrl.on_poll_change.lock().unwrap().take();
    if let Some(mut hook) = hook {
      hook();
    }
    match self.ctrl.changes.lock().unwrap().pop_front() {
      Some(change) => Poll::Ready(change),
      None => Poll::Pending,
    }
  }
}

enum SmolPlan {
  Exclusive(Arc<SmolExclCtrl>),
  /// It takes so long.
  After(Duration, Arc<SmolExclCtrl>),
  Shared(Arc<SmolSharedCtrl>),
}

struct SmolMockProto {
  only_exclusive: bool,
  counts: Arc<SmolCounts>,
  plans: Mutex<VecDeque<SmolPlan>>,
}

impl SmolMockProto {
  fn new(only_exclusive: bool, counts: Arc<SmolCounts>, plans: Vec<SmolPlan>) -> Self {
    Self {
      only_exclusive,
      counts,
      plans: Mutex::new(plans.into()),
    }
  }
}

impl Protocol for SmolMockProto {
  type Exclusive = SmolExcl;
  type Shared = SmolShared;

  fn connect(
    &self,
    _to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    match self.plans.lock().unwrap().pop_front() {
      Some(SmolPlan::Exclusive(ctrl)) => Box::pin(std::future::ready(Ok(Established::Exclusive(
        SmolExcl::new(ctrl),
      )))),
      Some(SmolPlan::After(delay, ctrl)) => Box::pin(async move {
        ::smol::Timer::after(delay).await;
        Ok(Established::Exclusive(SmolExcl::new(ctrl)))
      }),
      Some(SmolPlan::Shared(ctrl)) => {
        Box::pin(std::future::ready(Ok(Established::Shared(SmolShared {
          ctrl,
        }))))
      }
      None => {
        let ctrl = SmolExclCtrl::new(Arc::clone(&self.counts));
        Box::pin(std::future::ready(Ok(Established::Exclusive(
          SmolExcl::new(ctrl),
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

#[test]
fn sixty_four_tasks_and_four_places_smol() {
  ::smol::block_on(async {
    let counts = SmolCounts::new();
    let proto = SmolMockProto::new(true, Arc::clone(&counts), Vec::new());
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(4)
      .with_max_connections(4);
    let pool = ClientPool::<SmolRuntime, SmolMockProto>::new(proto, limits, &Timeouts::client());
    let target = Arc::new(origin("smol-load.example"));

    let mut tasks = Vec::with_capacity(64);
    for task_id in 0..64usize {
      let pool = pool.clone();
      let target = Arc::clone(&target);
      tasks.push(::smol::spawn(async move {
        let mut got = 0usize;
        for iter in 0..100usize {
          let Lease::Exclusive { connection, home } =
            pool.checkout(&target, Want::new()).await.unwrap()
          else {
            panic!("expected exclusive lease");
          };
          got += 1;
          ::smol::future::yield_now().await;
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
    for task in tasks {
      total += task.await;
    }
    assert_eq!(total, 6_400);
    assert!(
      counts.max_open() <= 4,
      "opened {} connections at once on smol, limit is 4",
      counts.max_open()
    );
    let stats = pool.stats();
    assert_eq!(stats.waiting(), 0);
    assert_eq!(stats.busy(), 0);
    assert_eq!(stats.dialing(), 0);
    assert_eq!(counts.opened() - counts.closed(), stats.idle());

    drop(pool);
    for _ in 0..50 {
      if counts.opened() == counts.closed() {
        break;
      }
      ::smol::Timer::after(Duration::from_millis(10)).await;
    }
    assert_eq!(counts.opened(), counts.closed());
  });
}

#[test]
fn the_janitor_closes_the_old_and_the_dead_smol() {
  ::smol::block_on(async {
    let counts = SmolCounts::new();
    let s_trigger = SmolSharedCtrl::new();
    let c_old = SmolExclCtrl::new(Arc::clone(&counts));
    let c_hint = SmolExclCtrl::new(Arc::clone(&counts));
    let c_dead = SmolExclCtrl::new(Arc::clone(&counts));
    let c_mid = SmolExclCtrl::new(Arc::clone(&counts));
    let proto = SmolMockProto::new(
      false,
      Arc::clone(&counts),
      vec![
        SmolPlan::Shared(Arc::clone(&s_trigger)),
        SmolPlan::Exclusive(Arc::clone(&c_old)),
        SmolPlan::Exclusive(Arc::clone(&c_hint)),
        SmolPlan::Exclusive(Arc::clone(&c_dead)),
        SmolPlan::Exclusive(Arc::clone(&c_mid)),
      ],
    );

    // Short real durations on smol (no paused clock): idle = 150 ms, hint = 1,050 ms (expires in
    // 50 ms because the machine gives up 1 s earlier).
    let timeouts = Timeouts::client().with_idle(Some(Duration::from_millis(150)));
    let pool =
      ClientPool::<SmolRuntime, SmolMockProto>::new(proto, PoolLimits::default(), &timeouts);
    let o_shared = origin("smol-janitor-s.example");
    let o_excl = origin("smol-janitor-e.example");

    let ls = pool.checkout(&o_shared, Want::new()).await.unwrap();
    let want_h1 = Want::new().with_at_most(Version::Http11);
    let Lease::Exclusive {
      connection: conn_old,
      home: home_old,
    } = pool.checkout(&o_excl, want_h1).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    let Lease::Exclusive {
      connection: conn_hint,
      home: home_hint,
    } = pool.checkout(&o_excl, want_h1).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    let Lease::Exclusive {
      connection: conn_dead,
      home: home_dead,
    } = pool.checkout(&o_excl, want_h1).await.unwrap()
    else {
      panic!("expected exclusive");
    };
    let Lease::Exclusive {
      connection: conn_mid,
      home: home_mid,
    } = pool.checkout(&o_excl, want_h1).await.unwrap()
    else {
      panic!("expected exclusive");
    };

    home_old.park(conn_old, None);
    home_hint.park(conn_hint, Some(Duration::from_millis(1_050)));
    home_dead.park(conn_dead, None);

    // Peer close happens right away.
    c_dead.spoil();
    let mut closed_dead = false;
    for _ in 0..100 {
      if c_dead.is_closed() {
        closed_dead = true;
        break;
      }
      ::smol::Timer::after(Duration::from_millis(10)).await;
    }
    assert!(
      closed_dead,
      "spoiled connection must close promptly on smol"
    );

    // Park `conn_mid` mid-round with a 50 ms effective deadline.
    let parked_mid = Arc::new(Mutex::new(Some((conn_mid, home_mid))));
    {
      let parked_mid = Arc::clone(&parked_mid);
      s_trigger.set_on_poll_change(move || {
        if let Some((conn, home)) = parked_mid.lock().unwrap().take() {
          home.park(conn, Some(Duration::from_millis(1_050)));
        }
      });
    }
    s_trigger.push_change(Change::Open);

    // Wait past the 150 ms idle timeout; `c_hint`, `c_mid`, and `c_old` must all close.
    for _ in 0..100 {
      if c_hint.is_closed() && c_mid.is_closed() && c_old.is_closed() {
        break;
      }
      ::smol::Timer::after(Duration::from_millis(20)).await;
    }
    assert!(c_hint.is_closed(), "hinted connection must expire on smol");
    assert!(
      c_mid.is_closed(),
      "mid-round parked connection must expire on smol"
    );
    assert!(c_old.is_closed(), "idle connection must expire on smol");
    assert_eq!(pool.stats().idle(), 0);

    drop(ls);
    drop(pool);
    for _ in 0..50 {
      if counts.opened() == counts.closed() {
        break;
      }
      ::smol::Timer::after(Duration::from_millis(10)).await;
    }
    assert_eq!(counts.opened(), counts.closed());
  });
}

/// The executor of smol goes on without the thread that has begun the dial, so there is no runtime
/// that could end before it.
#[test]
fn a_request_goes_outside_of_its_runtime_smol() {
  let counts = SmolCounts::new();
  let ctrl = SmolExclCtrl::new(Arc::clone(&counts));
  let delay = Duration::from_millis(50);
  let plans = vec![SmolPlan::After(delay, Arc::clone(&ctrl))];
  let proto = SmolMockProto::new(true, Arc::clone(&counts), plans);
  let limits = PoolLimits::default();
  let pool = ClientPool::<SmolRuntime, SmolMockProto>::new(proto, limits, &Timeouts::client());
  let target = origin("late-thread.example");

  let mut request = Box::pin(pool.checkout(&target, Want::new()));
  ::smol::block_on(std::future::poll_fn(|cx| {
    assert!(request.as_mut().poll(cx).is_pending());
    Poll::Ready(())
  }));
  std::thread::scope(|scope| scope.spawn(move || drop(request)).join().unwrap());
  assert_eq!(pool.stats().dialing(), 1);

  let until = std::time::Instant::now() + Duration::from_secs(20);
  while pool.stats().idle() == 0 {
    assert!(std::time::Instant::now() < until, "{:?}", pool.stats());
    std::thread::sleep(Duration::from_millis(5));
  }
  assert_eq!(pool.stats().dialing(), 0);
  assert!(!ctrl.is_closed());
  drop(pool);
  let until = std::time::Instant::now() + Duration::from_secs(20);
  while !ctrl.is_closed() {
    assert!(
      std::time::Instant::now() < until,
      "idle connection did not close after pool drop (opened={}, closed={})",
      counts.opened(),
      counts.closed(),
    );
    std::thread::sleep(Duration::from_millis(5));
  }
  assert_eq!(counts.opened(), counts.closed());
}

#[test]
fn a_checkout_wakes_nobody() {
  struct LoopbackConn {
    stream: NetStream<agnostic_net::smol::TcpStream>,
    watch: Watch,
  }

  impl Exclusive for LoopbackConn {
    fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
      self.watch.register(cx.waker());
      let mut watch_cx = Context::from_waker(self.watch.waker());
      let res = match self.stream.poll_fill(&mut watch_cx, 1) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(_) => Poll::Ready(()),
      };
      self.stream.settle();
      res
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

  struct LoopbackProto {
    addr: SocketAddr,
  }

  impl Protocol for LoopbackProto {
    type Exclusive = LoopbackConn;
    type Shared = NoShared;

    fn connect(
      &self,
      _to: &Origin,
      _at_most: Version,
    ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
      let addr = self.addr;
      Box::pin(async move {
        let tcp = ::smol::net::TcpStream::connect(addr)
          .await
          .map_err(|e| Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(e))?;
        let local = tcp.local_addr().ok();
        let peer = tcp.peer_addr().ok();
        let info = ConnectInfo::new(peer).with_local(local);
        let stream = NetStream::plain(agnostic_net::smol::TcpStream::from(tcp), info);
        Ok(Established::Exclusive(LoopbackConn {
          stream,
          watch: Watch::new(),
        }))
      })
    }

    fn only_exclusive(&self, _to: &Origin) -> bool {
      true
    }
  }

  ::smol::block_on(async {
    let listener = ::smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = ::smol::spawn(async move {
      let (server_sock, _) = listener.accept().await.unwrap();
      server_sock
    });

    let pool = PoolCore::<RuntimeTasks<SmolRuntime>, LoopbackProto>::new(
      LoopbackProto { addr },
      PoolLimits::default(),
      &Timeouts::client(),
    );
    let target = Origin::parse(&format!("http://{addr}")).unwrap();

    // Dial once, park on the smol reactor through `Watch`, and let the janitor settle to sleep.
    let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap();
    let _server_sock = accept_task.await;
    home.park(connection, None);

    // Wait briefly until the janitor has run at least its initial round and parked on its sleep.
    for _ in 0..100 {
      if pool.inner.janitor.rounds() >= 1 {
        break;
      }
      ::smol::Timer::after(Duration::from_millis(5)).await;
    }
    assert!(
      pool.inner.janitor.rounds() >= 1,
      "janitor did not complete its initial round on smol"
    );
    ::smol::Timer::after(Duration::from_millis(20)).await;

    let rounds_before = pool.inner.janitor.rounds();
    let wakes_before = pool.inner.janitor.wakes();

    // Checkout polls the socket via `Watch`; because the socket never sees a different waker,
    // smol's reactor must NOT wake the janitor.
    let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap();
    assert!(home.is_reused());

    ::smol::Timer::after(Duration::from_millis(40)).await;
    assert_eq!(
      pool.inner.janitor.wakes(),
      wakes_before,
      "checkout over NetStream + Watch must not wake the janitor on smol"
    );
    assert_eq!(
      pool.inner.janitor.rounds(),
      rounds_before,
      "janitor must not run at a checkout on smol"
    );

    home.park(connection, None);
    drop(pool);
  });
}
