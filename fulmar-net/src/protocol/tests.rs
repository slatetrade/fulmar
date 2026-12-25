use super::*;
use crate::testing::{CountingRuntime, counting_waker};
use crate::{LazyTimer, Watch};
use fulmar_proto::Scheme;
use std::{
  future::ready,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
};

struct DemoExclusive {
  spoiled: bool,
  watch: Watch,
}

impl Exclusive for DemoExclusive {
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.watch.register(cx.waker());
    if self.spoiled {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  }
}

#[derive(Clone)]
struct DemoShared {
  state: Arc<Mutex<(Change, Change)>>,
}

impl fulmar_proto::pool::Shared for DemoShared {
  fn version(&self) -> Version {
    Version::H2
  }

  fn is_open(&self) -> bool {
    self.state.lock().unwrap().0 == Change::Open
  }

  fn free_streams(&self) -> usize {
    10
  }

  fn queued(&self) -> usize {
    0
  }
}

impl SharedConnection for DemoShared {
  fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
    let mut guard = self.state.lock().unwrap();
    if guard.0 != guard.1 {
      guard.1 = guard.0;
      Poll::Ready(guard.0)
    } else {
      Poll::Pending
    }
  }
}

struct DemoProtocol {
  prefer_shared: AtomicBool,
}

impl Protocol for DemoProtocol {
  type Exclusive = DemoExclusive;
  type Shared = DemoShared;

  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let shared = self.prefer_shared.load(Ordering::SeqCst)
      && at_most >= Version::H2
      && !self.only_exclusive(to);
    Box::pin(ready(Ok(if shared {
      Established::Shared(DemoShared {
        state: Arc::new(Mutex::new((Change::Open, Change::Open))),
      })
    } else {
      Established::Exclusive(DemoExclusive {
        spoiled: false,
        watch: Watch::new(),
      })
    })))
  }

  fn only_exclusive(&self, to: &Origin) -> bool {
    !to.is_tls()
  }
}

/// A connection that was given back, and how long its server keeps it.
type Parked = Option<(DemoExclusive, Option<Duration>)>;

struct DemoHome {
  reused: bool,
  parked: Arc<Mutex<Parked>>,
}

impl Parking<DemoExclusive> for DemoHome {
  fn park(self, connection: DemoExclusive, hint: Option<Duration>) {
    *self.parked.lock().unwrap() = Some((connection, hint));
  }

  fn is_reused(&self) -> bool {
    self.reused
  }
}

#[test]
fn the_traits_fit() {
  fn assert_send<T: Send + 'static>() {}
  fn assert_send_sync<T: Send + Sync + 'static>() {}
  fn assert_copy<T: Copy>() {}

  assert_send_sync::<DemoProtocol>();
  assert_send::<DemoExclusive>();
  assert_send_sync::<DemoShared>();
  assert_send::<DemoHome>();
  assert_send::<Established<DemoProtocol>>();
  assert_send_sync::<Change>();
  assert_copy::<Change>();
  assert_send_sync::<Watch>();
  assert_send::<LazyTimer<CountingRuntime>>();

  let proto = DemoProtocol {
    prefer_shared: AtomicBool::new(true),
  };
  let http_origin = Origin::new(Scheme::Http, "example.com", 80).unwrap();
  let https_origin = Origin::new(Scheme::Https, "example.com", 443).unwrap();
  assert!(proto.only_exclusive(&http_origin));
  assert!(!proto.only_exclusive(&https_origin));

  let (waker, _) = counting_waker();
  let mut cx = Context::from_waker(&waker);

  // Exclusive path through `Protocol::connect`, `Exclusive::poll_spoiled`, and `Parking`.
  let mut fut = proto.connect(&http_origin, Version::H2);
  let Poll::Ready(Ok(established)) = fut.as_mut().poll(&mut cx) else {
    panic!("expected ready exclusive connection");
  };
  let _ = format!("{established:?}");
  let Established::Exclusive(mut conn) = established else {
    panic!("expected exclusive connection for http origin");
  };
  assert!(conn.poll_spoiled(&mut cx).is_pending());
  conn.spoiled = true;
  assert!(conn.poll_spoiled(&mut cx).is_ready());

  let parked = Arc::new(Mutex::new(None));
  let home = DemoHome {
    reused: true,
    parked: Arc::clone(&parked),
  };
  assert!(home.is_reused());
  home.park(conn, Some(Duration::from_secs(15)));
  assert!(parked.lock().unwrap().is_some());

  // Shared path through `Protocol::connect` and `SharedConnection::poll_change`.
  let mut fut = proto.connect(&https_origin, Version::H2);
  let Poll::Ready(Ok(established)) = fut.as_mut().poll(&mut cx) else {
    panic!("expected ready shared connection");
  };
  let _ = format!("{established:?}");
  let Established::Shared(shared) = established else {
    panic!("expected shared connection for https origin");
  };
  assert!(shared.poll_change(&mut cx).is_pending());
  shared.state.lock().unwrap().0 = Change::NotOpen;
  assert_eq!(shared.poll_change(&mut cx), Poll::Ready(Change::NotOpen));
  shared.state.lock().unwrap().0 = Change::Ended;
  assert_eq!(shared.poll_change(&mut cx), Poll::Ready(Change::Ended));
}
