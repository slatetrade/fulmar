//! Proves that a warm exclusive checkout and park allocate zero heap blocks.

#![cfg(all(feature = "tokio", not(fulmar_loom)))]

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use agnostic_lite::tokio::TokioRuntime;
use fulmar_net::{
  Change, ClientPool, Established, Exclusive, Lease, Origin, Parking, Protocol, SharedConnection,
  Timeouts, Version,
};
use fulmar_proto::{
  Error,
  pool::{PoolLimits, Shared, Want},
};
use std::{
  future::Future,
  pin::{Pin, pin},
  task::{Context, Poll, Waker},
  time::Duration,
};

struct NoopConn;

impl Exclusive for NoopConn {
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

struct WarmProto;

impl Protocol for WarmProto {
  type Exclusive = NoopConn;
  type Shared = NoShared;

  fn connect(
    &self,
    _to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    Box::pin(std::future::ready(Ok(Established::Exclusive(NoopConn))))
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    true
  }
}

#[tokio::test(start_paused = true)]
async fn a_warm_checkout_allocates_nothing() {
  let pool = ClientPool::<TokioRuntime, WarmProto>::new(
    WarmProto,
    PoolLimits::default(),
    &Timeouts::client(),
  );
  let target = Origin::parse("http://warm.example").unwrap();

  // Warmup: insert origin slot, start janitor, dial one connection, and park it idle.
  let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap()
  else {
    panic!("expected exclusive lease");
  };
  home.park(connection, None);

  // Let the janitor finish its initial round and publish its 30 s sleep deadline.
  for _ in 0..8 {
    tokio::time::sleep(Duration::ZERO).await;
    tokio::task::yield_now().await;
  }

  let (blocks, ()) = common::allocations(|| {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(pool.checkout(&target, Want::new()));
    let Poll::Ready(Ok(Lease::Exclusive { connection, home })) = fut.as_mut().poll(&mut cx) else {
      panic!("expected immediate warm exclusive lease");
    };
    assert!(home.is_reused());
    home.park(connection, None);
  });

  assert_eq!(
    blocks, 0,
    "warm checkout + park allocated {blocks} block(s)"
  );
  drop(pool);
}
