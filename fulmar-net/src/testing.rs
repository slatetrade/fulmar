//! Shared test helpers for `fulmar-net`.

use agnostic_lite::{
  AfterHandle, AsyncAfterSpawner, AsyncBlockingSpawner, AsyncLocalSpawner, AsyncSpawner,
  JoinHandle, LocalJoinHandle, LocalRuntimeLite, RuntimeLite, Yielder,
  time::{
    Aborted, AsyncLocalDelay, AsyncLocalInterval, AsyncLocalSleep, AsyncLocalTimeout, AsyncTimeout,
    Elapsed,
  },
};
use futures_util::Stream;
use std::{
  cell::RefCell,
  fmt,
  future::Future,
  marker::PhantomData,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::{Duration, Instant},
};

/// Returns a `(Waker, count)` pair whose counter increments on every wake.
pub(crate) fn counting_waker() -> (Waker, Arc<AtomicUsize>) {
  struct Counter(Arc<AtomicUsize>);

  impl Wake for Counter {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let count = Arc::new(AtomicUsize::new(0));
  let waker = Waker::from(Arc::new(Counter(Arc::clone(&count))));
  (waker, count)
}

/// Shared state of [`CountingRuntime`]'s manual clock and sleep counter.
struct ClockState {
  now: Instant,
  created: usize,
  resets: usize,
  polls_after_fired: usize,
  deadline: Option<Instant>,
  fired: bool,
  waker: Option<Waker>,
}

/// Test handle for driving [`CountingRuntime`]'s clock.
#[derive(Clone)]
pub(crate) struct ClockHandle(Arc<Mutex<ClockState>>);

impl ClockHandle {
  fn new(now: Instant) -> Self {
    Self(Arc::new(Mutex::new(ClockState {
      now,
      created: 0,
      resets: 0,
      polls_after_fired: 0,
      deadline: None,
      fired: false,
      waker: None,
    })))
  }

  pub(crate) fn now(&self) -> Instant {
    self.0.lock().unwrap().now
  }

  pub(crate) fn advance(&self, by: Duration) {
    let wake = {
      let mut state = self.0.lock().unwrap();
      state.now += by;
      if !state.fired && state.deadline.is_some_and(|d| d <= state.now) {
        state.waker.take()
      } else {
        None
      }
    };
    if let Some(waker) = wake {
      waker.wake();
    }
  }

  pub(crate) fn created(&self) -> usize {
    self.0.lock().unwrap().created
  }

  pub(crate) fn resets(&self) -> usize {
    self.0.lock().unwrap().resets
  }

  pub(crate) fn polls_after_fired(&self) -> usize {
    self.0.lock().unwrap().polls_after_fired
  }
}

thread_local! {
  static CLOCK: RefCell<Option<ClockHandle>> = const { RefCell::new(None) };
}

fn current_clock() -> ClockHandle {
  CLOCK.with(|slot| {
    slot
      .borrow()
      .clone()
      .unwrap_or_else(|| ClockHandle::new(Instant::now()))
  })
}

/// Runs `f` with a fresh manual clock installed for [`CountingRuntime`].
pub(crate) fn with_clock<R>(f: impl FnOnce(ClockHandle) -> R) -> R {
  let handle = ClockHandle::new(Instant::now());
  struct Reset;
  impl Drop for Reset {
    fn drop(&mut self) {
      CLOCK.with(|slot| *slot.borrow_mut() = None);
    }
  }
  CLOCK.with(|slot| *slot.borrow_mut() = Some(handle.clone()));
  let _guard = Reset;
  f(handle)
}

/// Hand-written `RuntimeLite` whose sleep counts allocations, resets, and post-fire polls.
#[derive(Clone, Copy)]
pub(crate) struct CountingRuntime;

/// Sleep produced by [`CountingRuntime`].
pub(crate) struct CountingSleep {
  clock: ClockHandle,
  fired: bool,
}

impl CountingSleep {
  fn new(deadline: Instant) -> Self {
    let clock = current_clock();
    {
      let mut state = clock.0.lock().unwrap();
      state.created += 1;
      state.deadline = Some(deadline);
      state.fired = false;
    }
    Self {
      clock,
      fired: false,
    }
  }
}

impl Future for CountingSleep {
  type Output = Instant;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let mut state = this.clock.0.lock().unwrap();
    if this.fired {
      state.polls_after_fired += 1;
    }
    if let Some(deadline) = state.deadline
      && deadline <= state.now
    {
      this.fired = true;
      state.fired = true;
      state.waker = None;
      return Poll::Ready(deadline);
    }
    state.waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

impl AsyncLocalSleep for CountingSleep {
  type Instant = Instant;

  fn reset(self: Pin<&mut Self>, deadline: Self::Instant) {
    let this = self.get_mut();
    let mut state = this.clock.0.lock().unwrap();
    state.resets += 1;
    state.deadline = Some(deadline);
    state.fired = false;
    this.fired = false;
  }
}

#[derive(Clone, Copy)]
pub(crate) struct StubSpawner;

impl Yielder for StubSpawner {
  fn yield_now() -> impl Future<Output = ()> + Send {
    std::future::ready(())
  }

  fn yield_now_local() -> impl Future<Output = ()> {
    std::future::ready(())
  }
}

#[derive(Debug)]
pub(crate) struct StubJoinError;

impl fmt::Display for StubJoinError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("stub join error")
  }
}

impl std::error::Error for StubJoinError {}

impl From<StubJoinError> for std::io::Error {
  fn from(_: StubJoinError) -> Self {
    std::io::Error::other("stub join error")
  }
}

pub(crate) struct StubJoinHandle<O>(PhantomData<fn() -> O>);

impl<O> Future for StubJoinHandle<O> {
  type Output = Result<O, StubJoinError>;

  fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
    Poll::Pending
  }
}

impl<O> JoinHandle<O> for StubJoinHandle<O> {
  type JoinError = StubJoinError;

  fn abort(self) {}
}

impl<O> LocalJoinHandle<O> for StubJoinHandle<O> {
  type JoinError = StubJoinError;
}

pub(crate) struct StubAfterHandle<F>(PhantomData<fn() -> F>);

impl<F: Send + 'static> Future for StubAfterHandle<F> {
  type Output = Result<F, StubJoinError>;

  fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
    Poll::Pending
  }
}

impl<F: Send + 'static> AfterHandle<F> for StubAfterHandle<F> {
  type JoinError = StubJoinError;

  fn cancel(self) -> impl Future<Output = Option<Result<F, Self::JoinError>>> + Send {
    std::future::ready(None)
  }

  fn reset(&self, _: Duration) {}

  fn abort(self) {}

  fn is_expired(&self) -> bool {
    false
  }

  fn is_finished(&self) -> bool {
    false
  }
}

impl AsyncSpawner for StubSpawner {
  type JoinHandle<O>
    = StubJoinHandle<O>
  where
    O: Send + 'static;

  fn spawn<F>(_: F) -> Self::JoinHandle<F::Output>
  where
    F::Output: Send + 'static,
    F: Future + Send + 'static,
  {
    unimplemented!("StubSpawner::spawn")
  }
}

impl AsyncLocalSpawner for StubSpawner {
  type JoinHandle<O>
    = StubJoinHandle<O>
  where
    O: 'static;

  fn spawn_local<F>(_: F) -> Self::JoinHandle<F::Output>
  where
    F::Output: 'static,
    F: Future + 'static,
  {
    unimplemented!("StubSpawner::spawn_local")
  }
}

impl AsyncBlockingSpawner for StubSpawner {
  type JoinHandle<R>
    = StubJoinHandle<R>
  where
    R: Send + 'static;

  fn spawn_blocking<F, R>(_: F) -> Self::JoinHandle<R>
  where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
  {
    unimplemented!("StubSpawner::spawn_blocking")
  }
}

impl AsyncAfterSpawner for StubSpawner {
  type Instant = Instant;
  type JoinHandle<F>
    = StubAfterHandle<F>
  where
    F: Send + 'static;

  fn spawn_after<F>(_: Duration, _: F) -> Self::JoinHandle<F::Output>
  where
    F::Output: Send + 'static,
    F: Future + Send + 'static,
  {
    unimplemented!("StubSpawner::spawn_after")
  }

  fn spawn_after_at<F>(_: Self::Instant, _: F) -> Self::JoinHandle<F::Output>
  where
    F::Output: Send + 'static,
    F: Future + Send + 'static,
  {
    unimplemented!("StubSpawner::spawn_after_at")
  }
}

pub(crate) struct StubInterval;

impl Stream for StubInterval {
  type Item = Instant;

  fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    Poll::Pending
  }
}

impl AsyncLocalInterval for StubInterval {
  type Instant = Instant;

  fn reset(&mut self, _: Duration) {}

  fn reset_at(&mut self, _: Self::Instant) {}

  fn poll_tick(&mut self, _: &mut Context<'_>) -> Poll<Self::Instant> {
    Poll::Pending
  }
}

pub(crate) struct StubDelay<F>(PhantomData<fn() -> F>);

impl<F: Future> Future for StubDelay<F> {
  type Output = Result<F::Output, Aborted>;

  fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
    Poll::Pending
  }
}

impl<F: Future> AsyncLocalDelay<F> for StubDelay<F> {
  type Instant = Instant;

  fn abort(&self) {}

  fn cancel(&self) {}

  fn reset(self: Pin<&mut Self>, _: Duration) {}

  fn reset_at(self: Pin<&mut Self>, _: Self::Instant) {}
}

pub(crate) struct StubTimeout<F>(PhantomData<fn() -> F>);

impl<F: Future> Future for StubTimeout<F> {
  type Output = Result<F::Output, Elapsed>;

  fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
    Poll::Pending
  }
}

impl<F: Future> AsyncLocalTimeout<F> for StubTimeout<F> {
  type Instant = Instant;

  fn timeout_local(_: Duration, _: F) -> Self {
    Self(PhantomData)
  }

  fn timeout_local_at(_: Self::Instant, _: F) -> Self {
    Self(PhantomData)
  }
}

impl<F: Future + Send> AsyncTimeout<F> for StubTimeout<F> {
  type Instant = Instant;

  fn timeout(_: Duration, _: F) -> Self {
    Self(PhantomData)
  }

  fn timeout_at(_: Self::Instant, _: F) -> Self {
    Self(PhantomData)
  }
}

impl LocalRuntimeLite for CountingRuntime {
  type LocalSpawner = StubSpawner;
  type BlockingSpawner = StubSpawner;
  type Instant = Instant;
  type LocalInterval = StubInterval;
  type LocalSleep = CountingSleep;
  type LocalDelay<F>
    = StubDelay<F>
  where
    F: Future;
  type LocalTimeout<F>
    = StubTimeout<F>
  where
    F: Future;

  fn new() -> Self {
    Self
  }

  fn name() -> &'static str {
    "counting"
  }

  fn fqname() -> &'static str {
    "fulmar_net::testing::CountingRuntime"
  }

  fn block_on<F: Future>(_: F) -> F::Output {
    unimplemented!("CountingRuntime::block_on")
  }

  fn now() -> Self::Instant {
    current_clock().now()
  }

  fn interval_local(_: Duration) -> Self::LocalInterval {
    StubInterval
  }

  fn interval_local_at(_: Self::Instant, _: Duration) -> Self::LocalInterval {
    StubInterval
  }

  fn sleep_local(duration: Duration) -> Self::LocalSleep {
    Self::sleep_local_until(Self::now() + duration)
  }

  fn sleep_local_until(instant: Self::Instant) -> Self::LocalSleep {
    CountingSleep::new(instant)
  }

  fn delay_local<F: Future>(_: Duration, _: F) -> Self::LocalDelay<F> {
    StubDelay(PhantomData)
  }

  fn delay_local_at<F: Future>(_: Self::Instant, _: F) -> Self::LocalDelay<F> {
    StubDelay(PhantomData)
  }

  fn timeout_local<F: Future>(_: Duration, _: F) -> Self::LocalTimeout<F> {
    StubTimeout(PhantomData)
  }

  fn timeout_local_at<F: Future>(_: Self::Instant, _: F) -> Self::LocalTimeout<F> {
    StubTimeout(PhantomData)
  }
}

impl RuntimeLite for CountingRuntime {
  type Spawner = StubSpawner;
  type AfterSpawner = StubSpawner;
  type Interval = StubInterval;
  type Sleep = CountingSleep;
  type Delay<F>
    = StubDelay<F>
  where
    F: Future + Send;
  type Timeout<F>
    = StubTimeout<F>
  where
    F: Future + Send;

  fn yield_now() -> impl Future<Output = ()> + Send {
    std::future::ready(())
  }

  fn interval(_: Duration) -> Self::Interval {
    StubInterval
  }

  fn interval_at(_: Self::Instant, _: Duration) -> Self::Interval {
    StubInterval
  }

  fn sleep(duration: Duration) -> Self::Sleep {
    Self::sleep_local(duration)
  }

  fn sleep_until(instant: Self::Instant) -> Self::Sleep {
    Self::sleep_local_until(instant)
  }

  fn delay<F: Future + Send>(_: Duration, _: F) -> Self::Delay<F> {
    StubDelay(PhantomData)
  }

  fn delay_at<F: Future + Send>(_: Self::Instant, _: F) -> Self::Delay<F> {
    StubDelay(PhantomData)
  }

  fn timeout<F: Future + Send>(_: Duration, _: F) -> Self::Timeout<F> {
    StubTimeout(PhantomData)
  }

  fn timeout_at<F: Future + Send>(_: Self::Instant, _: F) -> Self::Timeout<F> {
    StubTimeout(PhantomData)
  }
}
