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
  collections::VecDeque,
  fmt,
  future::Future,
  io::{self, IoSlice},
  marker::PhantomData,
  net::{SocketAddr, UdpSocket},
  pin::Pin,
  sync::{
    Arc, Mutex, OnceLock,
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

// --- Scripted mock TCP stream and Duplex for unit/property tests ---

fn dummy_socket() -> &'static UdpSocket {
  static SOCKET: OnceLock<UdpSocket> = OnceLock::new();
  SOCKET.get_or_init(|| UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp"))
}

/// One scripted outcome of a `poll_read` call.
pub(crate) enum ReadStep {
  /// Deliver up to `max_bytes` from the incoming queue (clamped to caller buffer len).
  Data(usize),
  /// Return `Poll::Pending`.
  Pending,
  /// Return `Poll::Ready(Ok(0))` (EOF).
  Eof,
  /// Return `Poll::Ready(Err(kind))`.
  Err(io::ErrorKind),
  /// Return `Poll::Ready(Ok(buf.len() + extra))` without writing into `buf`.
  Overcount(usize),
}

/// One scripted outcome of a `poll_write` / `poll_write_vectored` call.
pub(crate) enum WriteStep {
  /// Accept up to `max_bytes` from the offered slice(s).
  Take(usize),
  /// Return `Poll::Pending`.
  Pending,
  /// Return `Poll::Ready(Ok(0))`.
  Zero,
  /// Return `Poll::Ready(Err(kind))`.
  Err(io::ErrorKind),
  /// Return `Poll::Ready(Ok(offered + extra))`.
  Overcount(usize),
}

#[derive(Default)]
pub(crate) struct MockState {
  pub(crate) incoming: VecDeque<u8>,
  pub(crate) read_steps: VecDeque<ReadStep>,
  pub(crate) write_steps: VecDeque<WriteStep>,
  pub(crate) flush_steps: VecDeque<Poll<io::Result<()>>>,
  pub(crate) close_steps: VecDeque<Poll<io::Result<()>>>,
  pub(crate) written: Vec<u8>,
  pub(crate) read_calls: usize,
  pub(crate) write_calls: usize,
  pub(crate) vectored_calls: usize,
  pub(crate) last_read_ptr: Option<usize>,
  pub(crate) last_read_len: Option<usize>,
  pub(crate) last_vectored_count: Option<usize>,
  pub(crate) linger_calls: Vec<Option<Duration>>,
}

impl MockState {
  fn poll_read_inner(&mut self, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    self.read_calls += 1;
    self.last_read_ptr = Some(buf.as_mut_ptr() as usize);
    self.last_read_len = Some(buf.len());
    if let Some(step) = self.read_steps.pop_front() {
      return match step {
        ReadStep::Data(max) => {
          let n = buf.len().min(max).min(self.incoming.len());
          for slot in buf.iter_mut().take(n) {
            *slot = self.incoming.pop_front().unwrap();
          }
          Poll::Ready(Ok(n))
        }
        ReadStep::Pending => Poll::Pending,
        ReadStep::Eof => Poll::Ready(Ok(0)),
        ReadStep::Err(kind) => Poll::Ready(Err(io::Error::from(kind))),
        ReadStep::Overcount(extra) => Poll::Ready(Ok(buf.len().saturating_add(extra))),
      };
    }
    if self.incoming.is_empty() {
      return Poll::Ready(Ok(0));
    }
    let n = buf.len().min(self.incoming.len());
    for slot in buf.iter_mut().take(n) {
      *slot = self.incoming.pop_front().unwrap();
    }
    Poll::Ready(Ok(n))
  }

  fn poll_write_inner(&mut self, data: &[u8]) -> Poll<io::Result<usize>> {
    self.write_calls += 1;
    if let Some(step) = self.write_steps.pop_front() {
      return match step {
        WriteStep::Take(max) => {
          let n = data.len().min(max);
          self.written.extend_from_slice(&data[..n]);
          Poll::Ready(Ok(n))
        }
        WriteStep::Pending => Poll::Pending,
        WriteStep::Zero => Poll::Ready(Ok(0)),
        WriteStep::Err(kind) => Poll::Ready(Err(io::Error::from(kind))),
        WriteStep::Overcount(extra) => Poll::Ready(Ok(data.len().saturating_add(extra))),
      };
    }
    self.written.extend_from_slice(data);
    Poll::Ready(Ok(data.len()))
  }

  fn poll_write_vectored_inner(&mut self, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
    self.write_calls += 1;
    self.vectored_calls += 1;
    self.last_vectored_count = Some(bufs.len());
    let limit = match self.write_steps.pop_front() {
      Some(WriteStep::Take(max)) => max,
      Some(WriteStep::Pending) => return Poll::Pending,
      Some(WriteStep::Zero) => return Poll::Ready(Ok(0)),
      Some(WriteStep::Err(kind)) => return Poll::Ready(Err(io::Error::from(kind))),
      Some(WriteStep::Overcount(extra)) => {
        let offered = bufs
          .iter()
          .fold(0usize, |acc, s| acc.saturating_add(s.len()));
        return Poll::Ready(Ok(offered.saturating_add(extra)));
      }
      None => usize::MAX,
    };
    let mut left = limit;
    let mut total = 0usize;
    for slice in bufs {
      if left == 0 {
        break;
      }
      let take = slice.len().min(left);
      self.written.extend_from_slice(&slice[..take]);
      total += take;
      left -= take;
    }
    Poll::Ready(Ok(total))
  }

  fn poll_flush_inner(&mut self) -> Poll<io::Result<()>> {
    self.flush_steps.pop_front().unwrap_or(Poll::Ready(Ok(())))
  }

  fn poll_close_inner(&mut self) -> Poll<io::Result<()>> {
    self.close_steps.pop_front().unwrap_or(Poll::Ready(Ok(())))
  }
}

/// Scriptable mock implementing `agnostic_net::TcpStream` for unit tests.
pub(crate) struct MockTcp {
  state: Arc<Mutex<MockState>>,
  vectored: bool,
}

impl MockTcp {
  pub(crate) fn new(vectored: bool) -> (Self, Arc<Mutex<MockState>>) {
    let state = Arc::new(Mutex::new(MockState::default()));
    (
      Self {
        state: Arc::clone(&state),
        vectored,
      },
      state,
    )
  }
}

/// Scriptable mock implementing `crate::Duplex` for boxed-stream unit tests.
pub(crate) struct MockDuplex {
  state: Arc<Mutex<MockState>>,
}

impl MockDuplex {
  pub(crate) fn new() -> (Self, Arc<Mutex<MockState>>) {
    let state = Arc::new(Mutex::new(MockState::default()));
    (
      Self {
        state: Arc::clone(&state),
      },
      state,
    )
  }
}

impl futures_util::AsyncRead for MockDuplex {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_read_inner(buf)
  }
}

impl futures_util::AsyncWrite for MockDuplex {
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_write_inner(buf)
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().poll_flush_inner()
  }

  fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().poll_close_inner()
  }
}

impl TryFrom<std::net::TcpStream> for MockTcp {
  type Error = io::Error;

  fn try_from(_: std::net::TcpStream) -> Result<Self, Self::Error> {
    Err(io::Error::other("MockTcp::try_from"))
  }
}

#[cfg(unix)]
impl agnostic_net::os::AsFd for MockTcp {
  fn as_fd(&self) -> agnostic_net::os::BorrowedFd<'_> {
    agnostic_net::os::AsFd::as_fd(dummy_socket())
  }
}

#[cfg(unix)]
impl agnostic_net::os::AsRawFd for MockTcp {
  fn as_raw_fd(&self) -> agnostic_net::os::RawFd {
    agnostic_net::os::AsRawFd::as_raw_fd(dummy_socket())
  }
}

#[cfg(windows)]
impl agnostic_net::os::AsSocket for MockTcp {
  fn as_socket(&self) -> agnostic_net::os::BorrowedSocket<'_> {
    agnostic_net::os::AsSocket::as_socket(dummy_socket())
  }
}

#[cfg(windows)]
impl agnostic_net::os::AsRawSocket for MockTcp {
  fn as_raw_socket(&self) -> agnostic_net::os::RawSocket {
    agnostic_net::os::AsRawSocket::as_raw_socket(dummy_socket())
  }
}

impl futures_util::AsyncRead for MockTcp {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_read_inner(buf)
  }
}

impl futures_util::AsyncWrite for MockTcp {
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_write_inner(buf)
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_write_vectored_inner(bufs)
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().poll_flush_inner()
  }

  fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().poll_close_inner()
  }
}

impl tokio::io::AsyncRead for MockTcp {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let dst = buf.initialize_unfilled();
    match self.state.lock().unwrap().poll_read_inner(dst) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(n)) => {
        buf.advance(n);
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
    }
  }
}

impl tokio::io::AsyncWrite for MockTcp {
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_write_inner(buf)
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    self.state.lock().unwrap().poll_write_vectored_inner(bufs)
  }

  fn is_write_vectored(&self) -> bool {
    self.vectored
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().poll_flush_inner()
  }

  fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().poll_close_inner()
  }
}

pub(crate) struct MockOwnedReadHalf;

impl futures_util::AsyncRead for MockOwnedReadHalf {
  fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
    Poll::Ready(Ok(0))
  }
}

impl tokio::io::AsyncRead for MockOwnedReadHalf {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    _: &mut tokio::io::ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

impl agnostic_net::OwnedReadHalf for MockOwnedReadHalf {
  type Runtime = CountingRuntime;

  fn local_addr(&self) -> io::Result<SocketAddr> {
    Err(io::Error::other("mock"))
  }

  fn peer_addr(&self) -> io::Result<SocketAddr> {
    Err(io::Error::other("mock"))
  }

  fn peek(&mut self, _: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
    std::future::ready(Err(io::Error::other("mock")))
  }
}

pub(crate) struct MockOwnedWriteHalf;

impl futures_util::AsyncWrite for MockOwnedWriteHalf {
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
    Poll::Ready(Ok(0))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

impl tokio::io::AsyncWrite for MockOwnedWriteHalf {
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
    Poll::Ready(Ok(0))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

impl agnostic_net::OwnedWriteHalf for MockOwnedWriteHalf {
  type Runtime = CountingRuntime;

  fn forget(self) {}

  fn local_addr(&self) -> io::Result<SocketAddr> {
    Err(io::Error::other("mock"))
  }

  fn peer_addr(&self) -> io::Result<SocketAddr> {
    Err(io::Error::other("mock"))
  }
}

#[derive(Debug)]
pub(crate) struct MockReuniteError;

impl fmt::Display for MockReuniteError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("mock reunite error")
  }
}

impl std::error::Error for MockReuniteError {}

impl agnostic_net::ReuniteError<MockTcp> for MockReuniteError {
  fn into_components(self) -> (MockOwnedReadHalf, MockOwnedWriteHalf) {
    (MockOwnedReadHalf, MockOwnedWriteHalf)
  }
}

impl agnostic_net::TcpStream for MockTcp {
  type Runtime = CountingRuntime;
  type OwnedReadHalf = MockOwnedReadHalf;
  type OwnedWriteHalf = MockOwnedWriteHalf;
  type ReuniteError = MockReuniteError;

  fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(
    _: A,
  ) -> impl Future<Output = io::Result<Self>> + Send
  where
    Self: Sized,
  {
    std::future::ready(Err(io::Error::other("mock")))
  }

  fn connect_timeout(_: &SocketAddr, _: Duration) -> impl Future<Output = io::Result<Self>> + Send
  where
    Self: Sized,
  {
    std::future::ready(Err(io::Error::other("mock")))
  }

  fn peek(&self, _: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
    std::future::ready(Err(io::Error::other("mock")))
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    Err(io::Error::other("mock"))
  }

  fn peer_addr(&self) -> io::Result<SocketAddr> {
    Err(io::Error::other("mock"))
  }

  fn set_ttl(&self, _: u32) -> io::Result<()> {
    Ok(())
  }

  fn ttl(&self) -> io::Result<u32> {
    Ok(64)
  }

  fn set_nodelay(&self, _: bool) -> io::Result<()> {
    Ok(())
  }

  fn nodelay(&self) -> io::Result<bool> {
    Ok(true)
  }

  fn is_write_vectored(&self) -> bool {
    self.vectored
  }

  fn into_split(self) -> (Self::OwnedReadHalf, Self::OwnedWriteHalf) {
    (MockOwnedReadHalf, MockOwnedWriteHalf)
  }

  fn set_linger(&self, duration: Option<Duration>) -> io::Result<()> {
    self.state.lock().unwrap().linger_calls.push(duration);
    Ok(())
  }

  fn reunite(_: Self::OwnedReadHalf, _: Self::OwnedWriteHalf) -> Result<Self, Self::ReuniteError> {
    Err(MockReuniteError)
  }
}
