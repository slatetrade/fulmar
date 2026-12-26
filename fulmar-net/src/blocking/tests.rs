use super::{
  Dialer, NetStream,
  dial::{BlockingOpen, BlockingResolve},
  stream::timeout_to_set,
};
use crate::{DialOptions, Resolve};
use fulmar_proto::{ConnectInfo, ErrorKind, Origin, Phase, RetryClass, Timeouts};
use std::{
  future::{Future, ready},
  io::{self, IoSlice, Read as _, Write as _},
  net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
  pin::Pin,
  sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  thread,
  time::{Duration, Instant},
};

fn max_late() -> Duration {
  if cfg!(any(target_os = "macos", target_os = "windows")) {
    Duration::from_millis(250)
  } else {
    Duration::from_millis(50)
  }
}

fn assert_wait_window(label: &str, elapsed: Duration, expected: Duration) {
  let min = expected.saturating_sub(Duration::from_millis(30));
  let max = expected + max_late();
  assert!(
    elapsed >= min && elapsed <= max,
    "{label}: waited {elapsed:?}, expected [{min:?}, {max:?}] (off by {:?})",
    if elapsed < min {
      min - elapsed
    } else {
      elapsed - max
    }
  );
}

#[test]
fn timeouts_are_set_once() {
  let cases: [(Option<Duration>, Duration, Option<Duration>); 8] = [
    (
      None,
      Duration::from_micros(29_999_600),
      Some(Duration::from_millis(30_000)),
    ),
    (
      Some(Duration::from_millis(30_000)),
      Duration::from_micros(29_999_900),
      None,
    ),
    (
      Some(Duration::from_millis(30_000)),
      Duration::from_millis(29_990),
      None,
    ),
    (
      Some(Duration::from_millis(30_000)),
      Duration::from_micros(29_989_900),
      Some(Duration::from_millis(29_990)),
    ),
    (
      Some(Duration::from_millis(29_990)),
      Duration::from_micros(29_999_900),
      Some(Duration::from_millis(30_000)),
    ),
    (
      Some(Duration::from_millis(30_000)),
      Duration::from_millis(50),
      Some(Duration::from_millis(50)),
    ),
    (
      Some(Duration::from_millis(50)),
      Duration::from_micros(300),
      Some(Duration::from_millis(10)),
    ),
    (
      Some(Duration::from_millis(10)),
      Duration::from_micros(300),
      None,
    ),
  ];

  for (idx, (set, remains, expected)) in cases.into_iter().enumerate() {
    let got = timeout_to_set(set, remains);
    assert_eq!(
      got, expected,
      "row {idx}: set={set:?}, remains={remains:?}: got {got:?}, expected {expected:?}"
    );
  }

  // Zero remaining duration must never yield `Some(Duration::ZERO)`.
  let zero_next = timeout_to_set(None, Duration::ZERO).expect("timeout for zero remains");
  assert!(!zero_next.is_zero());
  assert_eq!(zero_next, Duration::from_millis(10));
}

#[test]
fn a_resolver_that_hangs() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let live_addr = listener.local_addr().unwrap();

  let server = thread::spawn(move || {
    let (_sock, _) = listener.accept().unwrap();
  });

  struct GatedResolver {
    live_addr: SocketAddr,
    gate: Mutex<bool>,
    cv: Condvar,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    started_blocked: AtomicUsize,
    should_block: AtomicBool,
  }

  impl BlockingResolve for GatedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
      let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
      self.max_in_flight.fetch_max(cur, Ordering::SeqCst);

      if self.should_block.load(Ordering::SeqCst) {
        self.started_blocked.fetch_add(1, Ordering::SeqCst);
        let mut released = self.gate.lock().unwrap();
        while !*released {
          released = self.cv.wait(released).unwrap();
        }
      }

      self.in_flight.fetch_sub(1, Ordering::SeqCst);
      Ok(vec![self.live_addr])
    }
  }

  struct StdOpenForTest;

  impl BlockingOpen for StdOpenForTest {
    fn open(&self, addr: SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
      match timeout {
        Some(limit) => TcpStream::connect_timeout(&addr, limit),
        None => TcpStream::connect(addr),
      }
    }
  }

  let resolver = Arc::new(GatedResolver {
    live_addr,
    gate: Mutex::new(false),
    cv: Condvar::new(),
    in_flight: AtomicUsize::new(0),
    max_in_flight: AtomicUsize::new(0),
    started_blocked: AtomicUsize::new(0),
    should_block: AtomicBool::new(true),
  });

  let resolve_limit = Duration::from_millis(250);
  let options =
    DialOptions::new().with_timeouts(Timeouts::client().with_resolve(Some(resolve_limit)));
  let dialer = Dialer::with_seams(
    options,
    Arc::clone(&resolver) as Arc<dyn BlockingResolve>,
    Arc::new(StdOpenForTest),
  )
  .unwrap();
  let origin = Origin::parse("http://hangs.example").unwrap();

  // Start 4 lookups that block in the resolver, occupying all 4 slots.
  let mut first_four = Vec::with_capacity(4);
  for _ in 0..4 {
    let d = dialer.clone();
    let o = origin.clone();
    first_four.push(thread::spawn(move || d.dial(&o, &[], None)));
  }

  let wait_start = Instant::now();
  while resolver.started_blocked.load(Ordering::SeqCst) < 4 {
    assert!(
      wait_start.elapsed() < Duration::from_secs(5),
      "first four lookups did not enter resolver"
    );
    thread::sleep(Duration::from_millis(5));
  }

  // Launch a 5th lookup while all 4 slots are held: it must wait for a slot and time out in its
  // own `resolve` limit without spawning a 5th lookup thread.
  let t0 = Instant::now();
  let fifth_err = dialer.dial(&origin, &[], None).unwrap_err();
  let fifth_elapsed = t0.elapsed();
  assert_eq!(fifth_err.kind(), ErrorKind::Timeout(Phase::Resolve));
  assert_eq!(fifth_err.retry_class(), RetryClass::Unprocessed);
  assert_wait_window("fifth resolve timeout", fifth_elapsed, resolve_limit);

  // First 4 callers also time out in `resolve`, while their lookup threads still hold the 4 slots.
  for handle in first_four {
    let err = handle.join().unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Resolve));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }
  assert_eq!(resolver.max_in_flight.load(Ordering::SeqCst), 4);
  assert_eq!(dialer.active_resolve_threads(), 4);

  // Release the 4 stuck lookups; once they finish, no lookup thread remains and a new request
  // immediately acquires a slot and connects.
  resolver.should_block.store(false, Ordering::SeqCst);
  {
    let mut released = resolver.gate.lock().unwrap();
    *released = true;
    resolver.cv.notify_all();
  }

  let drain_start = Instant::now();
  while dialer.active_resolve_threads() > 0 || resolver.in_flight.load(Ordering::SeqCst) > 0 {
    assert!(
      drain_start.elapsed() < Duration::from_secs(5),
      "lookup threads did not release their slots"
    );
    thread::sleep(Duration::from_millis(5));
  }

  let stream = dialer.dial(&origin, &[], None).unwrap();
  assert_eq!(stream.info().peer(), Some(live_addr));
  assert_eq!(dialer.active_resolve_threads(), 0);
  drop(stream);
  server.join().unwrap();
}

#[test]
fn a_dead_address_in_front() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let live_addr = listener.local_addr().unwrap();
  let dead_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80));

  let server = thread::spawn(move || {
    let (_sock, _) = listener.accept().unwrap();
  });

  struct TwoAddrs(Vec<SocketAddr>);
  impl BlockingResolve for TwoAddrs {
    fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
      Ok(self.0.clone())
    }
  }

  struct DeadFirstOpener {
    dead_addr: SocketAddr,
    seen_timeouts: Mutex<Vec<(SocketAddr, Option<Duration>)>>,
  }

  impl BlockingOpen for DeadFirstOpener {
    fn open(&self, addr: SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
      self.seen_timeouts.lock().unwrap().push((addr, timeout));
      if addr == self.dead_addr {
        thread::sleep(timeout.unwrap_or(Duration::from_secs(30)));
        return Err(io::Error::new(io::ErrorKind::TimedOut, "silent address"));
      }
      match timeout {
        Some(limit) => TcpStream::connect_timeout(&addr, limit),
        None => TcpStream::connect(addr),
      }
    }
  }

  let opener = Arc::new(DeadFirstOpener {
    dead_addr,
    seen_timeouts: Mutex::new(Vec::new()),
  });
  let options =
    DialOptions::new().with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(5))));
  let dialer = Dialer::with_seams(
    options,
    Arc::new(TwoAddrs(vec![dead_addr, live_addr])),
    Arc::clone(&opener) as Arc<dyn BlockingOpen>,
  )
  .unwrap();

  let origin = Origin::parse("http://two.example").unwrap();
  let t0 = Instant::now();
  let stream = dialer.dial(&origin, &[], None).unwrap();
  let elapsed = t0.elapsed();

  assert_eq!(stream.info().peer(), Some(live_addr));
  assert_wait_window("dead first address", elapsed, Duration::from_secs(1));

  let seen = opener.seen_timeouts.lock().unwrap();
  assert_eq!(seen.len(), 2);
  assert_eq!(seen[0], (dead_addr, Some(Duration::from_secs(1))));
  assert_eq!(seen[1].0, live_addr);
  assert!(seen[1].1.is_some());

  drop(stream);
  server.join().unwrap();
}

#[test]
fn connect_timeout_ends_in_its_phase() {
  let dead_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80));

  struct OneAddr(SocketAddr);
  impl BlockingResolve for OneAddr {
    fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
      Ok(vec![self.0])
    }
  }

  struct SilentOpener;
  impl BlockingOpen for SilentOpener {
    fn open(&self, _addr: SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
      thread::sleep(timeout.unwrap_or(Duration::from_secs(30)));
      Err(io::Error::new(io::ErrorKind::TimedOut, "silent"))
    }
  }

  let connect_limit = Duration::from_millis(250);
  let options =
    DialOptions::new().with_timeouts(Timeouts::client().with_connect(Some(connect_limit)));
  let dialer = Dialer::with_seams(
    options,
    Arc::new(OneAddr(dead_addr)),
    Arc::new(SilentOpener),
  )
  .unwrap();
  let origin = Origin::parse("http://silent.example").unwrap();

  let t0 = Instant::now();
  let err = dialer.dial(&origin, &[], None).unwrap_err();
  let elapsed = t0.elapsed();
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Connect));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_wait_window("connect timeout", elapsed, connect_limit);

  // An earlier `until` total deadline wins and reports `Timeout(Total)`.
  let total_limit = Duration::from_millis(200);
  let long_options =
    DialOptions::new().with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(5))));
  let long_dialer = Dialer::with_seams(
    long_options,
    Arc::new(OneAddr(dead_addr)),
    Arc::new(SilentOpener),
  )
  .unwrap();
  let t0 = Instant::now();
  let err = long_dialer
    .dial(&origin, &[], Some(t0 + total_limit))
    .unwrap_err();
  let elapsed = t0.elapsed();
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_wait_window("total timeout during connect", elapsed, total_limit);
}

#[test]
fn custom_resolver_is_refused() {
  struct DummyResolver;
  impl Resolve for DummyResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      Box::pin(ready(Ok(Vec::new())))
    }
  }

  let err = Dialer::new(DialOptions::new().with_resolver(Arc::new(DummyResolver)))
    .expect_err("custom resolver must be refused");
  assert_eq!(err.option(), "resolver");
}

#[test]
fn nonblocking_look_restores_blocking_mode() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let server = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    let mut buf = [0u8; 4];
    sock.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    thread::sleep(Duration::from_millis(120));
    sock.write_all(b"pong").unwrap();
    sock.flush().unwrap();
  });

  let tcp = TcpStream::connect(addr).unwrap();
  let mut stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));

  // Past deadline performs a nonblocking look and returns `Ok(None)`.
  let past = Instant::now();
  assert_eq!(stream.fill(64, Some(past)).unwrap(), None);

  // Write succeeds and subsequent blocking read actually waits for the delayed reply rather than
  // returning `None` immediately (which would happen if the socket stayed nonblocking).
  let n = stream
    .write(
      &[IoSlice::new(b"ping")],
      Some(Instant::now() + Duration::from_secs(2)),
    )
    .unwrap();
  assert_eq!(n, Some(4));

  let mut out = [0u8; 4];
  let read = stream
    .read(&mut out, Some(Instant::now() + Duration::from_secs(2)))
    .unwrap();
  assert_eq!(read, Some(4));
  assert_eq!(&out, b"pong");

  stream.close();
  server.join().unwrap();
}

#[test]
fn plain_flush_returns_ready_even_with_past_deadline() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let server = thread::spawn(move || {
    let (_sock, _) = listener.accept().unwrap();
  });

  let tcp = TcpStream::connect(addr).unwrap();
  let mut stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
  let past = Instant::now()
    .checked_sub(Duration::from_millis(1))
    .unwrap_or_else(Instant::now);
  assert_eq!(stream.flush(Some(past)).unwrap(), Some(()));

  stream.close();
  server.join().unwrap();
}
