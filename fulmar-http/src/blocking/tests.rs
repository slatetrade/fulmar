use super::{
  Client, SendBody,
  client::{BlockingClientCore, BlockingWire, SendOutcome},
  pool::{BlockingExclusive, BlockingLease, BlockingPool, BlockingProtocol},
};
use crate::{
  BodyLength, ClientOptions, DialOptions, Error, ErrorKind, Origin, Phase, PoolLimits,
  ProxyOptions, Request, RetryClass, StatusCode, Timeouts,
};
use fulmar_net::Parking;
use fulmar_proto::pool::Want;
use std::{
  io::{self, Read as _, Write as _},
  net::TcpListener,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
    mpsc,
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
fn a_gift_at_the_last_moment() {
  struct TrackedConn {
    live: Arc<AtomicUsize>,
  }

  impl Drop for TrackedConn {
    fn drop(&mut self) {
      self.live.fetch_sub(1, Ordering::SeqCst);
    }
  }

  impl BlockingExclusive for TrackedConn {
    fn is_spoiled(&mut self) -> bool {
      false
    }
  }

  struct MockProto {
    live: Arc<AtomicUsize>,
    dials: Arc<AtomicUsize>,
  }

  impl BlockingProtocol for MockProto {
    type Exclusive = TrackedConn;

    fn connect(&self, _to: &Origin, _until: Option<Instant>) -> Result<Self::Exclusive, Error> {
      self.dials.fetch_add(1, Ordering::SeqCst);
      self.live.fetch_add(1, Ordering::SeqCst);
      Ok(TrackedConn {
        live: Arc::clone(&self.live),
      })
    }
  }

  let live = Arc::new(AtomicUsize::new(0));
  let dials = Arc::new(AtomicUsize::new(0));
  let limits = PoolLimits::default()
    .with_max_connections_per_origin(1)
    .with_max_connections(1);
  let wait_limit = Duration::from_millis(1);
  let timeouts = Timeouts::client().with_pool_wait(Some(wait_limit));
  let pool = BlockingPool::new(
    MockProto {
      live: Arc::clone(&live),
      dials: Arc::clone(&dials),
    },
    limits,
    &timeouts,
  );
  let origin = Origin::parse("http://race.example").unwrap();

  // Persistent waiter worker thread so 1,000 iterations stay fast on every OS.
  let (req_tx, req_rx) = mpsc::channel::<()>();
  let (res_tx, res_rx) = mpsc::channel::<bool>();
  let worker_pool = pool.clone();
  let worker_origin = origin.clone();
  let worker = thread::spawn(move || {
    while req_rx.recv().is_ok() {
      match worker_pool.checkout(&worker_origin, Want::new(), None) {
        Ok(lease) => {
          lease.home.park(lease.connection, None);
          let _ = res_tx.send(true);
        }
        Err(err) => {
          assert_eq!(err.kind(), ErrorKind::Timeout(Phase::PoolWait));
          assert_eq!(err.retry_class(), RetryClass::Unprocessed);
          let _ = res_tx.send(false);
        }
      }
    }
  });

  // Adaptive delay tracks the exact OS `park_timeout` boundary (which varies from ~1 ms on Linux
  // to ~15 ms on Windows) so both race outcomes occur on every platform.
  let mut delay_us: u64 = 500;
  let mut got_gift = 0usize;
  let mut timed_out = 0usize;

  for i in 0..1_000usize {
    let holder = pool.checkout(&origin, Want::new(), None).unwrap();
    req_tx.send(()).unwrap();

    // Wait until the worker has entered the waiter queue, or has already entered and timed out
    // while this thread was preempted.
    let wait_enter = Instant::now();
    let mut already_done = None;
    while pool.stats().waiting() == 0 {
      if let Ok(got) = res_rx.try_recv() {
        already_done = Some(got);
        break;
      }
      assert!(
        wait_enter.elapsed() < Duration::from_secs(2),
        "iter {i}: waiter did not enter queue"
      );
      thread::yield_now();
    }

    let worker_got_conn = if let Some(got) = already_done {
      holder.home.park(holder.connection, None);
      got
    } else {
      // Sweep right across the timeout moment.
      let spin_until = Instant::now() + Duration::from_micros(delay_us);
      while Instant::now() < spin_until {
        thread::yield_now();
      }
      holder.home.park(holder.connection, None);
      res_rx.recv().unwrap()
    };
    if worker_got_conn {
      got_gift += 1;
      if timed_out == 0 {
        delay_us = (delay_us * 2).min(40_000);
      } else {
        delay_us = (delay_us + 50).min(40_000);
      }
    } else {
      timed_out += 1;
      if got_gift == 0 {
        delay_us /= 2;
      } else {
        delay_us = delay_us.saturating_sub(50);
      }
    }

    let stats = pool.stats();
    assert_eq!(stats.busy(), 0, "iter {i}: leaked busy");
    assert_eq!(stats.dialing(), 0, "iter {i}: leaked dialing");
    assert_eq!(stats.waiting(), 0, "iter {i}: leaked waiting");
    assert_eq!(
      stats.idle(),
      1,
      "iter {i}: connection lost instead of used/parked"
    );
    assert_eq!(
      live.load(Ordering::SeqCst),
      1,
      "iter {i}: live count mismatch"
    );
    assert_eq!(pool.permits_used(), 1, "iter {i}: permit count mismatch");
  }

  drop(req_tx);
  worker.join().unwrap();

  // Only one connection was ever dialled; across all 1,000 races it was always used or parked.
  assert_eq!(dials.load(Ordering::SeqCst), 1);
  assert!(
    got_gift > 0 && timed_out > 0,
    "expected races on both sides of timeout (got_gift={got_gift}, timed_out={timed_out})"
  );

  drop(pool);
  assert_eq!(live.load(Ordering::SeqCst), 0);
}

#[test]
fn each_limit_at_its_time() {
  let limit = Duration::from_millis(250);

  // 1 & 2. `resolve` and `connect` timeouts through `BlockingClientCore` (dialer enforcement of
  // both phases is also tested directly against `BlockingResolve` and `BlockingOpen` in
  // `fulmar-net`).
  for phase in [Phase::Resolve, Phase::Connect] {
    struct SilentDial {
      phase: Phase,
      step_limit: Duration,
      dials: Arc<AtomicUsize>,
    }
    struct UnusedConn;
    impl BlockingExclusive for UnusedConn {
      fn is_spoiled(&mut self) -> bool {
        false
      }
    }
    impl BlockingProtocol for SilentDial {
      type Exclusive = UnusedConn;

      fn connect(&self, _to: &Origin, until: Option<Instant>) -> Result<Self::Exclusive, Error> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        let target = Instant::now() + self.step_limit;
        let effective = until.map_or(target, |u| u.min(target));
        if let Some(rem) = effective.checked_duration_since(Instant::now()) {
          thread::sleep(rem);
        }
        let fired = if until.is_some_and(|u| u <= target) {
          Phase::Total
        } else {
          self.phase
        };
        Err(Error::new(
          ErrorKind::Timeout(fired),
          RetryClass::Unprocessed,
        ))
      }
    }
    impl BlockingWire for SilentDial {
      fn exchange(
        _lease: BlockingLease<Self>,
        _request: Request<SendBody>,
        _total: Option<Instant>,
      ) -> SendOutcome {
        unreachable!("connect always times out")
      }
    }

    let (_, pool_limits, _, timeouts, config) = ClientOptions::new().validate_and_split().unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let proto = SilentDial {
      phase,
      step_limit: limit,
      dials: Arc::clone(&dials),
    };
    let pool = BlockingPool::new(proto, pool_limits, &timeouts);
    let core = BlockingClientCore::new(pool, config);
    let t0 = Instant::now();
    let err = core
      .send_request(Request::get("http://silent.example/").unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(phase));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_wait_window(&format!("{phase:?}"), t0.elapsed(), limit);
  }

  // 3. `tls`: server accepts TCP and stays silent during the TLS handshake.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let (_sock, _) = listener.accept().unwrap();
      let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    // Build root certificates before starting the timer so cold store loading does not count
    // against the handshake timeout window.
    let tls = crate::TlsClient::default_roots().unwrap();
    let client = Client::new(
      ClientOptions::new()
        .with_dial(DialOptions::new().with_tls(tls))
        .with_timeouts(Timeouts::client().with_tls(Some(limit))),
    )
    .unwrap();
    let t0 = Instant::now();
    let err = client
      .send_request(Request::get(&format!("https://{addr}/")).unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Tls));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_wait_window("tls", t0.elapsed(), limit);
    let _ = done_tx.send(());
    srv.join().unwrap();
  }

  // 4. `proxy`: proxy reads CONNECT and stays silent.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut tmp = [0u8; 512];
      let _ = sock.read(&mut tmp);
      let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let proxy = ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap();
    let client = Client::new(
      ClientOptions::new()
        .with_dial(DialOptions::new().with_proxy(proxy))
        .with_timeouts(Timeouts::client().with_proxy(Some(limit))),
    )
    .unwrap();
    // Use `https` when TLS is compiled so the client opens a CONNECT tunnel to the silent proxy.
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    {
      let t0 = Instant::now();
      let err = client
        .send_request(Request::get("https://origin.invalid/").unwrap())
        .unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Proxy));
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_wait_window("proxy", t0.elapsed(), limit);
    }
    #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    {
      let _ = client;
      let dialer = fulmar_net::blocking::Dialer::new(
        DialOptions::new()
          .with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap())
          .with_timeouts(Timeouts::client().with_proxy(Some(limit))),
      )
      .unwrap();
      let t0 = Instant::now();
      let err = dialer
        .dial(&Origin::parse("http://origin.invalid/").unwrap(), &[], None)
        .unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Proxy));
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_wait_window("proxy", t0.elapsed(), limit);
    }
    let _ = done_tx.send(());
    srv.join().unwrap();
  }

  // 5. `pool_wait`: one connection held busy while a second request waits and times out.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf);
      let _ = release_rx.recv_timeout(Duration::from_secs(5));
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    });

    let client = Client::new(
      ClientOptions::new()
        .with_pool(PoolLimits::default().with_max_connections_per_origin(1))
        .with_timeouts(Timeouts::client().with_pool_wait(Some(limit))),
    )
    .unwrap();
    let url = format!("http://{addr}/");
    let holder_client = client.clone();
    let holder_url = url.clone();
    let holder = thread::spawn(move || {
      let resp = holder_client
        .send_request(Request::get(&holder_url).unwrap())
        .unwrap();
      assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");
    });

    let spin_start = Instant::now();
    while client.stats().busy() + client.stats().dialing() == 0 {
      assert!(spin_start.elapsed() < Duration::from_secs(2));
      thread::sleep(Duration::from_millis(5));
    }

    let t0 = Instant::now();
    let err = client
      .send_request(Request::get(&url).unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::PoolWait));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_wait_window("pool_wait", t0.elapsed(), limit);

    let _ = release_tx.send(());
    holder.join().unwrap();
    srv.join().unwrap();
  }

  // 6. `continue_wait`: server ignores Expect: 100-continue; body goes out after `continue_wait`.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
        let n = sock.read(&mut tmp).unwrap();
        buf.extend_from_slice(&tmp[..n]);
      };
      let head_at = Instant::now();
      while buf.len() < head_end + 5 {
        let n = sock.read(&mut tmp).unwrap();
        buf.extend_from_slice(&tmp[..n]);
      }
      let body_wait = head_at.elapsed();
      assert_eq!(&buf[head_end..head_end + 5], b"hello");
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nyes")
        .unwrap();
      body_wait
    });

    let client = Client::new(
      ClientOptions::new().with_timeouts(Timeouts::client().with_continue_wait(Some(limit))),
    )
    .unwrap();
    let req = Request::post(&format!("http://{addr}/"))
      .unwrap()
      .with_expect_continue(true)
      .with_body("hello");
    let resp = client.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"yes");
    let body_wait = srv.join().unwrap();
    assert_wait_window("continue_wait", body_wait, limit);
  }

  // 7. `response_head`: server reads request and sends nothing.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut tmp = [0u8; 256];
      let _ = sock.read(&mut tmp);
      let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let client = Client::new(
      ClientOptions::new().with_timeouts(Timeouts::client().with_response_head(Some(limit))),
    )
    .unwrap();
    let t0 = Instant::now();
    let err = client
      .send_request(Request::get(&format!("http://{addr}/")).unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_wait_window("response_head", t0.elapsed(), limit);
    let _ = done_tx.send(());
    srv.join().unwrap();
  }

  // 8. `body`: server sends head + 5 of 100 bytes, then stays silent.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut tmp = [0u8; 256];
      let _ = sock.read(&mut tmp);
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhello")
        .unwrap();
      sock.flush().unwrap();
      let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let client =
      Client::new(ClientOptions::new().with_timeouts(Timeouts::client().with_body(Some(limit))))
        .unwrap();
    let resp = client
      .send_request(Request::get(&format!("http://{addr}/")).unwrap())
      .unwrap();
    let t0 = Instant::now();
    let err = resp.into_body().collect(1024).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_wait_window("body", t0.elapsed(), limit);
    let _ = done_tx.send(());
    srv.join().unwrap();
  }

  // 9. `write`: server accepts TCP and never reads while client streams an endless body.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let (_sock, _) = listener.accept().unwrap();
      let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    struct EndlessReader;
    impl io::Read for EndlessReader {
      fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        buf.fill(b'z');
        Ok(buf.len())
      }
    }

    let write_limit = Duration::from_millis(300);
    let client = Client::new(
      ClientOptions::new().with_timeouts(Timeouts::client().with_write(Some(write_limit))),
    )
    .unwrap();
    let req = Request::post(&format!("http://{addr}/"))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(EndlessReader), BodyLength::Unknown));
    let t0 = Instant::now();
    let err = client.send_request(req).unwrap_err();
    let elapsed = t0.elapsed();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    // Filling the OS loopback buffer takes a few milliseconds before the stall begins; allow that
    // ramp-up on top of the write timeout window.
    let min = write_limit.saturating_sub(Duration::from_millis(30));
    let max = write_limit + max_late() + Duration::from_millis(250);
    assert!(
      elapsed >= min && elapsed <= max,
      "write: waited {elapsed:?}, expected [{min:?}, {max:?}]"
    );
    let _ = done_tx.send(());
    srv.join().unwrap();
  }

  // 10. `total`: server trickles bytes faster than `body` timeout so `total` ends the exchange.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut tmp = [0u8; 256];
      let _ = sock.read(&mut tmp);
      if sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n")
        .is_err()
      {
        return;
      }
      for _ in 0..40 {
        if sock.write_all(b"a").is_err() {
          break;
        }
        let _ = sock.flush();
        thread::sleep(Duration::from_millis(40));
      }
    });

    let total_limit = Duration::from_millis(300);
    let client = Client::new(
      ClientOptions::new().with_timeouts(
        Timeouts::client()
          .with_body(Some(Duration::from_secs(2)))
          .with_total(Some(total_limit)),
      ),
    )
    .unwrap();
    let t0 = Instant::now();
    let resp = client
      .send_request(Request::get(&format!("http://{addr}/")).unwrap())
      .unwrap();
    let err = resp.into_body().collect(2048).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_wait_window("total", t0.elapsed(), total_limit);
    srv.join().unwrap();
  }
}

#[test]
fn retry_keeps_worse_class_from_first_attempt() {
  use fulmar_h1::{
    ClientOptions as H1ClientOptions,
    blocking::{H1Connection, SendBody},
  };
  use fulmar_net::blocking::NetStream;
  use fulmar_proto::ConnectInfo;
  use std::net::{Shutdown, SocketAddr, TcpStream};

  struct OneConnThenRefuse {
    addr: SocketAddr,
    dials: AtomicUsize,
    h1_opts: H1ClientOptions,
  }

  impl BlockingProtocol for OneConnThenRefuse {
    type Exclusive = H1Connection<super::pool::BlockingHome<Self>>;

    fn connect(&self, _to: &Origin, _until: Option<Instant>) -> Result<Self::Exclusive, Error> {
      if self.dials.fetch_add(1, Ordering::SeqCst) > 0 {
        return Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
      }
      let tcp = TcpStream::connect(self.addr)
        .map_err(|err| Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(err))?;
      let info = ConnectInfo::new(Some(self.addr)).with_local(tcp.local_addr().ok());
      Ok(H1Connection::new(
        NetStream::plain(tcp, info),
        &self.h1_opts,
      ))
    }
  }

  impl BlockingWire for OneConnThenRefuse {
    fn exchange(
      lease: BlockingLease<Self>,
      request: Request<SendBody>,
      total: Option<Instant>,
    ) -> SendOutcome {
      lease.connection.send_request(lease.home, request, total)
    }
  }

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];

    // Serve warm-up GET so the connection becomes reused in the pool.
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    };
    buf.drain(..head_end);
    sock
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
      .unwrap();
    sock.flush().unwrap();

    // Read the idempotent POST whole (head + 7-byte body) and close without answering so the
    // first attempt ends with `Closed`/`IdleClosed`.
    let post_head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    };
    while buf.len() < post_head_end + 7 {
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&buf[post_head_end..post_head_end + 7], b"order=1");
    let _ = sock.shutdown(Shutdown::Both);
  });

  let (_, pool_limits, limits, timeouts, config) =
    ClientOptions::new().validate_and_split().unwrap();
  let proto = OneConnThenRefuse {
    addr,
    dials: AtomicUsize::new(0),
    h1_opts: H1ClientOptions::new()
      .with_limits(limits)
      .with_timeouts(timeouts),
  };
  let pool = BlockingPool::new(proto, pool_limits, &timeouts);
  let core = BlockingClientCore::new(pool, config);

  let warm = core
    .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
    .unwrap();
  assert_eq!(warm.into_body().collect(64).unwrap(), b"ok");

  let post = Request::post(&format!("http://{addr}/order"))
    .unwrap()
    .with_idempotent(true)
    .with_body("order=1");
  let err = core.send_request(post).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Connect);
  assert_eq!(err.retry_class(), RetryClass::IdleClosed);

  srv.join().unwrap();
}

#[cfg(feature = "decompress")]
#[test]
fn buffered_decompression_stops_at_total_deadline() {
  fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
      crc ^= u32::from(b);
      for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xedb8_8320 & mask);
      }
    }
    !crc
  }

  fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
  }

  // Highly compressible payload that fits in one compressed read while expanding to 32 KiB.
  let plain = vec![b'A'; 32 * 1024];
  let gz = gzip_encode(&plain);
  assert!(
    gz.len() < 16 * 1024,
    "compressed body must arrive in one inner read"
  );

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
      if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        break;
      }
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    }
    let mut reply = format!(
      "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
      gz.len()
    )
    .into_bytes();
    reply.extend_from_slice(&gz);
    sock.write_all(&reply).unwrap();
    sock.flush().unwrap();
  });

  let client = Client::new(
    ClientOptions::new()
      .with_decompress(true)
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_millis(120)))),
  )
  .unwrap();

  let mut resp = client
    .send_request(Request::get(&format!("http://{addr}/gz")).unwrap())
    .unwrap();
  assert!(resp.fields().get("content-encoding").is_none());

  // First 1-byte read pulls the full compressed body into the decoder's internal buffer.
  let mut first = [0u8; 1];
  assert_eq!(resp.body_mut().read(&mut first).unwrap(), 1);
  assert_eq!(first[0], b'A');

  // Sleep past `total` while decoded output and compressed input remain buffered inside `Decoder`.
  thread::sleep(Duration::from_millis(180));

  let mut next = [0u8; 64];
  let io_err = resp.body_mut().read(&mut next).unwrap_err();
  let inner = io_err
    .get_ref()
    .and_then(|e| e.downcast_ref::<Error>())
    .expect("BodyReader io::Error wraps fulmar Error");
  assert_eq!(inner.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(inner.retry_class(), RetryClass::Unknown);

  // Subsequent reads must keep failing with `Timeout(Total)` and never emit buffered bytes.
  let io_err_again = resp.body_mut().read(&mut next).unwrap_err();
  let inner_again = io_err_again
    .get_ref()
    .and_then(|e| e.downcast_ref::<Error>())
    .expect("BodyReader io::Error wraps fulmar Error");
  assert_eq!(inner_again.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(inner_again.retry_class(), RetryClass::Unknown);

  drop(resp);
  drop(client);
  srv.join().unwrap();
}
