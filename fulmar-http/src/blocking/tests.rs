use super::{
  Client, SendBody,
  client::{BlockingClientCore, BlockingWire, SendOutcome},
  pool::{BlockingExclusive, BlockingHome, BlockingLease, BlockingPool, BlockingProtocol},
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

    let split = ClientOptions::new().validate_and_split().unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let proto = SilentDial {
      phase,
      step_limit: limit,
      dials: Arc::clone(&dials),
    };
    let pool = BlockingPool::new(proto, split.pool, &split.timeouts);
    let core = BlockingClientCore::new(pool, split.config);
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
fn both_clients_do_the_same() {
  use crate::{ConnectInfo, Fields};
  use fulmar_h1::{ClientOptions as H1ClientOptions, blocking::H1Connection};
  use fulmar_net::blocking::NetStream;
  use std::{
    collections::{HashMap, VecDeque},
    io::Cursor,
    net::TcpStream,
    sync::Mutex,
  };

  enum Step {
    Answer { delay: Duration, bytes: Vec<u8> },
    DropOnRead,
  }

  type RouteMap = Mutex<HashMap<Origin, VecDeque<Vec<Step>>>>;
  type RecordedList = Arc<Mutex<Vec<(Origin, Vec<u8>)>>>;
  type ThreadList = Arc<Mutex<Vec<thread::JoinHandle<()>>>>;

  struct ScriptBlockingWire {
    dials: Arc<AtomicUsize>,
    dialed: Arc<Mutex<Vec<Origin>>>,
    routes: RouteMap,
    recorded: RecordedList,
    threads: ThreadList,
    h1_opts: H1ClientOptions,
  }

  impl ScriptBlockingWire {
    fn new(options: &ClientOptions) -> Self {
      Self {
        dials: Arc::new(AtomicUsize::new(0)),
        dialed: Arc::new(Mutex::new(Vec::new())),
        routes: Mutex::new(HashMap::new()),
        recorded: Arc::new(Mutex::new(Vec::new())),
        threads: Arc::new(Mutex::new(Vec::new())),
        h1_opts: H1ClientOptions::new()
          .with_limits(*options.limits())
          .with_timeouts(*options.timeouts()),
      }
    }

    fn add_conn(&self, origin: &str, steps: Vec<Step>) {
      let key = Origin::parse(origin).unwrap();
      self
        .routes
        .lock()
        .unwrap()
        .entry(key)
        .or_default()
        .push_back(steps);
    }

    fn handles(&self) -> ThreadList {
      Arc::clone(&self.threads)
    }

    fn recorded(&self) -> RecordedList {
      Arc::clone(&self.recorded)
    }

    fn dials(&self) -> Arc<AtomicUsize> {
      Arc::clone(&self.dials)
    }

    fn dialed(&self) -> Arc<Mutex<Vec<Origin>>> {
      Arc::clone(&self.dialed)
    }
  }

  fn read_http_request(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      match sock.read(&mut tmp) {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    };
    let head_bytes: Vec<u8> = buf.drain(..head_end).collect();
    let head_str = String::from_utf8_lossy(&head_bytes).into_owned();

    if head_str
      .to_ascii_lowercase()
      .contains("expect: 100-continue")
      && (sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() || sock.flush().is_err())
    {
      return None;
    }

    let is_chunked = head_str.lines().skip(1).any(|line| {
      line.split_once(':').is_some_and(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
      })
    });

    let mut raw = head_bytes;
    if is_chunked {
      let mut cursor = 0usize;
      loop {
        let line_end = loop {
          if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
            break cursor + pos;
          }
          match sock.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
          }
        };
        let size_str = std::str::from_utf8(&buf[cursor..line_end]).ok()?.trim();
        let size_hex = size_str.split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        cursor = line_end + 2;
        if size == 0 {
          loop {
            let tr_end = loop {
              if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + pos;
              }
              match sock.read(&mut tmp) {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            };
            if tr_end == cursor {
              cursor += 2;
              break;
            }
            cursor = tr_end + 2;
          }
          break;
        }
        while buf.len() < cursor + size + 2 {
          match sock.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
          }
        }
        cursor += size + 2;
      }
      raw.extend(buf.drain(..cursor));
      return Some(raw);
    }

    let content_len: usize = head_str
      .lines()
      .skip(1)
      .find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case("content-length")
          .then(|| v.trim().parse().ok())
          .flatten()
      })
      .unwrap_or(0);
    while buf.len() < content_len {
      match sock.read(&mut tmp) {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    }
    raw.extend(buf.drain(..content_len));
    Some(raw)
  }

  impl BlockingProtocol for ScriptBlockingWire {
    type Exclusive = H1Connection<BlockingHome<Self>>;

    fn connect(&self, to: &Origin, _until: Option<Instant>) -> Result<Self::Exclusive, Error> {
      self.dials.fetch_add(1, Ordering::SeqCst);
      self.dialed.lock().unwrap().push(to.clone());
      let Some(steps) = self
        .routes
        .lock()
        .unwrap()
        .get_mut(to)
        .and_then(VecDeque::pop_front)
      else {
        return Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
      };

      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let client = TcpStream::connect(addr).unwrap();
      let (mut server, _) = listener.accept().unwrap();
      client.set_nodelay(true).unwrap();
      server.set_nodelay(true).unwrap();
      server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

      let origin = to.clone();
      let recorded = Arc::clone(&self.recorded);
      let handle = thread::spawn(move || {
        let mut buf = Vec::new();
        for step in steps {
          match step {
            Step::DropOnRead => {
              let mut one = [0u8; 64];
              let _ = server.read(&mut one);
              return;
            }
            Step::Answer { delay, bytes } => {
              let Some(raw) = read_http_request(&mut server, &mut buf) else {
                return;
              };
              recorded.lock().unwrap().push((origin.clone(), raw));
              if !delay.is_zero() {
                thread::sleep(delay);
              }
              if server.write_all(&bytes).is_err() || server.flush().is_err() {
                return;
              }
            }
          }
        }
        // Keep the socket open until the client drops/closes it so pooled reuse sees no early EOF.
        let mut drain = [0u8; 64];
        while matches!(server.read(&mut drain), Ok(n) if n > 0) {}
      });
      self.threads.lock().unwrap().push(handle);

      Ok(H1Connection::new(
        NetStream::plain(client, ConnectInfo::new(None)),
        &self.h1_opts,
      ))
    }
  }

  impl BlockingWire for ScriptBlockingWire {
    fn exchange(
      lease: BlockingLease<Self>,
      request: Request<SendBody>,
      total: Option<Instant>,
    ) -> SendOutcome {
      lease.connection.send_request(lease.home, request, total)
    }
  }

  fn make_core(
    wire: ScriptBlockingWire,
    options: ClientOptions,
  ) -> BlockingClientCore<ScriptBlockingWire> {
    let split = options.validate_and_split().unwrap();
    let pool = BlockingPool::new(wire, split.pool, &split.timeouts);
    BlockingClientCore::new(pool, split.config)
  }

  fn join_all(handles: &ThreadList) {
    let list: Vec<_> = handles.lock().unwrap().drain(..).collect();
    for handle in list {
      handle.join().unwrap();
    }
  }

  fn plain_options() -> ClientOptions {
    #[cfg(feature = "decompress")]
    {
      ClientOptions::new().with_decompress(false)
    }
    #[cfg(not(feature = "decompress"))]
    {
      ClientOptions::new()
    }
  }

  fn ok_reply(body: &str) -> Vec<u8> {
    format!(
      "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
      body.len()
    )
    .into_bytes()
  }

  fn redir_reply(status: u16, location: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = format!(
      "HTTP/1.1 {status} Redirect\r\ncontent-length: {}\r\nlocation: ",
      body.len()
    )
    .into_bytes();
    out.extend_from_slice(location);
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
  }

  fn ans(bytes: Vec<u8>) -> Step {
    Step::Answer {
      delay: Duration::ZERO,
      bytes,
    }
  }

  fn secret_options() -> ClientOptions {
    let mut defaults = Fields::new();
    defaults
      .append("x-default-secret", "def-secret-999")
      .unwrap();
    defaults.mark_sensitive("x-default-secret").unwrap();
    defaults.append("x-default-public", "def-pub-111").unwrap();
    plain_options()
      .with_redirects(10)
      .with_default_fields(defaults)
  }

  fn req_with_secrets(uri: &str) -> Request {
    let mut req = Request::get(uri)
      .unwrap()
      .with_field("authorization", "Bearer auth-secret-111")
      .unwrap()
      .with_field("cookie", "sid=cookie-secret-222")
      .unwrap()
      .with_field("proxy-authorization", "Basic cHJveHktc2VjcmV0LTMzMw==")
      .unwrap()
      .with_field("x-api-key", "api-secret-444")
      .unwrap()
      .with_field("x-trace", "trace-public-555")
      .unwrap();
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-api-key")
      .unwrap();
    req
  }

  fn assert_secrets_present(raw: &[u8], label: &str) {
    let lower = String::from_utf8_lossy(raw).to_ascii_lowercase();
    for needle in [
      "authorization: bearer auth-secret-111\r\n",
      "cookie: sid=cookie-secret-222\r\n",
      "proxy-authorization: basic chjvehktc2vjcmv0ltmzmw==\r\n",
      "x-api-key: api-secret-444\r\n",
      "x-default-secret: def-secret-999\r\n",
      "x-trace: trace-public-555\r\n",
      "x-default-public: def-pub-111\r\n",
    ] {
      assert!(lower.contains(needle), "{label}: missing `{needle}`");
    }
  }

  fn assert_secrets_absent(raw: &[u8], label: &str) {
    let lower = String::from_utf8_lossy(raw).to_ascii_lowercase();
    for forbidden in [
      "authorization",
      "cookie",
      "proxy-authorization",
      "x-api-key",
      "x-default-secret",
      "auth-secret-111",
      "cookie-secret-222",
      "chjvehktc2vjcmv0ltmzmw==",
      "api-secret-444",
      "def-secret-999",
    ] {
      assert!(!lower.contains(forbidden), "{label}: leaked `{forbidden}`");
    }
    assert_eq!(
      lower.matches("x-trace: trace-public-555\r\n").count(),
      1,
      "{label}: x-trace missing/duplicated"
    );
    assert_eq!(
      lower.matches("x-default-public: def-pub-111\r\n").count(),
      1,
      "{label}: x-default-public missing/duplicated"
    );
  }

  struct LocationCase {
    loc: &'static str,
    expected_uri: &'static str,
    target_origin: &'static str,
    expected_host: &'static str,
    expected_target: &'static str,
  }

  // 1. Full `where_a_location_leads` table + invalid rows + two-hop resolution.
  let base_url = "http://a/b/c/d;p?q";
  let valid_cases = [
    LocationCase {
      loc: "g",
      expected_uri: "http://a/b/c/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g",
    },
    LocationCase {
      loc: "./g",
      expected_uri: "http://a/b/c/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g",
    },
    LocationCase {
      loc: "g/",
      expected_uri: "http://a/b/c/g/",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g/",
    },
    LocationCase {
      loc: "/g",
      expected_uri: "http://a/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/g",
    },
    LocationCase {
      loc: "//g",
      expected_uri: "http://g/",
      target_origin: "http://g",
      expected_host: "g",
      expected_target: "/",
    },
    LocationCase {
      loc: "?y",
      expected_uri: "http://a/b/c/d;p?y",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/d;p?y",
    },
    LocationCase {
      loc: "g?y",
      expected_uri: "http://a/b/c/g?y",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g?y",
    },
    LocationCase {
      loc: "g?y#s",
      expected_uri: "http://a/b/c/g?y",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g?y",
    },
    LocationCase {
      loc: "",
      expected_uri: "http://a/b/c/d;p?q",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/d;p?q",
    },
    LocationCase {
      loc: "../g",
      expected_uri: "http://a/b/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/g",
    },
    LocationCase {
      loc: "../../../g",
      expected_uri: "http://a/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/g",
    },
    LocationCase {
      loc: "https://b:8443/x%2Fy",
      expected_uri: "https://b:8443/x%2Fy",
      target_origin: "https://b:8443",
      expected_host: "b:8443",
      expected_target: "/x%2Fy",
    },
  ];

  for case in &valid_cases {
    let LocationCase {
      loc,
      expected_uri,
      target_origin,
      expected_host,
      expected_target,
    } = *case;
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    if target_origin == "http://a" {
      wire.add_conn(
        "http://a",
        vec![
          ans(redir_reply(302, loc.as_bytes(), b"")),
          ans(ok_reply("ok")),
        ],
      );
    } else {
      wire.add_conn("http://a", vec![ans(redir_reply(302, loc.as_bytes(), b""))]);
      wire.add_conn(target_origin, vec![ans(ok_reply("ok"))]);
    }
    let core = make_core(wire, opts);
    let resp = core.send_request(Request::get(base_url).unwrap()).unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "blocking location `{loc}`");
    assert_eq!(resp.redirected_to(), Some(expected_uri), "location `{loc}`");
    assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(recs.len(), 2, "location `{loc}`");
    assert_eq!(recs[1].0, Origin::parse(target_origin).unwrap());
    let expected_wire = format!("GET {expected_target} HTTP/1.1\r\nhost: {expected_host}\r\n\r\n");
    assert_eq!(
      String::from_utf8(recs[1].1.clone()).unwrap(),
      expected_wire,
      "blocking wire mismatch for `{loc}`"
    );
  }

  let invalid_replies: Vec<(&str, Vec<u8>)> = vec![
    ("ftp", redir_reply(302, b"ftp://a/x", b"keep")),
    (
      "javascript",
      redir_reply(302, b"javascript:alert(1)", b"keep"),
    ),
    ("userinfo", redir_reply(302, b"http://u:p@a/x", b"keep")),
    ("high-raw", redir_reply(302, b"/caf\x80", b"keep")),
    ("high-utf8", redir_reply(302, b"/caf\xc3\xa9", b"keep")),
    (
      "two-locs",
      b"HTTP/1.1 302 Found\r\nlocation: /1\r\nlocation: /2\r\ncontent-length: 4\r\n\r\nkeep"
        .to_vec(),
    ),
    (
      "no-loc",
      b"HTTP/1.1 302 Found\r\ncontent-length: 4\r\n\r\nkeep".to_vec(),
    ),
  ];
  for (label, reply) in invalid_replies {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    let dials = wire.dials();
    wire.add_conn("http://a", vec![ans(reply)]);
    let core = make_core(wire, opts);
    let resp = core.send_request(Request::get(base_url).unwrap()).unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND, "{label}");
    assert_eq!(resp.redirected_to(), None, "{label}");
    assert_eq!(resp.into_body().collect(64).unwrap(), b"keep", "{label}");
    assert_eq!(dials.load(Ordering::SeqCst), 1, "{label}");
    drop(core);
    join_all(&handles);
  }

  // Two-hop relative resolution.
  {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![
        ans(redir_reply(302, b"/x/y/z", b"")),
        ans(redir_reply(302, b"w", b"")),
        ans(ok_reply("two")),
      ],
    );
    let core = make_core(wire, opts);
    let resp = core.send_request(Request::get(base_url).unwrap()).unwrap();
    assert_eq!(resp.redirected_to(), Some("http://a/x/y/w"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"two");
    drop(core);
    join_all(&handles);
  }

  // 2. `no_secret_reaches_another_origin`: host, port-only, and scheme-only changes.
  for &(label, origin_a, origin_b) in &[
    ("host", "http://a:8080", "http://b:8080"),
    ("port", "http://a:8080", "http://a:8081"),
  ] {
    let opts = secret_options();
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    let loc_b = format!("{origin_b}/h3");
    let loc_a = format!("{origin_a}/h4");
    wire.add_conn(
      origin_a,
      vec![
        ans(redir_reply(302, b"/h2", b"")),
        ans(redir_reply(302, loc_b.as_bytes(), b"")),
        ans(ok_reply("done")),
      ],
    );
    wire.add_conn(origin_b, vec![ans(redir_reply(302, loc_a.as_bytes(), b""))]);
    let core = make_core(wire, opts);
    let resp = core
      .send_request(req_with_secrets(&format!("{origin_a}/h1")))
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "blocking {label}");
    assert_eq!(resp.redirected_to(), Some(loc_a.as_str()));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"done");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(recs.len(), 4);
    assert_secrets_present(&recs[0].1, &format!("blocking {label} A#1"));
    assert_secrets_present(&recs[1].1, &format!("blocking {label} A#2"));
    assert_secrets_absent(&recs[2].1, &format!("blocking {label} B"));
    assert_secrets_absent(&recs[3].1, &format!("blocking {label} A#3"));
  }

  // Scheme-only origin change (http://a:8080 -> https://a:8080).
  {
    let opts = secret_options();
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    wire.add_conn(
      "http://a:8080",
      vec![
        ans(redir_reply(302, b"/h2", b"")),
        ans(redir_reply(302, b"https://a:8080/h3", b"")),
      ],
    );
    wire.add_conn("https://a:8080", vec![ans(ok_reply("tls-ok"))]);
    let core = make_core(wire, opts);
    let resp = core
      .send_request(req_with_secrets("http://a:8080/h1"))
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("https://a:8080/h3"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"tls-ok");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(recs.len(), 3);
    assert_secrets_present(&recs[0].1, "blocking scheme A#1");
    assert_secrets_present(&recs[1].1, "blocking scheme A#2");
    assert_secrets_absent(&recs[2].1, "blocking scheme B");
  }

  // 3. `a_body_goes_again_or_not`: 307/308 known vs Reader stream, 303 with both, POST at 301.
  for status in [307u16, 308u16] {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![
        ans(redir_reply(status, b"/next", b"")),
        ans(ok_reply("known-ok")),
      ],
    );
    let core = make_core(wire, opts);
    let req = Request::post("http://a/start")
      .unwrap()
      .with_field("content-type", "text/plain")
      .unwrap()
      .with_body("payload");
    let resp = core.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"known-ok");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(
      String::from_utf8(recs[1].1.clone()).unwrap(),
      "POST /next HTTP/1.1\r\nhost: a\r\ncontent-length: 7\r\ncontent-type: text/plain\r\n\r\npayload"
    );
  }

  for status in [307u16, 308u16] {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    let dials = wire.dials();
    wire.add_conn(
      "http://a",
      vec![ans(redir_reply(status, b"/next", b"reader-stop"))],
    );
    let core = make_core(wire, opts);
    let reader = Box::new(Cursor::new(b"streamed".to_vec()));
    let req = Request::post("http://a/start")
      .unwrap()
      .map_body(|_| SendBody::Reader(reader, BodyLength::Exact(8)));
    let resp = core.send_request(req).unwrap();
    assert_eq!(resp.status().code(), status);
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"reader-stop");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    drop(core);
    join_all(&handles);
  }

  // 303 with known body (+ expect-continue) and with Reader stream, and POST at 301.
  for (status, use_reader) in [(303u16, false), (303u16, true), (301u16, false)] {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![ans(redir_reply(status, b"/get", b"")), ans(ok_reply("got"))],
    );
    let core = make_core(wire, opts);
    let resp = if use_reader {
      let reader = Box::new(Cursor::new(b"streamed".to_vec()));
      let req = Request::post("http://a/start")
        .unwrap()
        .with_field("content-type", "text/plain")
        .unwrap()
        .map_body(|_| SendBody::Reader(reader, BodyLength::Exact(8)));
      core.send_request(req).unwrap()
    } else {
      let req = Request::post("http://a/start")
        .unwrap()
        .with_field("content-type", "text/plain")
        .unwrap()
        .with_expect_continue(true)
        .with_body("payload");
      core.send_request(req).unwrap()
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/get"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"got");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(
      String::from_utf8(recs[1].1.clone()).unwrap(),
      "GET /get HTTP/1.1\r\nhost: a\r\n\r\n"
    );
  }

  // 4. `never_from_https_to_http`.
  {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    let dialed = wire.dialed();
    wire.add_conn(
      "https://a",
      vec![ans(redir_reply(302, b"http://a/plain", b"stay"))],
    );
    let core = make_core(wire, opts);
    let resp = core
      .send_request(Request::get("https://a/start").unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"stay");
    assert_eq!(
      *dialed.lock().unwrap(),
      vec![Origin::parse("https://a").unwrap()]
    );
    drop(core);
    join_all(&handles);
  }

  // 5. `a_loop_ends` (most = 1 -> 2 requests, most = 10 -> 11 requests).
  for most in [1u32, 10u32] {
    let expected = (most as usize) + 1;
    let opts = plain_options().with_redirects(most);
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    let steps: Vec<Step> = (0..expected)
      .map(|_| ans(redir_reply(302, b"/loop", b"loop")))
      .collect();
    wire.add_conn("http://a", steps);
    let core = make_core(wire, opts);
    let err = core
      .send_request(Request::get("http://a/loop").unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TooManyRedirects);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_eq!(
      err.head().map(crate::ResponseHead::status),
      Some(StatusCode::FOUND)
    );
    drop(core);
    join_all(&handles);
    assert_eq!(recorded.lock().unwrap().len(), expected);
  }

  // 6. `nothing_happens_by_itself`.
  {
    let opts = ClientOptions::new();
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    wire.add_conn("http://a", vec![ans(redir_reply(302, b"/next", b"raw"))]);
    let core = make_core(wire, opts);
    let resp = core
      .send_request(Request::get("http://a/start").unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"raw");
    drop(core);
    join_all(&handles);
    assert_eq!(recorded.lock().unwrap().len(), 1);
  }

  // 7. `the_connection_is_used_again`: 200-byte 302 body drained and reused on 1 connection.
  {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let dials = wire.dials();
    let handles = wire.handles();
    let body_200 = [b'r'; 200];
    wire.add_conn(
      "http://a",
      vec![
        ans(redir_reply(302, b"/final", &body_200)),
        ans(ok_reply("reused")),
      ],
    );
    let core = make_core(wire, opts);
    let resp = core
      .send_request(Request::get("http://a/start").unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/final"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"reused");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    drop(core);
    join_all(&handles);
  }

  // 8. `each_hop_has_its_retry`: stale idle connection on hop 2 retried cleanly.
  {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let dials = wire.dials();
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![ans(redir_reply(303, b"http://b/final", b""))],
    );
    wire.add_conn("http://b", vec![ans(ok_reply("wb")), Step::DropOnRead]);
    wire.add_conn("http://b", vec![ans(ok_reply("retried-hop2"))]);
    let core = make_core(wire, opts);
    let wb = core
      .send_request(Request::get("http://b/warm").unwrap())
      .unwrap();
    assert_eq!(wb.into_body().collect(64).unwrap(), b"wb");

    let resp = core
      .send_request(Request::post("http://a/start").unwrap().with_body("x"))
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://b/final"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"retried-hop2");
    assert_eq!(dials.load(Ordering::SeqCst), 3);
    drop(core);
    join_all(&handles);
  }

  // 9. `total_covers_the_chain`: 3rd server pushes elapsed time past total.
  {
    let total_limit = Duration::from_millis(300);
    let opts = plain_options().with_redirects(5).with_timeouts(
      Timeouts::client()
        .with_response_head(Some(Duration::from_secs(5)))
        .with_total(Some(total_limit)),
    );
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn(
      "http://s1",
      vec![Step::Answer {
        delay: Duration::from_millis(80),
        bytes: redir_reply(302, b"http://s2/2", b""),
      }],
    );
    wire.add_conn(
      "http://s2",
      vec![Step::Answer {
        delay: Duration::from_millis(80),
        bytes: redir_reply(302, b"http://s3/3", b""),
      }],
    );
    wire.add_conn(
      "http://s3",
      vec![Step::Answer {
        delay: Duration::from_millis(600),
        bytes: ok_reply("late"),
      }],
    );
    let core = make_core(wire, opts);
    let err = core
      .send_request(Request::get("http://s1/1").unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    drop(core);
    join_all(&handles);
  }

  // 10. `redirected_to_says_where`: 0, 1, and 3 hops.
  {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn("http://a", vec![ans(ok_reply("zero"))]);
    let core = make_core(wire, opts);
    let resp = core
      .send_request(Request::get("http://a/0").unwrap())
      .unwrap();
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"zero");
    drop(core);
    join_all(&handles);
  }
  {
    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![
        ans(redir_reply(302, b"/h2", b"")),
        ans(redir_reply(302, b"http://b:8080/h3", b"")),
      ],
    );
    wire.add_conn(
      "http://b:8080",
      vec![
        ans(redir_reply(302, b"/h4?k=v#frag", b"")),
        ans(ok_reply("three")),
      ],
    );
    let core = make_core(wire, opts);
    let resp = core
      .send_request(Request::get("http://a/h1").unwrap())
      .unwrap();
    assert_eq!(resp.redirected_to(), Some("http://b:8080/h4?k=v"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"three");
    drop(core);
    join_all(&handles);
  }

  // 11. Failure after a GET-rewriting redirect reports RetryClass::Unknown, while 307 keeps
  //     RetryClass::Unprocessed, and a failed retry preserves a worse attempt-0 class.
  {
    let opts = plain_options().with_redirects(1);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![ans(redir_reply(303, b"http://b/done", b""))],
    );
    let core = make_core(wire, opts);
    let err = core
      .send_request(Request::post("http://a/order").unwrap().with_body("buy"))
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    drop(core);
    join_all(&handles);
  }
  {
    let opts = plain_options().with_redirects(1);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn(
      "http://a",
      vec![ans(redir_reply(307, b"http://b/order", b""))],
    );
    let core = make_core(wire, opts);
    let err = core
      .send_request(Request::post("http://a/order").unwrap().with_body("buy"))
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    drop(core);
    join_all(&handles);
  }
  {
    let opts = plain_options().with_redirects(1);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn("http://a", vec![ans(ok_reply("w")), Step::DropOnRead]);
    let core = make_core(wire, opts);
    let wb = core
      .send_request(Request::get("http://a/warm").unwrap())
      .unwrap();
    assert_eq!(wb.into_body().collect(64).unwrap(), b"w");

    let err = core
      .send_request(
        Request::post("http://a/item")
          .unwrap()
          .with_idempotent(true)
          .with_body("buy"),
      )
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::IdleClosed);
    drop(core);
    join_all(&handles);
  }

  // 12. Hop 0 retries after IdleClosed and receives 307 to unreachable origin B: final Connect
  //     error preserves RetryClass::IdleClosed across the method-preserving redirect.
  {
    let opts = plain_options().with_redirects(2);
    let wire = ScriptBlockingWire::new(&opts);
    let handles = wire.handles();
    wire.add_conn("http://a", vec![ans(ok_reply("w")), Step::DropOnRead]);
    wire.add_conn(
      "http://a",
      vec![ans(redir_reply(307, b"http://b/next", b""))],
    );
    let core = make_core(wire, opts);
    let wb = core
      .send_request(Request::get("http://a/warm").unwrap())
      .unwrap();
    assert_eq!(wb.into_body().collect(64).unwrap(), b"w");

    let err = core
      .send_request(
        Request::post("http://a/item")
          .unwrap()
          .with_idempotent(true)
          .with_body("buy"),
      )
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::IdleClosed);
    drop(core);
    join_all(&handles);
  }

  // 13. Cross-origin 307 strips sensitive trailers while preserving non-sensitive trailers, and
  //     drops trailers to `None` when all trailers were stripped.
  {
    use crate::{Body, Bytes};

    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    wire.add_conn(
      "http://a:8080",
      vec![
        ans(redir_reply(307, b"http://b:8080/hop2", b"")),
        ans(ok_reply("done")),
      ],
    );
    wire.add_conn(
      "http://b:8080",
      vec![ans(redir_reply(307, b"http://a:8080/hop3", b""))],
    );

    let mut trailers = Fields::new();
    trailers
      .append("authorization", "Bearer tr-auth-111")
      .unwrap();
    trailers.append("cookie", "sid=tr-cookie-222").unwrap();
    trailers.append("x-sig", "tr-sig-444").unwrap();
    trailers.mark_sensitive("x-sig").unwrap();
    trailers.append("x-pub", "tr-pub-555").unwrap();

    let body = Body::full_with_trailers(Bytes::from(b"payload".to_vec()), trailers);
    let req = Request::post("http://a:8080/hop1").unwrap().with_body(body);

    let core = make_core(wire, opts);
    let resp = core.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a:8080/hop3"));
    assert_eq!(resp.into_body().collect(64).unwrap(), b"done");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(recs.len(), 3);
    let a1 = String::from_utf8_lossy(&recs[0].1).to_ascii_lowercase();
    assert!(a1.contains("authorization: bearer tr-auth-111\r\n"));
    assert!(a1.contains("cookie: sid=tr-cookie-222\r\n"));
    assert!(a1.contains("x-sig: tr-sig-444\r\n"));
    assert!(a1.contains("x-pub: tr-pub-555\r\n"));

    for (label, idx) in [("B", 1usize), ("A#2", 2usize)] {
      let text = String::from_utf8_lossy(&recs[idx].1).to_ascii_lowercase();
      for forbidden in [
        "authorization",
        "cookie",
        "x-sig",
        "tr-auth-111",
        "tr-cookie-222",
        "tr-sig-444",
      ] {
        assert!(
          !text.contains(forbidden),
          "blocking {label} leaked {forbidden}"
        );
      }
      assert!(text.contains("x-pub: tr-pub-555\r\n"));
    }
  }
  {
    use crate::{Body, Bytes};

    let opts = plain_options().with_redirects(5);
    let wire = ScriptBlockingWire::new(&opts);
    let recorded = wire.recorded();
    let handles = wire.handles();
    wire.add_conn(
      "http://a:8080",
      vec![ans(redir_reply(307, b"http://b:8080/clean", b""))],
    );
    wire.add_conn("http://b:8080", vec![ans(ok_reply("ok"))]);

    let mut trailers = Fields::new();
    trailers.append("x-only-secret", "secret-only-999").unwrap();
    trailers.mark_sensitive("x-only-secret").unwrap();
    let body = Body::full_with_trailers(Bytes::from(b"data".to_vec()), trailers);
    let req = Request::post("http://a:8080/start")
      .unwrap()
      .with_body(body);

    let core = make_core(wire, opts);
    let resp = core.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");
    drop(core);
    join_all(&handles);

    let recs = recorded.lock().unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(
      String::from_utf8(recs[1].1.clone()).unwrap(),
      "POST /clean HTTP/1.1\r\nhost: b:8080\r\ncontent-length: 4\r\n\r\ndata"
    );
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

  let split = ClientOptions::new().validate_and_split().unwrap();
  let proto = OneConnThenRefuse {
    addr,
    dials: AtomicUsize::new(0),
    h1_opts: H1ClientOptions::new()
      .with_limits(split.limits)
      .with_timeouts(split.timeouts),
  };
  let pool = BlockingPool::new(proto, split.pool, &split.timeouts);
  let core = BlockingClientCore::new(pool, split.config);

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

#[test]
fn empty_post_with_expect_continue_does_not_retry_417() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 2048];
    loop {
      match sock.read(&mut buf) {
        Ok(0) | Err(_) => break,
        Ok(n) => {
          hits_srv.fetch_add(1, Ordering::SeqCst);
          let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
          assert!(
            !head.contains("expect:"),
            "empty blocking POST must not send expect header: {head:?}"
          );
          let _ =
            sock.write_all(b"HTTP/1.1 417 Expectation Failed\r\ncontent-length: 5\r\n\r\nno-go");
          let _ = sock.flush();
        }
      }
    }
  });

  let client = Client::new(ClientOptions::new()).unwrap();
  let req = Request::post(&format!("http://{addr}/empty-417"))
    .unwrap()
    .with_expect_continue(true);
  let resp = client.send_request(req).unwrap();
  assert_eq!(resp.status(), StatusCode::EXPECTATION_FAILED);
  assert_eq!(resp.into_body().collect(64).unwrap(), b"no-go");
  drop(client);
  srv.join().unwrap();
  assert_eq!(
    hits.load(Ordering::SeqCst),
    1,
    "empty POST receiving 417 must hit the server only once"
  );
}
