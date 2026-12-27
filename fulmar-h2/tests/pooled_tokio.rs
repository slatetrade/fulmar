#![cfg(feature = "tokio")]

//! Integration tests for `fulmar_h2::H2` with `fulmar_net::ClientPool` over `http-sim`,
//! loopback sockets (`hyper`), and `examples/pooled.rs` on `tokio`.

#[allow(dead_code)]
#[path = "../examples/pooled.rs"]
mod pooled;
mod pooled_common;

use fulmar_h2::{ClientConnection, H2, Never, Options, tcp_options};
use fulmar_net::{
  ClientPool, ConnectInfo, DialOptions, Dialer, Established, Lease, NetStream, Protocol,
};
use fulmar_proto::{
  Error, ErrorKind, Origin, Request, RetryClass, StatusCode, Timeouts, Version,
  pool::{PoolLimits, Shared, Want},
};
use futures_util::future::join_all;
use h2_proto::{H2Error, Limits as CoreLimits, StreamId};
use http_sim::{
  End, Plan,
  h2::{H2Server, PeerEvent, ScriptControl},
  link,
};
use std::{
  collections::{HashSet, VecDeque},
  future::{Future, poll_fn},
  io::{Read, Write},
  net::TcpListener as StdTcpListener,
  pin::Pin,
  sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  thread,
  time::Duration,
};

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use fulmar_net::{Resolve, TlsClient, TlsServer};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use fulmar_tls::rustls::server::Tls13Tickets;
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use futures_util::AsyncReadExt;
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use std::{io, net::SocketAddr};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use tokio_util::compat::TokioAsyncReadCompatExt;

type TokioNet = agnostic_net::tokio::Net;
type TokioRuntime = <TokioNet as agnostic_net::Net>::Runtime;
type TokioTcp = agnostic_net::tokio::TcpStream;

// =========================================================================
// Test Protocol over `http-sim` using real `H2::adopt`
// =========================================================================

enum DialAction {
  Adopt { end: End, delay: Duration },
  Fail { delay: Duration, err: Error },
}

#[derive(Clone)]
struct SimProtocol {
  h2: H2<TokioNet>,
  actions: Arc<Mutex<VecDeque<DialAction>>>,
  dial_count: Arc<AtomicUsize>,
}

impl SimProtocol {
  fn new(options: Options, actions: Vec<DialAction>) -> (Self, Arc<AtomicUsize>) {
    let dialer =
      Dialer::<TokioNet>::new(DialOptions::new().with_tcp(tcp_options())).expect("Dialer");
    let h2 = H2::new(dialer, options).expect("H2::new");
    let dial_count = Arc::new(AtomicUsize::new(0));
    (
      Self {
        h2,
        actions: Arc::new(Mutex::new(actions.into())),
        dial_count: Arc::clone(&dial_count),
      },
      dial_count,
    )
  }
}

impl Protocol for SimProtocol {
  type Exclusive = Never;
  type Shared = ClientConnection;

  fn connect(
    &self,
    _to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    if at_most < Version::H2 {
      return Box::pin(std::future::ready(Err(Error::new(
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
      ))));
    }
    self.dial_count.fetch_add(1, Ordering::SeqCst);
    let action = self
      .actions
      .lock()
      .unwrap()
      .pop_front()
      .expect("SimProtocol ran out of scripted dial actions");
    let h2 = self.h2.clone();
    Box::pin(async move {
      match action {
        DialAction::Adopt { end, delay } => {
          if !delay.is_zero() {
            tokio::time::sleep(delay).await;
          }
          let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
          Ok(Established::Shared(h2.adopt(stream)))
        }
        DialAction::Fail { delay, err } => {
          if !delay.is_zero() {
            tokio::time::sleep(delay).await;
          }
          Err(err)
        }
      }
    })
  }
}

/// Lightweight std-only async latch (avoids needing `tokio/sync`).
#[derive(Clone, Default)]
struct Signal(Arc<Mutex<(bool, Vec<Waker>)>>);

impl Signal {
  fn set(&self) {
    let wakers = {
      let mut guard = self.0.lock().unwrap();
      guard.0 = true;
      std::mem::take(&mut guard.1)
    };
    for w in wakers {
      w.wake();
    }
  }

  fn is_set(&self) -> bool {
    self.0.lock().unwrap().0
  }

  async fn wait(&self) {
    let this = self.clone();
    poll_fn(move |cx| {
      let mut guard = this.0.lock().unwrap();
      if guard.0 {
        Poll::Ready(())
      } else {
        guard.1.push(cx.waker().clone());
        Poll::Pending
      }
    })
    .await;
  }
}

fn take_shared<P: Protocol<Exclusive = Never, Shared = ClientConnection>>(
  lease: Lease<P>,
) -> (ClientConnection, bool) {
  match lease {
    Lease::Shared { connection, reused } => (connection, reused),
    Lease::Exclusive { connection, .. } => match connection {},
  }
}

/// Minimal `std::sync::Condvar` executor for plain `std::thread`s waiting on a future without
/// touching any async runtime.
fn block_on_std<F: Future>(fut: F) -> F::Output {
  struct ThreadWake {
    ready: Mutex<bool>,
    cv: Condvar,
  }
  impl Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
      self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
      let mut guard = self.ready.lock().unwrap();
      *guard = true;
      self.cv.notify_one();
    }
  }
  let state = Arc::new(ThreadWake {
    ready: Mutex::new(false),
    cv: Condvar::new(),
  });
  let waker = Waker::from(Arc::clone(&state));
  let mut cx = Context::from_waker(&waker);
  let mut fut = std::pin::pin!(fut);
  loop {
    match fut.as_mut().poll(&mut cx) {
      Poll::Ready(out) => return out,
      Poll::Pending => {
        let mut guard = state.ready.lock().unwrap();
        while !*guard {
          guard = state.cv.wait(guard).unwrap();
        }
        *guard = false;
      }
    }
  }
}

// =========================================================================
// Unit checks for `H2::new`, `tcp_options`, and `only_exclusive`
// =========================================================================

#[test]
fn tcp_options_and_h2_validation() {
  let tcp = tcp_options();
  assert!(tcp.nodelay());
  assert_eq!(tcp.notsent_lowat(), Some(131_072));

  let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_tcp(tcp)).unwrap();
  assert!(
    H2::new(
      dialer.clone(),
      Options::client().with_max_concurrent_streams(0)
    )
    .is_err()
  );

  let h2 = H2::new(dialer, Options::client()).unwrap();
  let http_origin = Origin::parse("http://127.0.0.1:8080").unwrap();
  let https_origin = Origin::parse("https://127.0.0.1:8443").unwrap();
  assert!(!h2.only_exclusive(&http_origin));
  assert!(!h2.only_exclusive(&https_origin));
}

// =========================================================================
// 1. ClientPool over `http-sim` (7 tests on tokio's paused clock)
// =========================================================================

#[tokio::test(start_paused = true)]
async fn two_hundred_requests_and_a_hundred_streams() {
  let (c_end, s_end) = link(101, Plan::new().with_buffer(256 * 1024));
  let (proto, dial_count) = SimProtocol::new(
    Options::client(),
    vec![DialAction::Adopt {
      end: c_end,
      delay: Duration::ZERO,
    }],
  );
  let pool =
    ClientPool::<TokioRuntime, SimProtocol>::new(proto, PoolLimits::default(), &Timeouts::client());

  let server_task = tokio::spawn(async move {
    let limits = CoreLimits::for_server().with_max_concurrent_streams(100);
    let mut server = H2Server::with_limits(s_end, limits);
    let mut held: VecDeque<(StreamId, Vec<u8>)> = VecDeque::new();
    let mut received = 0usize;
    let mut peak_open = 0usize;
    let mut saw_101st_while_99_open = false;
    let mut waiting_for_101st = false;

    loop {
      let events = server.next_events().await;
      if events.is_empty() {
        break;
      }
      let mut eof = false;
      for ev in events {
        match ev {
          PeerEvent::StreamEnded(sid) => {
            received += 1;
            let path = server
              .stream(sid)
              .and_then(|s| s.path())
              .unwrap_or("")
              .as_bytes()
              .to_vec();
            held.push_back((sid, path));
            peak_open = peak_open.max(held.len());

            if waiting_for_101st && received == 101 {
              // The 101st stream arrived while 99 of the first 100 are still open!
              assert_eq!(held.len(), 100);
              saw_101st_while_99_open = true;
              waiting_for_101st = false;
            }
          }
          PeerEvent::Eof => {
            eof = true;
          }
          _ => {}
        }
      }

      if received == 100 && !waiting_for_101st && !saw_101st_while_99_open {
        // Release exactly ONE stream so the 101st must immediately open without waiting for
        // the other 99.
        let (sid, body) = held.pop_front().unwrap();
        server.send_response(sid, 200, &[], body, None).unwrap();
        let _ = server.flush().await;
        waiting_for_101st = true;
      } else if saw_101st_while_99_open {
        // Drain one or more whenever we have 100 open or once all 200 have arrived.
        while let Some((sid, body)) = held.pop_front() {
          server.send_response(sid, 200, &[], body, None).unwrap();
          if received < 200 && held.len() >= 99 {
            break;
          }
        }
        let _ = server.flush().await;
      }

      // Stay open until `drop(pool)` closes the client side so `pool.stats().shared()` remains 1
      // after all 200 requests complete.
      if eof {
        break;
      }
    }

    (received, peak_open, saw_101st_while_99_open)
  });

  let origin = Origin::parse("http://sim.test:80").unwrap();
  let mut futs = Vec::with_capacity(200);
  for idx in 0..200usize {
    let pool = pool.clone();
    let origin = origin.clone();
    futs.push(async move {
      let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.expect("checkout"));
      let path = format!("/r/{idx}");
      let resp = conn
        .send_request(Request::get(&format!("http://sim.test{path}")).unwrap())
        .await
        .expect("all 200 requests must succeed");
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(1024).await.unwrap();
      assert_eq!(body, path.as_bytes());
    });
  }
  join_all(futs).await;

  assert_eq!(dial_count.load(Ordering::SeqCst), 1);
  assert_eq!(pool.stats().shared(), 1);
  drop(pool);

  let (received, peak_open, saw_101st_while_99_open) = server_task.await.unwrap();
  assert_eq!(received, 200);
  assert_eq!(peak_open, 100);
  assert!(
    saw_101st_while_99_open,
    "101st request must open as soon as 1 of the 100 streams ends"
  );
}

#[tokio::test(start_paused = true)]
async fn a_goaway_under_load() {
  let (c1, s1) = link(102, Plan::new().with_buffer(256 * 1024));
  let (c2, s2) = link(103, Plan::new().with_buffer(256 * 1024));
  let (proto, dial_count) = SimProtocol::new(
    Options::client(),
    vec![
      DialAction::Adopt {
        end: c1,
        delay: Duration::ZERO,
      },
      DialAction::Adopt {
        end: c2,
        delay: Duration::ZERO,
      },
    ],
  );
  let pool =
    ClientPool::<TokioRuntime, SimProtocol>::new(proto, PoolLimits::default(), &Timeouts::client());

  // Server 1 accepts streams up to 40, sends GOAWAY(NO_ERROR), answers all streams already
  // accepted up to its last_stream_id, and closes.
  let server1_task = tokio::spawn(async move {
    let limits = CoreLimits::for_server().with_max_concurrent_streams(100);
    let mut server = H2Server::with_limits(s1, limits);
    let mut accepted: Vec<(StreamId, String)> = Vec::new();

    loop {
      let events = server.next_events().await;
      if events.is_empty() {
        break;
      }
      for ev in events {
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = server
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("")
            .to_owned();
          accepted.push((sid, path));
        }
      }
      if accepted.len() >= 40 {
        server.send_goaway(H2Error::NoError, &[]).unwrap();
        for (sid, path) in &accepted {
          server
            .send_response(*sid, 200, &[], path.as_bytes().to_vec(), None)
            .unwrap();
        }
        let _ = server.close().await;
        // Drain remaining client bytes until EOF so dropping `s1` never resets in-flight answers.
        while !server.next_events().await.is_empty() {}
        break;
      }
    }
    accepted
      .into_iter()
      .map(|(_, path)| path)
      .collect::<HashSet<String>>()
  });

  // Server 2 serves every retried request.
  let server2_task = tokio::spawn(async move {
    let limits = CoreLimits::for_server().with_max_concurrent_streams(200);
    let mut server = H2Server::with_limits(s2, limits);
    let mut served = HashSet::new();
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("")
            .to_owned();
          served.insert(path.clone());
          let _ = peer.send_response(sid, 200, &[], path.into_bytes(), None);
        }
        ScriptControl::Continue
      })
      .await;
    served
  });

  let origin = Origin::parse("http://sim.test:80").unwrap();
  let mut futs = Vec::with_capacity(200);
  for idx in 0..200usize {
    let pool = pool.clone();
    let origin = origin.clone();
    futs.push(async move {
      let path = format!("/go/{idx}");
      let req = Request::get(&format!("http://sim.test{path}")).unwrap();
      let (conn, _) = take_shared(
        pool
          .checkout(&origin, Want::new())
          .await
          .expect("checkout 1"),
      );
      match conn.send_request(req).await {
        Ok(resp) => {
          assert_eq!(resp.status(), StatusCode::OK);
          let body = resp.into_body().collect(1024).await.unwrap();
          assert_eq!(body, path.as_bytes());
        }
        Err(send_err) => {
          assert_eq!(
            send_err.error().retry_class(),
            RetryClass::Unprocessed,
            "every GOAWAY-rejected request must be Unprocessed"
          );
          let (_, maybe_req) = send_err.into_parts();
          let retry_req = *maybe_req.expect("Unprocessed failure must return the Request");
          let (conn2, _) = take_shared(
            pool
              .checkout(&origin, Want::new())
              .await
              .expect("checkout 2"),
          );
          let resp = conn2
            .send_request(retry_req)
            .await
            .expect("retried request must succeed on second connection");
          assert_eq!(resp.status(), StatusCode::OK);
          let body = resp.into_body().collect(1024).await.unwrap();
          assert_eq!(body, path.as_bytes());
        }
      }
    });
  }
  join_all(futs).await;

  assert_eq!(dial_count.load(Ordering::SeqCst), 2);
  drop(pool);

  let served1 = server1_task.await.unwrap();
  let served2 = server2_task.await.unwrap();
  assert!(!served1.is_empty());
  assert!(!served2.is_empty());
  assert!(
    served1.is_disjoint(&served2),
    "no request may be served twice across GOAWAY retry"
  );
  assert_eq!(served1.len() + served2.len(), 200);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_dies_while_idle() {
  let (c1, s1) = link(104, Plan::new());
  let (c2, s2) = link(105, Plan::new());
  let (c3, s3) = link(106, Plan::new());
  let (proto, dial_count) = SimProtocol::new(
    Options::client(),
    vec![
      DialAction::Adopt {
        end: c1,
        delay: Duration::ZERO,
      },
      DialAction::Adopt {
        end: c2,
        delay: Duration::ZERO,
      },
      DialAction::Adopt {
        end: c3,
        delay: Duration::ZERO,
      },
    ],
  );
  let pool =
    ClientPool::<TokioRuntime, SimProtocol>::new(proto, PoolLimits::default(), &Timeouts::client());
  let origin = Origin::parse("http://sim.test:80").unwrap();

  // Server 1 answers 1 request, then stays idle until signalled to die.
  let kill_s1 = Signal::default();
  let kill_s1_bg = kill_s1.clone();
  let s1_task = tokio::spawn(async move {
    let mut server = H2Server::new(s1);
    let mut answered = false;
    loop {
      let events = server.next_events().await;
      if events.is_empty() {
        break;
      }
      for ev in events {
        if let PeerEvent::StreamEnded(sid) = ev {
          server
            .send_response(sid, 200, &[], b"one".to_vec(), None)
            .unwrap();
          let _ = server.flush().await;
          answered = true;
        }
      }
      if answered {
        break;
      }
    }
    kill_s1_bg.wait().await;
    drop(server);
  });

  let (conn1, reused1) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
  assert!(!reused1);
  let resp = conn1
    .send_request(Request::get("http://sim.test/1").unwrap())
    .await
    .unwrap();
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"one");
  drop(conn1);
  assert_eq!(pool.stats().shared(), 1);

  // Kill idle connection 1 and let driver + janitor observe the EOF and drop it from the pool.
  kill_s1.set();
  s1_task.await.unwrap();
  for _ in 0..20 {
    if pool.stats().shared() == 0 && pool.stats().draining() == 0 {
      break;
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
  }
  assert_eq!(pool.stats().shared(), 0);
  assert_eq!(pool.stats().draining(), 0);

  // Server 2 answers 1 request, then returns `s2` so the test can drop `s2` in the very same
  // instant a second request is sent on conn 2.
  let s2_task = tokio::spawn(async move {
    let mut server = H2Server::new(s2);
    loop {
      let events = server.next_events().await;
      let mut done = false;
      for ev in events {
        if let PeerEvent::StreamEnded(sid) = ev {
          server
            .send_response(sid, 200, &[], b"two".to_vec(), None)
            .unwrap();
          let _ = server.flush().await;
          done = true;
        }
      }
      if done {
        break;
      }
    }
    server
  });

  // Next checkout must dial connection 2.
  let (conn2, reused2) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
  assert!(!reused2);
  assert_eq!(dial_count.load(Ordering::SeqCst), 2);
  let resp2 = conn2
    .send_request(Request::get("http://sim.test/2").unwrap())
    .await
    .unwrap();
  assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"two");
  let server2 = s2_task.await.unwrap();

  // Drop server 2 and send a request on the same idle connection in the very same instant.
  drop(server2);
  let err = conn2
    .send_request(Request::get("http://sim.test/race").unwrap())
    .await
    .expect_err("request racing with idle close must fail");
  assert!(
    matches!(
      err.error().retry_class(),
      RetryClass::IdleClosed | RetryClass::Unprocessed
    ),
    "expected IdleClosed or Unprocessed, got {:?}",
    err.error().retry_class()
  );
  drop(conn2);

  // Server 3 serves the subsequent checkout cleanly.
  let s3_task = tokio::spawn(async move {
    let mut server = H2Server::new(s3);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let _ = peer.send_response(sid, 200, &[], b"three".to_vec(), None);
        }
        ScriptControl::Continue
      })
      .await;
  });

  for _ in 0..20 {
    if pool.stats().shared() == 0 {
      break;
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
  }
  let (conn3, reused3) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
  assert!(!reused3);
  assert_eq!(dial_count.load(Ordering::SeqCst), 3);
  let resp3 = conn3
    .send_request(Request::get("http://sim.test/3").unwrap())
    .await
    .unwrap();
  assert_eq!(resp3.into_body().collect(64).await.unwrap(), b"three");
  drop(conn3);
  drop(pool);
  s3_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn two_connections() {
  let origin = Origin::parse("http://sim.test:80").unwrap();
  let limits = PoolLimits::default().with_max_shared_per_origin(2);

  // Part A: max_shared_per_origin = 2 -> second connection is dialled when the first is full,
  // and immediately serves the 3rd request while the first is still holding 2 streams.
  {
    let (c1, s1) = link(107, Plan::new());
    let (c2, s2) = link(108, Plan::new());
    let (proto, dial_count) = SimProtocol::new(
      Options::client(),
      vec![
        DialAction::Adopt {
          end: c1,
          delay: Duration::ZERO,
        },
        DialAction::Adopt {
          end: c2,
          delay: Duration::ZERO,
        },
      ],
    );
    let pool = ClientPool::<TokioRuntime, SimProtocol>::new(proto, limits, &Timeouts::client());

    let release_s1 = Signal::default();
    let release_s1_bg = release_s1.clone();
    let s1_held_count = Arc::new(AtomicUsize::new(0));
    let s1_held_bg = Arc::clone(&s1_held_count);
    let s1_task = tokio::spawn(async move {
      let mut server =
        H2Server::with_limits(s1, CoreLimits::for_server().with_max_concurrent_streams(2));
      let mut held = Vec::new();
      let mut warmed = false;
      loop {
        let events = server.next_events().await;
        if events.is_empty() {
          break;
        }
        for ev in events {
          if let PeerEvent::StreamEnded(sid) = ev {
            let path = server
              .stream(sid)
              .and_then(|s| s.path())
              .unwrap_or("")
              .to_owned();
            if !warmed && path == "/warm" {
              warmed = true;
              server
                .send_response(sid, 200, &[], b"warm".to_vec(), None)
                .unwrap();
              let _ = server.flush().await;
            } else {
              held.push((sid, path));
              s1_held_bg.store(held.len(), Ordering::SeqCst);
            }
          }
        }
        if held.len() == 2 {
          release_s1_bg.wait().await;
          for (sid, path) in held.drain(..) {
            server
              .send_response(sid, 200, &[], format!("s1:{path}").into_bytes(), None)
              .unwrap();
          }
          let _ = server.flush().await;
        }
      }
    });

    let s2_served = Arc::new(AtomicUsize::new(0));
    let s2_served_bg = Arc::clone(&s2_served);
    let s2_task = tokio::spawn(async move {
      let mut server =
        H2Server::with_limits(s2, CoreLimits::for_server().with_max_concurrent_streams(2));
      server
        .run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(sid) = ev {
            s2_served_bg.fetch_add(1, Ordering::SeqCst);
            let path = peer
              .stream(sid)
              .and_then(|s| s.path())
              .unwrap_or("")
              .to_owned();
            let _ = peer.send_response(sid, 200, &[], format!("s2:{path}").into_bytes(), None);
          }
          ScriptControl::Continue
        })
        .await;
    });

    // Warmup exchange so conn 1 receives server 1's SETTINGS(max_concurrent_streams = 2).
    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let warm = conn1
      .send_request(Request::get("http://sim.test/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.into_body().collect(64).await.unwrap(), b"warm");

    // Fill both slots on conn 1.
    let c1a = conn1.clone();
    let req1 = tokio::spawn(async move {
      let r = c1a
        .send_request(Request::get("http://sim.test/a").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    let c1b = conn1.clone();
    let req2 = tokio::spawn(async move {
      let r = c1b
        .send_request(Request::get("http://sim.test/b").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    for _ in 0..50 {
      if s1_held_count.load(Ordering::SeqCst) == 2 && conn1.free_streams() == 0 {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert_eq!(conn1.free_streams(), 0);

    // 3rd request must dial conn 2 and finish while conn 1 is still full!
    let (conn2, reused2) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    assert!(!reused2);
    assert_eq!(dial_count.load(Ordering::SeqCst), 2);
    let r3 = conn2
      .send_request(Request::get("http://sim.test/c").unwrap())
      .await
      .unwrap();
    assert_eq!(r3.into_body().collect(64).await.unwrap(), b"s2:/c");
    assert_eq!(s2_served.load(Ordering::SeqCst), 1);
    assert_eq!(pool.stats().shared(), 2);

    release_s1.set();
    assert_eq!(req1.await.unwrap(), b"s1:/a");
    assert_eq!(req2.await.unwrap(), b"s1:/b");

    drop(conn1);
    drop(conn2);
    drop(pool);
    s1_task.await.unwrap();
    s2_task.await.unwrap();
  }

  // Part B: second dial fails -> everyone waiting for it (and the caller that dialled) is
  // routed into the first connection and served cleanly without error!
  {
    let (c1, s1) = link(109, Plan::new());
    let (proto, dial_count) = SimProtocol::new(
      Options::client(),
      vec![
        DialAction::Adopt {
          end: c1,
          delay: Duration::ZERO,
        },
        DialAction::Fail {
          delay: Duration::from_millis(50),
          err: Error::new(ErrorKind::Connect, RetryClass::Unprocessed),
        },
      ],
    );
    let pool = ClientPool::<TokioRuntime, SimProtocol>::new(proto, limits, &Timeouts::client());

    let release_s1 = Signal::default();
    let release_s1_bg = release_s1.clone();
    let s1_held = Arc::new(AtomicUsize::new(0));
    let s1_held_bg = Arc::clone(&s1_held);
    let s1_served = Arc::new(AtomicUsize::new(0));
    let s1_served_bg = Arc::clone(&s1_served);

    let s1_task = tokio::spawn(async move {
      let mut server =
        H2Server::with_limits(s1, CoreLimits::for_server().with_max_concurrent_streams(2));
      let mut held = Vec::new();
      let mut warmed = false;
      loop {
        let events = server.next_events().await;
        if events.is_empty() {
          break;
        }
        for ev in events {
          if let PeerEvent::StreamEnded(sid) = ev {
            let path = server
              .stream(sid)
              .and_then(|s| s.path())
              .unwrap_or("")
              .to_owned();
            if !warmed && path == "/warm" {
              warmed = true;
              server
                .send_response(sid, 200, &[], b"warm".to_vec(), None)
                .unwrap();
              let _ = server.flush().await;
            } else if !release_s1_bg.is_set() {
              held.push((sid, path));
              s1_held_bg.store(held.len(), Ordering::SeqCst);
            } else {
              s1_served_bg.fetch_add(1, Ordering::SeqCst);
              server
                .send_response(sid, 200, &[], path.into_bytes(), None)
                .unwrap();
              let _ = server.flush().await;
            }
          }
        }
        if !held.is_empty() && held.len() == 2 && !release_s1_bg.is_set() {
          release_s1_bg.wait().await;
          for (sid, path) in held.drain(..) {
            s1_served_bg.fetch_add(1, Ordering::SeqCst);
            server
              .send_response(sid, 200, &[], path.into_bytes(), None)
              .unwrap();
          }
          let _ = server.flush().await;
        }
      }
    });

    // Warmup so conn 1 learns max_concurrent_streams = 2.
    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let warm = conn1
      .send_request(Request::get("http://sim.test/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.into_body().collect(64).await.unwrap(), b"warm");

    // Fill conn 1's 2 streams.
    let c1a = conn1.clone();
    let req1 = tokio::spawn(async move {
      let r = c1a
        .send_request(Request::get("http://sim.test/h1").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    let c1b = conn1.clone();
    let req2 = tokio::spawn(async move {
      let r = c1b
        .send_request(Request::get("http://sim.test/h2").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    for _ in 0..50 {
      if s1_held.load(Ordering::SeqCst) == 2 && conn1.free_streams() == 0 {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert_eq!(conn1.free_streams(), 0);

    // 5 concurrent callers trigger dial #2 (which fails after 50 ms) and wait on it.
    let mut extra = Vec::with_capacity(5);
    for idx in 0..5usize {
      let pool = pool.clone();
      let origin = origin.clone();
      extra.push(tokio::spawn(async move {
        let (c, _) = take_shared(
          pool
            .checkout(&origin, Want::new())
            .await
            .expect("failed second dial must fall back to open first connection"),
        );
        let path = format!("/q/{idx}");
        let r = c
          .send_request(Request::get(&format!("http://sim.test{path}")).unwrap())
          .await
          .expect("queued request on first connection must succeed");
        assert_eq!(r.status(), StatusCode::OK);
        let body = r.into_body().collect(64).await.unwrap();
        assert_eq!(body, path.as_bytes());
      }));
    }

    // Let dial #2 start and then fail at 50 ms.
    for _ in 0..10 {
      tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(60)).await;
    for _ in 0..20 {
      tokio::task::yield_now().await;
    }
    assert_eq!(dial_count.load(Ordering::SeqCst), 2);

    // Release server 1: all 2 held + 5 fallback requests complete on conn 1.
    release_s1.set();
    assert_eq!(req1.await.unwrap(), b"/h1");
    assert_eq!(req2.await.unwrap(), b"/h2");
    for h in extra {
      h.await.unwrap();
    }
    assert_eq!(s1_served.load(Ordering::SeqCst), 7);

    drop(conn1);
    drop(pool);
    s1_task.await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn an_old_connection_drains() {
  let (c1, s1) = link(110, Plan::new());
  let (c2, s2) = link(111, Plan::new());
  let (proto, dial_count) = SimProtocol::new(
    Options::client(),
    vec![
      DialAction::Adopt {
        end: c1,
        delay: Duration::ZERO,
      },
      DialAction::Adopt {
        end: c2,
        delay: Duration::ZERO,
      },
    ],
  );
  let pool =
    ClientPool::<TokioRuntime, SimProtocol>::new(proto, PoolLimits::default(), &Timeouts::client());
  let origin = Origin::parse("http://sim.test:80").unwrap();

  let finish_long = Signal::default();
  let finish_long_bg = finish_long.clone();
  let part1 = vec![b'A'; 4096];
  let part2 = vec![b'B'; 8192];
  let p1_srv = part1.clone();
  let p2_srv = part2.clone();

  let s1_task = tokio::spawn(async move {
    let mut server = H2Server::new(s1);
    let mut long_sid = None;
    loop {
      let events = server.next_events().await;
      if events.is_empty() {
        break;
      }
      for ev in events {
        if let PeerEvent::StreamEnded(sid) = ev {
          long_sid = Some(sid);
        }
      }
      if let Some(sid) = long_sid {
        // Send response head + first part, then GOAWAY while long answer stays open.
        server.send_response_head(sid, 200, &[], false).unwrap();
        server.push_data(sid, p1_srv.clone(), false);
        server.send_goaway(H2Error::NoError, &[]).unwrap();
        let _ = server.flush().await;

        finish_long_bg.wait().await;
        server.push_data(sid, p2_srv.clone(), true);
        let _ = server.close().await;
        break;
      }
    }
  });

  let s2_served = Arc::new(AtomicUsize::new(0));
  let s2_served_bg = Arc::clone(&s2_served);
  let s2_task = tokio::spawn(async move {
    let mut server = H2Server::new(s2);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          s2_served_bg.fetch_add(1, Ordering::SeqCst);
          let _ = peer.send_response(sid, 200, &[], b"fresh".to_vec(), None);
        }
        ScriptControl::Continue
      })
      .await;
  });

  // Start the long exchange on conn 1 and read its head + first piece.
  let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
  let long_resp = conn1
    .send_request(Request::get("http://sim.test/long").unwrap())
    .await
    .unwrap();
  assert_eq!(long_resp.status(), StatusCode::OK);
  let mut long_body = long_resp.into_body();
  let mut got = Vec::new();
  while got.len() < part1.len() {
    let chunk = long_body.data().await.expect("first chunk").unwrap();
    got.extend_from_slice(&chunk);
  }
  assert_eq!(got, part1);

  // Wait for GOAWAY to move conn 1 into `draining`.
  for _ in 0..40 {
    if pool.stats().draining() == 1 {
      break;
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
  }
  assert_eq!(pool.stats().draining(), 1);
  assert_eq!(pool.stats().shared(), 0);

  // New requests must dial conn 2 while conn 1 is still draining.
  for i in 0..5usize {
    let (conn2, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let resp = conn2
      .send_request(Request::get(&format!("http://sim.test/new/{i}")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"fresh");
  }
  assert_eq!(dial_count.load(Ordering::SeqCst), 2);
  assert_eq!(s2_served.load(Ordering::SeqCst), 5);
  assert_eq!(pool.stats().draining(), 1);
  assert_eq!(pool.stats().shared(), 1);

  // Finish the long answer on conn 1 and close its socket.
  finish_long.set();
  while let Some(chunk) = long_body.data().await {
    got.extend_from_slice(&chunk.unwrap());
  }
  let mut expected = part1;
  expected.extend_from_slice(&part2);
  assert_eq!(got, expected);

  drop(long_body);
  drop(conn1);
  s1_task.await.unwrap();

  // Wait for conn 1's driver to finish and the janitor to clear `draining` to 0.
  for _ in 0..40 {
    if pool.stats().draining() == 0 {
      break;
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
  }
  assert_eq!(pool.stats().draining(), 0);
  assert_eq!(pool.stats().shared(), 1);

  drop(pool);
  s2_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_last_handle_ends_the_connection() {
  let (c1, s1) = link(112, Plan::new());
  let (proto, _) = SimProtocol::new(
    Options::client(),
    vec![DialAction::Adopt {
      end: c1,
      delay: Duration::ZERO,
    }],
  );
  let pool =
    ClientPool::<TokioRuntime, SimProtocol>::new(proto, PoolLimits::default(), &Timeouts::client());
  let origin = Origin::parse("http://sim.test:80").unwrap();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s1);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let _ = peer.send_response(sid, 200, &[], b"ok".to_vec(), None);
        }
        ScriptControl::Continue
      })
      .await;
    server.into_report()
  });

  let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
  let r1 = conn
    .send_request(Request::get("http://sim.test/1").unwrap())
    .await
    .unwrap();
  assert_eq!(r1.into_body().collect(64).await.unwrap(), b"ok");

  // Dropping the pool leaves the lease handle alive and usable.
  drop(pool);
  let r2 = conn
    .send_request(Request::get("http://sim.test/2").unwrap())
    .await
    .unwrap();
  assert_eq!(r2.into_body().collect(64).await.unwrap(), b"ok");

  // Dropping the last handle must send GOAWAY(NO_ERROR) and end the connection.
  drop(conn);
  let report = server_task.await.unwrap();
  assert!(
    report
      .goaways
      .iter()
      .any(|(_, code)| *code == H2Error::NoError),
    "server must observe client GOAWAY(NO_ERROR), saw {:?}",
    report.goaways
  );
}

#[test]
fn a_runtime_that_goes_away() {
  use h2_proto::{Connection, InboundItem, Server};

  let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind loopback");
  let addr = listener.local_addr().unwrap();
  let received_streams = Arc::new(AtomicUsize::new(0));
  let received_bg = Arc::clone(&received_streams);
  let stop_server = Arc::new(AtomicBool::new(false));
  let stop_bg = Arc::clone(&stop_server);

  // Bare h2-proto server on its own OS thread: completes handshake, counts received requests,
  // and holds them open without answering.
  let server_thread = thread::spawn(move || {
    let (mut tcp, _) = listener.accept().expect("accept");
    tcp.set_nonblocking(true).unwrap();
    let mut conn =
      Connection::<Server>::new(CoreLimits::for_server().with_max_concurrent_streams(200));
    conn.start().unwrap();
    let mut tx_buf: VecDeque<u8> = VecDeque::new();
    let mut buf = [0u8; 32 * 1024];

    let drain_tx = |c: &mut Connection<Server>, out: &mut VecDeque<u8>| {
      while let Some(tx) = c.poll_transmit() {
        let bytes = tx.bytes();
        let len = bytes.len();
        out.extend(bytes.iter().copied());
        let _ = c.consume_transmit(len);
      }
    };
    drain_tx(&mut conn, &mut tx_buf);

    while !stop_bg.load(Ordering::SeqCst) {
      let mut moved = false;
      drain_tx(&mut conn, &mut tx_buf);
      while !tx_buf.is_empty() {
        let (front, _) = tx_buf.as_slices();
        match tcp.write(front) {
          Ok(0) => return,
          Ok(n) => {
            tx_buf.drain(..n);
            moved = true;
          }
          Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
          Err(_) => return,
        }
      }
      match tcp.read(&mut buf) {
        Ok(0) => return,
        Ok(n) => {
          moved = true;
          let mut pos = 0usize;
          while pos < n {
            let res = conn.handle_bytes(&buf[pos..n], |item| {
              if let InboundItem::HeadersComplete(hc) = item
                && !hc.is_trailers()
              {
                received_bg.fetch_add(1, Ordering::SeqCst);
              }
            });
            let mut evs = 0usize;
            while conn.poll_event().is_some() {
              evs += 1;
            }
            match res {
              Ok(taken) => {
                pos += taken;
                if taken == 0 && evs == 0 {
                  break;
                }
              }
              Err(_) => return,
            }
          }
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(_) => return,
      }
      if !moved {
        thread::sleep(Duration::from_millis(1));
      }
    }
  });

  let rt = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .expect("dedicated runtime");

  let conn = rt.block_on(async move {
    let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_tcp(tcp_options())).unwrap();
    let h2 = H2::new(dialer, Options::client()).unwrap();
    let pool =
      ClientPool::<TokioRuntime, H2<TokioNet>>::new(h2, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse(&format!("http://{addr}")).unwrap();
    let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    conn
  });

  // 100 plain OS threads wait on 100 in-flight requests.
  let mut threads = Vec::with_capacity(100);
  for idx in 0..100usize {
    let conn = conn.clone();
    threads.push(thread::spawn(move || {
      let req = Request::get(&format!("http://{addr}/wait/{idx}")).unwrap();
      block_on_std(conn.send_request(req))
    }));
  }

  // Wait until all 100 requests are under way on the wire.
  let deadline = std::time::Instant::now() + Duration::from_secs(10);
  while received_streams.load(Ordering::SeqCst) < 100 {
    assert!(
      std::time::Instant::now() < deadline,
      "timed out waiting for 100 requests to reach server (saw {})",
      received_streams.load(Ordering::SeqCst)
    );
    thread::sleep(Duration::from_millis(5));
  }

  // Drop the runtime while all 100 plain threads are blocked waiting for responses.
  drop(rt);

  for (idx, handle) in threads.into_iter().enumerate() {
    let res = handle.join().expect("plain thread must not panic");
    let Err(send_err) = res else {
      panic!("request {idx} must fail when runtime shuts down");
    };
    assert_eq!(
      send_err.error().kind(),
      ErrorKind::Closed,
      "request {idx} expected Closed, got {:?}",
      send_err.error().kind()
    );
  }

  drop(conn);
  stop_server.store(true, Ordering::SeqCst);
  server_thread.join().expect("server thread");
}

// =========================================================================
// 2. Socket tests on `tokio` (`https`, `prior_knowledge`, `another_version`, `the_example`)
// =========================================================================

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[tokio::test]
async fn https() {
  pooled_common::run_https_socket_test::<TokioNet>().await;
}

#[tokio::test]
async fn prior_knowledge() {
  pooled_common::run_prior_knowledge_socket_test::<TokioNet>().await;
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[tokio::test]
async fn another_version() {
  struct CountingResolver {
    calls: Arc<AtomicUsize>,
  }
  impl Resolve for CountingResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      self.calls.fetch_add(1, Ordering::SeqCst);
      Box::pin(std::future::ready(Ok(Vec::new())))
    }
  }

  let authority = pooled_common::Authority::new("fulmar-h2-another-version");
  let provider = pooled_common::tls13_provider();
  let cli_cfg = pooled_common::client_config(&provider, &authority);
  let tls_client = TlsClient::from_config(Arc::new(cli_cfg));

  // Subcase 1: a server that offers `http/1.1` ALPN alone.
  {
    let srv_cfg = pooled_common::server_config(
      &provider,
      authority.issue("127.0.0.1"),
      Tls13Tickets::default(),
    );
    let tls_server = TlsServer::from_config(srv_cfg, &[Version::Http11]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
      let (tcp, peer) = listener.accept().await.unwrap();
      let wrapped = NetStream::<TokioTcp>::boxed(tcp.compat(), ConnectInfo::new(Some(peer)));
      match tls_server.accept(wrapped).await {
        Ok(mut accepted) => {
          let mut buf = [0u8; 64];
          let n = accepted.read(&mut buf).await.unwrap_or(0);
          assert_eq!(n, 0, "client must close socket after non-h2 negotiation");
        }
        Err(err) => {
          // RFC 7301 ALPN mismatch aborts the handshake and closes the socket.
          assert_eq!(err.kind(), ErrorKind::OtherVersion);
          assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        }
      }
    });

    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_tcp(tcp_options())
        .with_tls(tls_client.clone()),
    )
    .unwrap();
    let h2 = H2::new(dialer, Options::client()).unwrap();
    let origin = Origin::parse(&format!("https://{addr}")).unwrap();
    let Err(err) = h2.connect(&origin, Version::H2).await else {
      panic!("http/1.1-only TLS server must be rejected");
    };
    assert_eq!(
      err.kind(),
      ErrorKind::OtherVersion,
      "http/1.1-only server expected OtherVersion, got {:?}",
      err.kind()
    );
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    server_task.await.unwrap();
  }

  // Subcase 2: a server without ALPN.
  {
    let srv_cfg = pooled_common::server_config(
      &provider,
      authority.issue("127.0.0.1"),
      Tls13Tickets { default: 0, max: 0 },
    );
    let tls_server = TlsServer::from_config(srv_cfg, &[]).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
      let (tcp, peer) = listener.accept().await.unwrap();
      let wrapped = NetStream::<TokioTcp>::boxed(tcp.compat(), ConnectInfo::new(Some(peer)));
      let mut accepted = tls_server
        .accept(wrapped)
        .await
        .expect("no-ALPN TLS handshake succeeds");
      assert_eq!(accepted.info().version(), None);
      let mut buf = [0u8; 64];
      match accepted.read(&mut buf).await {
        Ok(0) => {}
        Ok(n) => panic!("client must close socket on missing ALPN, got {n} bytes"),
        Err(err)
          if matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof
              | io::ErrorKind::ConnectionReset
              | io::ErrorKind::ConnectionAborted
          ) => {}
        Err(err) => panic!("unexpected read error after missing ALPN: {err}"),
      }
    });

    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_tcp(tcp_options())
        .with_tls(tls_client.clone()),
    )
    .unwrap();
    let h2 = H2::new(dialer, Options::client()).unwrap();
    let origin = Origin::parse(&format!("https://{addr}")).unwrap();
    let Err(err) = h2.connect(&origin, Version::H2).await else {
      panic!("no-ALPN TLS server must be rejected");
    };
    assert_eq!(err.kind(), ErrorKind::OtherVersion);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    server_task.await.unwrap();
  }

  // Subcase 3: `at_most` of HTTP/1.1 -> `OtherVersion`, `Unprocessed`, and nothing is dialled.
  {
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_tcp(tcp_options())
        .with_tls(tls_client)
        .with_resolver(Arc::new(CountingResolver {
          calls: Arc::clone(&resolve_calls),
        })),
    )
    .unwrap();
    let h2 = H2::new(dialer, Options::client()).unwrap();
    let pool = ClientPool::<TokioRuntime, H2<TokioNet>>::new(
      h2.clone(),
      PoolLimits::default(),
      &Timeouts::client(),
    );
    let origin = Origin::parse("https://never-dialed.example:443").unwrap();

    let Err(err) = h2.connect(&origin, Version::Http11).await else {
      panic!("at_most = Http11 must fail");
    };
    assert_eq!(err.kind(), ErrorKind::OtherVersion);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

    let Err(pool_err) = pool
      .checkout(&origin, Want::new().with_at_most(Version::Http11))
      .await
    else {
      panic!("pool checkout with at_most = Http11 must fail");
    };
    assert_eq!(pool_err.kind(), ErrorKind::OtherVersion);
    assert_eq!(pool_err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);
  }
}

#[tokio::test]
async fn the_example() {
  let server = pooled_common::start_plain_hyper_server();
  let origin = format!("http://{}", server.addr());
  let answers = pooled::run(&origin).await.expect("examples/pooled.rs run");
  assert_eq!(answers, 51);
}
