//! Exhaustive three-party interleaving tests under `cfg(fulmar_loom)`.
//!
//! Main thread = connection loop; up to three spawned threads = body reader,
//! responder/writer, and peer over a level-triggered mock socket.

use crate::driver::server::{
  core::{Clock, FaultSwitches},
  futures::{ResponderInner, ServerConnInner},
};
use fulmar_net::NetStream;
use fulmar_proto::{
  BodyLength, ConnectInfo, ErrorKind, Limits, Phase, Response, StatusCode, Timeouts,
};
use futures_util::{AsyncRead, AsyncWrite};
use loom::{
  sync::{Condvar as LoomCondvar, Mutex as LoomMutex},
  thread,
};
use std::{
  collections::VecDeque,
  env,
  future::{Future, poll_fn},
  io,
  pin::{Pin, pin},
  process::Command,
  sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::{Duration, Instant},
};

type LoomTcp = agnostic_net::tokio::TcpStream;

/// Runs a `loom` model with at most 2 preemptions unless overridden by env, and says how many
/// orders that were.
fn run_model(f: impl Fn() + Send + Sync + 'static) {
  let mut builder = loom::model::Builder::new();
  if builder.preemption_bound.is_none() {
    builder.preemption_bound = Some(2);
  }
  let orders = Arc::new(AtomicUsize::new(0));
  let counted = Arc::clone(&orders);
  let started = Instant::now();
  builder.check(move || {
    counted.fetch_add(1, Ordering::Relaxed);
    f();
  });
  eprintln!(
    "{}: {} orders in {:.1?}",
    std::thread::current().name().unwrap_or_default(),
    orders.load(Ordering::Relaxed),
    started.elapsed(),
  );
}

/// What the task of a thread sleeps on.
struct Parker {
  sleep: LoomMutex<Sleep>,
  called: LoomCondvar,
}

enum Sleep {
  Awake,
  Asleep,
  Woken,
}

impl Wake for Parker {
  fn wake(self: Arc<Self>) {
    let before = std::mem::replace(&mut *self.sleep.lock().unwrap(), Sleep::Woken);
    if matches!(before, Sleep::Asleep) {
      self.called.notify_one();
    }
  }
}

/// Runs `work` on this thread, and polls it again only when it was woken.
///
/// `loom::future::block_on` also tries every order with a poll that nobody has asked for. Each of
/// them can make up for a wakeup that is lost, and the orders to go through double with each.
fn block_on<F: Future>(work: F) -> F::Output {
  let parker = Arc::new(Parker {
    sleep: LoomMutex::new(Sleep::Awake),
    called: LoomCondvar::new(),
  });
  let waker = Waker::from(Arc::clone(&parker));
  let mut cx = Context::from_waker(&waker);
  let mut work = pin!(work);
  loop {
    if let Poll::Ready(output) = work.as_mut().poll(&mut cx) {
      return output;
    }
    let mut sleep = parker.sleep.lock().unwrap();
    if matches!(*sleep, Sleep::Awake) {
      *sleep = Sleep::Asleep;
      while matches!(*sleep, Sleep::Asleep) {
        sleep = parker.called.wait(sleep).unwrap();
      }
    }
    *sleep = Sleep::Awake;
  }
}

/// Loom-tracked one-shot notification for coordinating test threads without
/// missed wakeups.
#[derive(Clone)]
struct Signal {
  inner: Arc<LoomMutex<(bool, Vec<Waker>)>>,
}

impl Signal {
  fn new() -> Self {
    Self {
      inner: Arc::new(LoomMutex::new((false, Vec::new()))),
    }
  }

  fn fire(&self) {
    let wakers = {
      let mut st = self.inner.lock().unwrap();
      st.0 = true;
      std::mem::take(&mut st.1)
    };
    for w in wakers {
      w.wake();
    }
  }

  fn poll_wait(&self, cx: &mut Context<'_>) -> Poll<()> {
    let mut st = self.inner.lock().unwrap();
    if st.0 {
      Poll::Ready(())
    } else {
      st.1.push(cx.waker().clone());
      Poll::Pending
    }
  }

  async fn wait(&self) {
    poll_fn(|cx| self.poll_wait(cx)).await;
  }
}

/// Level-triggered mock socket state shared between the server driver and peer thread.
///
/// Mirrors smol's level semantics: a read consumes whatever is in `inb` even
/// before the peer wakes anyone; the peer puts bytes in step 1 and only wakes
/// `read_waker` in step 2 if bytes (or an unconsumed EOF) remain.
struct LoomSocketState {
  inb: VecDeque<u8>,
  inb_eof: bool,
  eof_pending: bool,
  read_waker: Option<Waker>,
  out: Vec<u8>,
  write_room: usize,
  write_waker: Option<Waker>,
  out_waiter: Option<(usize, Waker)>,
  failed: bool,
}

#[derive(Clone)]
struct LoomPeer {
  state: Arc<LoomMutex<LoomSocketState>>,
}

struct LoomSocket {
  state: Arc<LoomMutex<LoomSocketState>>,
}

fn loom_pair(initial_in: &[u8], initial_room: usize) -> (LoomSocket, LoomPeer) {
  let state = Arc::new(LoomMutex::new(LoomSocketState {
    inb: initial_in.iter().copied().collect(),
    inb_eof: false,
    eof_pending: false,
    read_waker: None,
    out: Vec::new(),
    write_room: initial_room,
    write_waker: None,
    out_waiter: None,
    failed: false,
  }));
  (
    LoomSocket {
      state: Arc::clone(&state),
    },
    LoomPeer { state },
  )
}

impl LoomPeer {
  /// Two-step level-triggered push: insert bytes, then wake only if still unread.
  fn push(&self, bytes: &[u8]) {
    {
      let mut st = self.state.lock().unwrap();
      if st.failed {
        return;
      }
      st.inb.extend(bytes.iter().copied());
    }
    let waker = {
      let mut st = self.state.lock().unwrap();
      if !st.inb.is_empty() {
        st.read_waker.take()
      } else {
        None
      }
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  /// Two-step level-triggered EOF: mark end, then wake only if not yet consumed by a read.
  fn send_eof(&self) {
    {
      let mut st = self.state.lock().unwrap();
      st.inb_eof = true;
      st.eof_pending = true;
    }
    let waker = {
      let mut st = self.state.lock().unwrap();
      if st.eof_pending {
        st.read_waker.take()
      } else {
        None
      }
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  /// Two-step level-triggered write room grant: add room, then wake only if still unused.
  fn grant_room(&self, room: usize) {
    {
      let mut st = self.state.lock().unwrap();
      if st.failed {
        return;
      }
      st.write_room = st.write_room.saturating_add(room);
    }
    let waker = {
      let mut st = self.state.lock().unwrap();
      if st.write_room > 0 {
        st.write_waker.take()
      } else {
        None
      }
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  /// Waits until the server has written at least `bytes` octets to the socket.
  async fn wait_out(&self, bytes: usize) {
    poll_fn(|cx| {
      let mut st = self.state.lock().unwrap();
      if st.out.len() >= bytes || st.failed {
        Poll::Ready(())
      } else {
        st.out_waiter = Some((bytes, cx.waker().clone()));
        Poll::Pending
      }
    })
    .await;
  }

  /// Fails the socket in both directions and wakes both slots.
  fn fail(&self) {
    let (rw, ww, ow) = {
      let mut st = self.state.lock().unwrap();
      st.failed = true;
      (
        st.read_waker.take(),
        st.write_waker.take(),
        st.out_waiter.take().map(|(_, w)| w),
      )
    };
    if let Some(w) = rw {
      w.wake();
    }
    if let Some(w) = ww {
      w.wake();
    }
    if let Some(w) = ow {
      w.wake();
    }
  }

  fn output(&self) -> Vec<u8> {
    self.state.lock().unwrap().out.clone()
  }
}

impl AsyncRead for LoomSocket {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut st = self.state.lock().unwrap();
    if st.failed {
      return Poll::Ready(Err(io::Error::new(
        io::ErrorKind::ConnectionReset,
        "loom socket failed",
      )));
    }
    if !st.inb.is_empty() {
      let n = buf.len().min(st.inb.len());
      for slot in &mut buf[..n] {
        *slot = st.inb.pop_front().unwrap();
      }
      return Poll::Ready(Ok(n));
    }
    if st.inb_eof {
      // A read consumes the pending EOF edge (as with a TLS closure alert).
      st.eof_pending = false;
      return Poll::Ready(Ok(0));
    }
    st.read_waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

impl AsyncWrite for LoomSocket {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let (res, out_wake) = {
      let mut st = self.state.lock().unwrap();
      if st.failed {
        return Poll::Ready(Err(io::Error::new(
          io::ErrorKind::ConnectionReset,
          "loom socket failed",
        )));
      }
      if buf.is_empty() {
        return Poll::Ready(Ok(0));
      }
      if st.write_room > 0 {
        let n = buf.len().min(st.write_room);
        st.out.extend_from_slice(&buf[..n]);
        st.write_room -= n;
        let wake = match st.out_waiter {
          Some((need, _)) if st.out.len() >= need => st.out_waiter.take().map(|(_, w)| w),
          _ => None,
        };
        (Poll::Ready(Ok(n)), wake)
      } else {
        st.write_waker = Some(cx.waker().clone());
        (Poll::Pending, None)
      }
    };
    if let Some(w) = out_wake {
      w.wake();
    }
    res
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

/// Zero-synchronization frozen clock for `loom` tests that never advance time.
struct FixedClock(Instant);

impl Clock for FixedClock {
  fn now(&self) -> Instant {
    self.0
  }

  fn poll(&mut self, _cx: &mut Context<'_>, _now: Instant, _deadline: Option<Instant>) -> Poll<()> {
    Poll::Pending
  }
}

/// Manual deterministic clock for `loom` tests.
struct LoomClockState {
  now: Instant,
  armed_at: Option<Instant>,
  waker: Option<Waker>,
}

#[derive(Clone)]
struct LoomClockHandle {
  state: Arc<LoomMutex<LoomClockState>>,
}

struct LoomClock {
  state: Arc<LoomMutex<LoomClockState>>,
}

fn loom_clock() -> (LoomClock, LoomClockHandle) {
  let state = Arc::new(LoomMutex::new(LoomClockState {
    now: Instant::now(),
    armed_at: None,
    waker: None,
  }));
  (
    LoomClock {
      state: Arc::clone(&state),
    },
    LoomClockHandle { state },
  )
}

impl LoomClockHandle {
  fn advance(&self, by: Duration) {
    {
      let mut st = self.state.lock().unwrap();
      st.now += by;
    }
    let waker = {
      let mut st = self.state.lock().unwrap();
      if st.armed_at.is_some_and(|at| at <= st.now) {
        st.armed_at = None;
        st.waker.take()
      } else {
        None
      }
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
}

impl Clock for LoomClock {
  fn now(&self) -> Instant {
    self.state.lock().unwrap().now
  }

  fn poll(&mut self, cx: &mut Context<'_>, now: Instant, deadline: Option<Instant>) -> Poll<()> {
    let Some(deadline) = deadline else {
      return Poll::Pending;
    };
    if deadline <= now {
      return Poll::Ready(());
    }
    let mut st = self.state.lock().unwrap();
    if deadline <= st.now {
      st.armed_at = None;
      return Poll::Ready(());
    }
    st.armed_at = Some(deadline);
    st.waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

/// Runs `peer_closed()` alongside a cancellation `Signal` (modeling `select!`
/// around slow handler work).
async fn peer_closed_until<C: Clock>(resp: &mut ResponderInner<LoomTcp, C>, work_done: &Signal) {
  let mut pc = pin!(resp.peer_closed());
  poll_fn(|cx| {
    if work_done.poll_wait(cx).is_ready() {
      return Poll::Ready(());
    }
    pc.as_mut().poll(cx)
  })
  .await;
}

/// Polls `peer_closed()` once, as `select!` does beside work that is done at once, and drops it.
async fn peer_closed_beside<C: Clock>(resp: &mut ResponderInner<LoomTcp, C>) {
  let mut pc = pin!(resp.peer_closed());
  let mut polled = false;
  poll_fn(|cx| {
    if polled {
      return Poll::Ready(());
    }
    polled = true;
    pc.as_mut().poll(cx)
  })
  .await;
}

/// Builds a server connection with a zero-synchronization frozen clock and
/// compact head/high-water marks so two-write answers and read-ahead caps
/// trigger on tiny payloads.
fn make_server(
  initial_in: &[u8],
  initial_room: usize,
  max_head: usize,
  high_water: usize,
  faults: FaultSwitches,
) -> (ServerConnInner<LoomTcp, FixedClock>, LoomPeer) {
  let (sock, peer) = loom_pair(initial_in, initial_room);
  let clock = FixedClock(Instant::now());
  let limits = Limits::server()
    .with_max_head_bytes(max_head)
    .with_send_high_water(high_water);
  let timeouts = Timeouts::server();
  let stream = NetStream::boxed(sock, ConnectInfo::new(None));
  let conn = ServerConnInner::with_faults(stream, &limits, &timeouts, clock, faults);
  (conn, peer)
}

/// Builds a server connection with a manually advanceable `LoomClock`.
fn make_server_clock(
  initial_in: &[u8],
  initial_room: usize,
  max_head: usize,
  high_water: usize,
  faults: FaultSwitches,
) -> (
  ServerConnInner<LoomTcp, LoomClock>,
  LoomPeer,
  LoomClockHandle,
) {
  let (sock, peer) = loom_pair(initial_in, initial_room);
  let (clock, clock_handle) = loom_clock();
  let limits = Limits::server()
    .with_max_head_bytes(max_head)
    .with_send_high_water(high_water);
  let timeouts = Timeouts::server();
  let stream = NetStream::boxed(sock, ConnectInfo::new(None));
  let conn = ServerConnInner::with_faults(stream, &limits, &timeouts, clock, faults);
  (conn, peer, clock_handle)
}

/// Marks `body_begun = true` on `body` before threads spawn so an active
/// reader is not detached if the writer completes ahead of the reader's first poll.
fn begin_body(body: &mut fulmar_proto::Body) {
  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  let poll = body.poll_data(&mut cx);
  assert!(
    poll.is_pending(),
    "expected Pending before body bytes arrive"
  );
}

const REQ1_GET: &[u8] = b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n";
const REQ1_POST4: &[u8] = b"POST /1 HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n";
const REQ1_POST2: &[u8] = b"POST /1 HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n";
const REQ2_GET: &[u8] = b"GET /2 HTTP/1.1\r\nHost: h\r\n\r\n";
const REQ2_POST2: &[u8] = b"POST /2 HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n";

/// Shared `whole` world: piece 1, piece 2 + pipelined request 2 + EOF,
/// `peer_closed` beside work, and a two-write answer across the high-water mark.
fn run_whole(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST4, 40, 128, 40, faults);
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let body = block_on(body1.collect(64)).unwrap();
      assert_eq!(body, b"abcd");
    });

    let t_writer = thread::spawn(move || {
      block_on(async move {
        // Poll `peer_closed` once beside work, then cancel it and answer in two writes.
        {
          let mut pc = pin!(resp1.peer_closed());
          let mut polled = false;
          let _ = poll_fn(|cx| {
            if polled {
              return Poll::Ready(());
            }
            polled = true;
            pc.as_mut().poll(cx)
          })
          .await;
        }
        resp1
          .respond(Response::new(StatusCode::OK).with_body("01234567890123456789"))
          .await
          .unwrap();
      });
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"ab");
      peer_t.push(&[b"cd".as_slice(), REQ2_GET].concat());
      peer_t.grant_room(256);
      peer_t.send_eof();
    });

    let (_req2, resp2) = block_on(conn.next_request())
      .unwrap()
      .expect("pipelined second request must arrive");
    block_on(resp2.respond(Response::new(StatusCode::OK).with_body("2"))).unwrap();
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn whole() {
  run_whole(FaultSwitches::default());
}

/// Shared `talk` world: peer withholds piece 2 until reader finishes piece 1,
/// and `peer_closed` runs beside reading.
fn run_talk(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST4, 256, 128, 40, faults);
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body = req1.into_body();
    begin_body(&mut body);
    let got_first = Signal::new();
    let got_first_r = got_first.clone();
    let got_first_p = got_first.clone();
    let work_done = Signal::new();
    let work_done_w = work_done.clone();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let mut got = Vec::new();
      while got.len() < 2 {
        let chunk = block_on(body.data()).unwrap().unwrap();
        got.extend_from_slice(&chunk);
      }
      got_first_r.fire();
      while let Some(chunk) = block_on(body.data()) {
        got.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(got, b"abcd");
      work_done.fire();
    });

    let t_writer = thread::spawn(move || {
      block_on(async move {
        peer_closed_until(&mut resp1, &work_done_w).await;
        resp1
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await
          .unwrap();
      });
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"ab");
      block_on(got_first_p.wait());
      peer_t.push(b"cd");
      peer_t.send_eof();
    });

    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn talk() {
  run_talk(FaultSwitches::default());
}

/// The reader against the loop. The answer is out before a thread starts, so the body alone keeps
/// the turn. The peer says nothing more until the reader has what came, and nothing after the body
/// until the reader has all of it: no later event makes up for a wakeup that is lost.
fn run_reading(faults: FaultSwitches, pieces: &'static [&'static [u8]]) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST2, 256, 128, 40, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    block_on(resp1.respond(Response::new(StatusCode::OK))).unwrap();
    let got_first = Signal::new();
    let got_first_r = got_first.clone();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let mut got = Vec::new();
      while let Some(piece) = block_on(body1.data()) {
        got.extend_from_slice(&piece.unwrap());
        if pieces.len() > 1 && got.len() == 1 {
          got_first_r.fire();
        }
      }
      assert_eq!(got, b"ab");
      peer.send_eof();
    });

    let t_peer = thread::spawn(move || {
      for (at, piece) in pieces.iter().enumerate() {
        if at > 0 {
          block_on(got_first.wait());
        }
        peer_t.push(piece);
      }
    });

    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_reader.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn reading() {
  run_reading(FaultSwitches::default(), &[b"ab"]);
}

#[test]
fn reading_two() {
  run_reading(FaultSwitches::default(), &[b"a", b"b"]);
}

/// The writer against the loop: an answer that needs two writes, to a request without a body. The
/// peer's end is there from the start, so nothing comes behind the answer that could make up for a
/// wakeup that is lost.
fn run_answering(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_GET, 40, 128, 40, faults);
    let (_req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    peer.send_eof();

    let t_writer = thread::spawn(move || {
      block_on(resp1.respond(Response::new(StatusCode::OK).with_body("ok"))).unwrap();
    });

    let t_peer = thread::spawn(move || {
      peer.grant_room(256);
    });

    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn answering() {
  run_answering(FaultSwitches::default());
}

/// As `answering`, with `peer_closed` beside some work first, and a request behind the first one.
fn run_answering_ahead(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_GET, 40, 128, 40, faults);
    let (_req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();

    let t_writer = thread::spawn(move || {
      block_on(peer_closed_beside(&mut resp1));
      block_on(resp1.respond(Response::new(StatusCode::OK).with_body("ok"))).unwrap();
    });

    let t_peer = thread::spawn(move || {
      peer.push(REQ2_GET);
      peer.grant_room(256);
    });

    let (_req2, resp2) = block_on(conn.next_request()).unwrap().unwrap();
    drop(resp2);
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn answering_ahead() {
  run_answering_ahead(FaultSwitches::default());
}

/// The reader against `peer_closed`: a read of `peer_closed` takes the piece for which the reader
/// sleeps, before the socket has told anybody. The peer ends when the reader has the piece.
fn run_window(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST2, 256, 128, 40, faults);
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      assert_eq!(block_on(body1.collect(8)).unwrap(), b"ab");
      peer.send_eof();
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"ab");
    });

    block_on(resp1.peer_closed());
    block_on(resp1.respond(Response::new(StatusCode::OK))).unwrap();
    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_reader.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn window() {
  run_window(FaultSwitches::default());
}

/// The three ways to give an answer that is complete at once.
#[derive(Clone, Copy)]
enum Whole {
  Known,
  StreamedEmpty,
  ByHandEmpty,
}

/// The first read of a body in any step of an answer. If the read comes first the reader gets the
/// body, and otherwise it hears `Closed`. The connection goes on in both cases.
fn run_first_read(faults: FaultSwitches, whole: Whole) {
  run_model(move || {
    let initial = [REQ1_POST2, b"ab"].concat();
    let (mut conn, peer) = make_server(&initial, 256, 128, 40, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    peer.send_eof();

    let t_reader = thread::spawn(move || match block_on(req1.into_body().collect(8)) {
      Ok(body) => assert_eq!(body, b"ab"),
      Err(err) => assert_eq!(err.kind(), ErrorKind::Closed),
    });

    match whole {
      Whole::Known => {
        block_on(resp1.respond(Response::new(StatusCode::OK).with_body("ok"))).unwrap();
      }
      Whole::StreamedEmpty => {
        let (sender, body) = fulmar_proto::Body::channel(0);
        sender.finish(None);
        block_on(resp1.respond(Response::new(StatusCode::OK).with_body(body))).unwrap();
      }
      Whole::ByHandEmpty => {
        let head = Response::new(StatusCode::OK).map_body(|_| ());
        let writer = block_on(resp1.start(head, BodyLength::Exact(0))).unwrap();
        block_on(writer.finish(None)).unwrap();
      }
    }
    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_reader.join().unwrap();
  });
}

#[test]
fn first_read_known() {
  run_first_read(FaultSwitches::default(), Whole::Known);
}

#[test]
fn first_read_streamed() {
  run_first_read(FaultSwitches::default(), Whole::StreamedEmpty);
}

#[test]
fn first_read_by_hand() {
  run_first_read(FaultSwitches::default(), Whole::ByHandEmpty);
}

#[test]
fn cut() {
  run_model(|| {
    let initial = [REQ1_POST4, b"ab"].concat();
    let (mut conn, peer) = make_server(&initial, 256, 128, 40, FaultSwitches::default());
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let body1 = req1.into_body();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let err = block_on(body1.collect(64)).unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Closed);
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.peer_closed());
      drop(resp1);
    });

    let t_peer = thread::spawn(move || {
      peer_t.send_eof();
    });

    let res = block_on(conn.next_request());
    if let Err(err) = res {
      assert_eq!(err.kind(), ErrorKind::Closed);
      assert!(block_on(conn.next_request()).unwrap().is_none());
    }

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn clock() {
  run_model(|| {
    let (mut conn, peer, clk) =
      make_server_clock(REQ1_POST4, 256, 128, 40, FaultSwitches::default());
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    let peer_r = peer.clone();

    let t_reader = thread::spawn(move || {
      let err = block_on(body1.collect(64)).unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
      peer_r.send_eof();
      drop(resp1);
    });

    let t_peer = thread::spawn(move || {
      clk.advance(Duration::from_secs(31));
    });

    let err = block_on(conn.next_request()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn fail() {
  run_model(|| {
    let initial = [REQ1_POST4, b"ab"].concat();
    let (mut conn, peer) = make_server(&initial, 256, 128, 40, FaultSwitches::default());
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let _ = block_on(req1.into_body().collect(64));
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.peer_closed());
      drop(resp1);
    });

    let t_peer = thread::spawn(move || {
      peer_t.fail();
    });

    let _ = block_on(conn.next_request());
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn handover() {
  run_model(|| {
    let req = b"POST /u HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: proto/1\r\nContent-Length: 2\r\n\r\n";
    let (mut conn, peer) = make_server(req, 0, 128, 40, FaultSwitches::default());
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let body_done = Signal::new();
    let body_done_w = body_done.clone();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let data = block_on(req1.into_body().collect(64)).unwrap();
      assert_eq!(data, b"hi");
      body_done.fire();
    });

    let t_writer = thread::spawn(move || {
      block_on(body_done_w.wait());
      let up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
        .with_field("upgrade", "proto/1")
        .unwrap()
        .map_body(|_| ());
      let (_stream, _info) = block_on(resp1.upgrade(up)).expect("upgrade succeeds");
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"hi");
      peer_t.grant_room(256);
    });

    // After handover, `next_request` returns `Ok(None)`.
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
    assert!(peer.output().starts_with(b"HTTP/1.1 101 "));
  });
}

/// Shared `pause` world: `max_head_bytes == 60` matches piece 1, so `peer_closed`
/// fills the window and sleeps until reader consumes piece 1; reader then pauses
/// waiting for `peer_closed` to observe EOF.
fn run_pause(faults: FaultSwitches) {
  run_model(move || {
    let req = b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 120\r\n\r\n";
    let (mut conn, peer) = make_server(req, 256, 60, 64, faults);
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body = req1.into_body();
    begin_body(&mut body);
    // Piece 1 lies in the socket before any thread starts.
    peer.push(&[b'x'; 60]);
    let pc_done = Signal::new();
    let pc_done_r = pc_done.clone();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let mut got = 0usize;
      while got < 60 {
        let piece = block_on(body.data()).unwrap().unwrap();
        got += piece.len();
      }
      // Pause reading until `peer_closed` observes the peer's end.
      block_on(pc_done_r.wait());
      let err = block_on(body.data()).unwrap().unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Closed);
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.peer_closed());
      pc_done.fire();
      let _ = block_on(resp1.respond(Response::new(StatusCode::OK)));
    });

    let t_peer = thread::spawn(move || {
      peer_t.send_eof();
    });

    let res = block_on(conn.next_request());
    assert_eq!(res.unwrap_err().kind(), ErrorKind::Closed);
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn pause() {
  run_pause(FaultSwitches::default());
}

/// Shared `unread` world: full body + EOF already buffered; reader drops body
/// unread while `peer_closed` sleeps at the head-size mark; `Drain` wakeup lets
/// `peer_closed` drain and hear EOF.
fn run_unread(faults: FaultSwitches) {
  run_model(move || {
    let req = b"POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 80\r\n\r\n";
    let (mut conn, peer) = make_server(req, 256, 60, 64, faults);
    let (req1, mut resp1) = block_on(conn.next_request()).unwrap().unwrap();
    peer.push(&[b'y'; 80]);
    peer.send_eof();

    let t_reader = thread::spawn(move || {
      drop(req1);
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.peer_closed());
      block_on(resp1.respond(Response::new(StatusCode::OK).with_body("ok"))).unwrap();
    });

    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_reader.join().unwrap();
    t_writer.join().unwrap();
  });
}

#[test]
fn unread() {
  run_unread(FaultSwitches::default());
}

/// Shared `drops` world: dropping body, responder, or both in `whole`.
fn run_drops(faults: FaultSwitches, drop_body: bool, drop_resp: bool) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST4, 0, 128, 40, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      if drop_body {
        drop(req1);
      } else {
        let _ = block_on(req1.into_body().collect(64));
      }
    });

    let t_writer = thread::spawn(move || {
      if drop_resp {
        drop(resp1);
      } else {
        let _ = block_on(resp1.respond(Response::new(StatusCode::OK).with_body("ok")));
      }
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"abcd");
      peer_t.grant_room(256);
      peer_t.send_eof();
    });

    let _ = block_on(conn.next_request());
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn drops() {
  run_drops(FaultSwitches::default(), true, false);
  run_drops(FaultSwitches::default(), false, true);
  run_drops(FaultSwitches::default(), true, true);
}

/// Shared `next_writer` world: exchange 2 writes its answer in the same writer
/// slot that exchange 1's writer just vacated.
fn run_next_writer(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST4, 0, 256, 40, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    peer.push(&[b"abcd".as_slice(), REQ2_GET].concat());
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let body = block_on(body1.collect(64)).unwrap();
      assert_eq!(body, b"abcd");
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.respond(Response::new(StatusCode::OK).with_body("11111"))).unwrap();
    });

    let t_peer = thread::spawn(move || {
      peer_t.grant_room(80);
      peer_t.grant_room(256);
      peer_t.send_eof();
    });

    let (_req2, resp2) = block_on(conn.next_request()).unwrap().unwrap();
    block_on(resp2.respond(Response::new(StatusCode::OK).with_body("22222"))).unwrap();
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn next_writer() {
  run_next_writer(FaultSwitches::default());
}

/// Shared `next_reader` world: exchange 2 reads its body in the same reader slot
/// that exchange 1's reader just vacated.
fn run_next_reader(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST4, 256, 256, 64, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    peer.push(&[b"abcd".as_slice(), REQ2_POST2].concat());
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let body = block_on(body1.collect(64)).unwrap();
      assert_eq!(body, b"abcd");
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.respond(Response::new(StatusCode::OK).with_body("1"))).unwrap();
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"xy");
      peer_t.send_eof();
    });

    let (req2, resp2) = block_on(conn.next_request()).unwrap().unwrap();
    let body2 = block_on(req2.into_body().collect(64)).unwrap();
    assert_eq!(body2, b"xy");
    block_on(resp2.respond(Response::new(StatusCode::OK).with_body("2"))).unwrap();
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_reader.join().unwrap();
    t_writer.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn next_reader() {
  run_next_reader(FaultSwitches::default());
}

/// Shared `late_reader` world: exchange 1's body is never read before the answer
/// is queued (so it is detached); its first read races with exchange 2's reader.
fn run_late_reader(faults: FaultSwitches) {
  run_model(move || {
    let initial = [REQ1_POST4, b"abcd", REQ2_POST2].concat();
    let (mut conn, peer) = make_server(&initial, 256, 256, 64, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let peer_t = peer.clone();

    // Answer exchange 1 first (detaching req1's unread body and draining "abcd").
    block_on(resp1.respond(Response::new(StatusCode::OK).with_body("1"))).unwrap();

    // Now req1's first read races with exchange 2's active reader on `fan.reader`.
    let t_late = thread::spawn(move || {
      let err = block_on(req1.into_body().collect(64)).unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Closed);
    });

    let t_peer = thread::spawn(move || {
      peer_t.push(b"xy");
      peer_t.send_eof();
    });

    let (req2, resp2) = block_on(conn.next_request()).unwrap().unwrap();
    let body2 = block_on(req2.into_body().collect(64)).unwrap();
    assert_eq!(body2, b"xy");
    block_on(resp2.respond(Response::new(StatusCode::OK).with_body("2"))).unwrap();
    assert!(block_on(conn.next_request()).unwrap().is_none());

    t_late.join().unwrap();
    t_peer.join().unwrap();
  });
}

#[test]
fn late_reader() {
  run_late_reader(FaultSwitches::default());
}

/// World where nobody polls the connection loop while the handler reads and
/// writes by turns on one thread: `w.send` leaves bytes waiting when the
/// socket buffer fills, then `body.data()` parks waiting for the next piece,
/// and the peer only sends piece 2 after reading piece 1 of the echo.
#[test]
fn in_place_echo() {
  run_model(|| {
    // Wire length of chunked 200 head:
    // `HTTP/1.1 200 OK\r\ndate: <29>\r\ntransfer-encoding: chunked\r\n\r\n` = 84 bytes.
    // Give exact room for the head so `resp1.start(...)` completes, leaving 0 room
    // when `w.send(b"ab")` queues `2\r\nab\r\n` (7 bytes) and returns ready; the
    // handler then parks in `body.data()` with nobody polling `conn.next_request()`.
    const HEAD_LEN: usize = 84;
    let (mut conn, peer) = make_server(REQ1_POST4, HEAD_LEN, 128, 256, FaultSwitches::default());
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    let peer_t = peer.clone();

    let t_peer = thread::spawn(move || {
      peer_t.push(b"ab");
      block_on(peer_t.wait_out(HEAD_LEN));
      peer_t.grant_room(256);
      block_on(peer_t.wait_out(HEAD_LEN + 7));
      peer_t.push(b"cd");
      peer_t.send_eof();
    });

    // Nobody polls `conn.next_request()` while the handler runs in place.
    let mut w = block_on(resp1.start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Unknown,
    ))
    .unwrap();
    while let Some(piece) = block_on(body1.data()) {
      let piece = piece.unwrap();
      block_on(w.send(piece)).unwrap();
    }
    block_on(w.finish(None)).unwrap();

    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_peer.join().unwrap();
  });
}

/// Minimal world where Reader writes the exact last byte of Writer's queued
/// response (below high-water mark), so `output_empty` is the sole wakeup for
/// Writer.
fn run_last_byte_wake(faults: FaultSwitches) {
  // Exact wire length of `HTTP/1.1 200 OK\r\ndate: <29 bytes>\r\ncontent-length: 2\r\n\r\nok`:
  // 17 + 37 + 19 + 2 + 2 = 77 bytes. Grant 76 initially, then exact 1 byte.
  const ANSWER_LEN: usize = 77;
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_POST4, ANSWER_LEN - 1, 128, 256, faults);
    let (req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    let mut body1 = req1.into_body();
    begin_body(&mut body1);
    let peer_t = peer.clone();

    let t_reader = thread::spawn(move || {
      let body = block_on(body1.collect(64)).unwrap();
      assert_eq!(body, b"abcd");
    });

    let t_writer = thread::spawn(move || {
      block_on(resp1.respond(Response::new(StatusCode::OK).with_body("ok"))).unwrap();
    });

    let t_peer = thread::spawn(move || {
      block_on(peer_t.wait_out(ANSWER_LEN - 1));
      peer_t.push(b"abcd");
      peer_t.grant_room(1);
    });

    t_writer.join().unwrap();
    t_reader.join().unwrap();
    t_peer.join().unwrap();
    drop(conn);
  });
}

/// Minimal world where Responder drops on a bodiless request while Loop sleeps,
/// proving `no_drop_wake` hangs Loop.
fn run_drop_responder_wake(faults: FaultSwitches) {
  run_model(move || {
    let (mut conn, peer) = make_server(REQ1_GET, 256, 128, 64, faults);
    let (_req1, resp1) = block_on(conn.next_request()).unwrap().unwrap();
    peer.send_eof();

    let t_writer = thread::spawn(move || {
      drop(resp1);
    });

    assert!(block_on(conn.next_request()).unwrap().is_none());
    t_writer.join().unwrap();
  });
}

/// A rule that a switch leaves out, and a world that needs it.
struct Fault {
  name: &'static str,
  leave_out: fn(&mut FaultSwitches),
  world: fn(FaultSwitches),
}

const FAULTS: &[Fault] = &[
  Fault {
    name: "late_waker in reading",
    leave_out: |f| f.late_waker = true,
    world: |f| run_reading(f, &[b"ab"]),
  },
  Fault {
    name: "late_waker in reading_two",
    leave_out: |f| f.late_waker = true,
    world: |f| run_reading(f, &[b"a", b"b"]),
  },
  Fault {
    name: "late_waker in answering",
    leave_out: |f| f.late_waker = true,
    world: run_answering,
  },
  Fault {
    name: "late_waker in answering_ahead",
    leave_out: |f| f.late_waker = true,
    world: run_answering_ahead,
  },
  Fault {
    name: "quiet in reading",
    leave_out: |f| f.quiet = true,
    world: |f| run_reading(f, &[b"ab"]),
  },
  Fault {
    name: "quiet in answering",
    leave_out: |f| f.quiet = true,
    world: run_answering,
  },
  Fault {
    name: "quiet in answering_ahead",
    leave_out: |f| f.quiet = true,
    world: run_answering_ahead,
  },
  Fault {
    name: "no_window_wake in window",
    leave_out: |f| f.no_window_wake = true,
    world: run_window,
  },
  Fault {
    name: "own_waker in whole",
    leave_out: |f| f.own_waker = true,
    world: run_whole,
  },
  Fault {
    name: "own_waker in reading",
    leave_out: |f| f.own_waker = true,
    world: |f| run_reading(f, &[b"ab"]),
  },
  Fault {
    name: "own_waker in answering",
    leave_out: |f| f.own_waker = true,
    world: run_answering,
  },
  Fault {
    name: "own_waker in window",
    leave_out: |f| f.own_waker = true,
    world: run_window,
  },
  Fault {
    name: "greedy_handle in whole",
    leave_out: |f| f.greedy_handle = true,
    world: run_whole,
  },
  Fault {
    name: "greedy_handle in reading",
    leave_out: |f| f.greedy_handle = true,
    world: |f| run_reading(f, &[b"ab"]),
  },
  Fault {
    name: "no_ahead_wake in pause",
    leave_out: |f| f.no_ahead_wake = true,
    world: run_pause,
  },
  Fault {
    name: "drain_unsaid in unread",
    leave_out: |f| f.drain_unsaid = true,
    world: run_unread,
  },
  Fault {
    name: "no_drop_wake in drop_responder_wake",
    leave_out: |f| f.no_drop_wake = true,
    world: run_drop_responder_wake,
  },
  Fault {
    name: "no_last_byte_wake in last_byte_wake",
    leave_out: |f| f.no_last_byte_wake = true,
    world: run_last_byte_wake,
  },
  Fault {
    name: "no_last_byte_wake in answering",
    leave_out: |f| f.no_last_byte_wake = true,
    world: run_answering,
  },
  Fault {
    name: "late_take in next_writer",
    leave_out: |f| f.late_take = true,
    world: run_next_writer,
  },
  Fault {
    name: "blind_first_read in late_reader",
    leave_out: |f| f.blind_first_read = true,
    world: run_late_reader,
  },
  Fault {
    name: "early_turn in next_writer",
    leave_out: |f| f.early_turn = true,
    world: run_next_writer,
  },
];

#[test]
fn last_byte_wake() {
  run_last_byte_wake(FaultSwitches::default());
}

#[test]
fn drop_responder_wake() {
  run_drop_responder_wake(FaultSwitches::default());
}

#[test]
fn each_rule_is_needed() {
  if let Ok(case) = env::var("FULMAR_H1_LOOM_FAULT_CASE") {
    let fault = FAULTS.iter().find(|fault| fault.name == case).unwrap();
    let mut faults = FaultSwitches::default();
    (fault.leave_out)(&mut faults);
    (fault.world)(faults);
    return;
  }

  let exe = env::current_exe().expect("current test binary");
  let next = AtomicUsize::new(0);
  let failures = StdMutex::new(Vec::<String>::new());

  std::thread::scope(|scope| {
    for _ in 0..4 {
      scope.spawn(|| {
        loop {
          let idx = next.fetch_add(1, Ordering::Relaxed);
          let Some(case) = FAULTS.get(idx).map(|fault| fault.name) else {
            break;
          };
          let started = Instant::now();
          let ran = Command::new(&exe)
            .args([
              "--exact",
              "driver::server::tests::loom::each_rule_is_needed",
              "--nocapture",
            ])
            .env("FULMAR_H1_LOOM_FAULT_CASE", case)
            .output()
            .expect("spawn loom fault-switch subprocess");
          let stdout = String::from_utf8_lossy(&ran.stdout);
          let stderr = String::from_utf8_lossy(&ran.stderr);
          if !stdout.contains("running 1 test") {
            failures.lock().unwrap().push(format!(
              "subprocess for `{case}` did not match exact test name!\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
          } else if ran.status.success() {
            failures.lock().unwrap().push(format!(
              "fault switch `{case}` was not caught by loom!\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ));
            eprintln!("NOT CAUGHT: `{case}` in {:.2?}: {stderr}", started.elapsed());
          } else {
            let why = stderr
              .lines()
              .skip_while(|line| !line.contains("panicked at"))
              .take(2)
              .collect::<Vec<_>>()
              .join(" ");
            eprintln!("loom fault `{case}` caught in {:.2?}: {why}", started.elapsed());
          }
        }
      });
    }
  });

  let failures = failures.into_inner().unwrap();
  assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
