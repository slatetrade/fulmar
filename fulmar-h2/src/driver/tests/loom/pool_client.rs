//! Exhaustive concurrency model of a pooled client observing a failed request answer while the
//! connection transitions out of `Open` (`Stage::Draining`).
//!
//! Uses the real client [`Engine`], [`Ports`], [`Hub`], [`Reply`], and [`step_hand_over`] so that
//! removing the `publish_hub` call ahead of `hand_over` fails this model under `loom`.

use crate::{
  Options,
  driver::{
    client::{Command, Open, OpenBody},
    owner::{DriverRole, Hub, Published, step_hand_over},
    ports::{Answer, OpenMode, Ports},
  },
  engine::{Client, Engine, Stage},
};
use fulmar_net::Change;
use fulmar_proto::{
  BodyLength, Bytes, ConnectInfo, ErrorKind, Request, RetryClass,
  mux::{Lock, Reply, Threads},
};
use loom::{future::block_on, sync::Arc, thread};
use std::{
  future::poll_fn,
  sync::{Arc as StdArc, OnceLock, atomic::Ordering},
  task::Waker,
  time::Instant,
};

/// Empty server `SETTINGS` frame completing the client handshake.
const SERVER_SETTINGS: &[u8] = b"\0\0\0\x04\0\0\0\0\0";

/// Server `GOAWAY` (`last_stream_id = 1`, `NO_ERROR`), leaving stream 1 open while failing stream 3.
const GOAWAY_LAST_1: &[u8] = b"\0\0\x08\x07\0\0\0\0\0\0\0\0\x01\0\0\0\0";

#[derive(Clone, Copy, Debug)]
enum CloseCause {
  /// Peer sends `GOAWAY(last_stream_id = 1, NO_ERROR)` while stream 1 and stream 3 are open.
  PeerGoAway,
  /// Local `shutdown()` fails a queued request while stream 1 remains open.
  LocalShutdown,
}

fn now() -> Instant {
  static START: OnceLock<Instant> = OnceLock::new();
  *START.get_or_init(Instant::now)
}

fn open_get(uri: &str, reply: Arc<Reply<Answer<Threads>, Threads>>) -> Command<Threads> {
  let (head, _body, options) = Request::get(uri).unwrap().into_parts();
  Command::Open(Box::new(Open {
    head,
    length: BodyLength::Exact(0),
    body: OpenBody::Known {
      data: Bytes::new(),
      trailers: None,
    },
    options,
    deadline: None,
    reply,
    mode: OpenMode::Request,
    orig_head: None,
  }))
}

fn run_case(cause: CloseCause) {
  let (max_streams, expected_kind) = match cause {
    CloseCause::PeerGoAway => (2, ErrorKind::Closed),
    CloseCause::LocalShutdown => (1, ErrorKind::ShutDown),
  };

  let options = Options::client().with_max_concurrent_streams(max_streams);
  let mut engine = Box::new(Engine::<Client, Bytes>::new(&options, now()).unwrap());
  let mut published = Published {
    open: engine.is_open(),
    free: engine.free_streams(),
    queued: engine.queued(),
  };
  let hub = Arc::new(Hub::<Client, Threads>::new(
    published,
    options.max_queued(),
    options.limits().send_high_water(),
    engine.stats(),
    StdArc::new(ConnectInfo::new(None)),
    now,
    || None,
  ));
  let mut ports = Ports::<Threads>::new(options.stream_window(), options.timeouts().body());
  let mut was_low = false;
  let mut handles_gone = false;
  let mut wake: Vec<Waker> = Vec::new();

  // Complete server initial SETTINGS so the connection is `Stage::Open`.
  {
    let info = &hub.info;
    engine
      .receive(now(), SERVER_SETTINGS, |item| ports.on_item(item, info))
      .unwrap();
    ports.apply_notes(now(), &mut engine);
  }
  assert_eq!(engine.stage(), Stage::Open);

  // Open stream 1 (kept in flight so the connection enters `Draining`, not `Closed`) and a
  // second request whose reply the caller thread polls concurrently with `step_hand_over`.
  let reply1 = Reply::<Answer<Threads>, Threads>::new();
  let reply2 = Reply::<Answer<Threads>, Threads>::new();
  let _ = <Client as DriverRole<Threads>>::handle_command(
    open_get("http://sim.test/stay-open", Arc::clone(&reply1)),
    now(),
    &mut engine,
    &mut ports,
    &hub,
    &mut handles_gone,
    &mut wake,
  );
  let _ = <Client as DriverRole<Threads>>::handle_command(
    open_get("http://sim.test/will-fail", Arc::clone(&reply2)),
    now(),
    &mut engine,
    &mut ports,
    &hub,
    &mut handles_gone,
    &mut wake,
  );
  let (_, closed) = step_hand_over(
    &mut engine,
    &mut ports,
    &hub,
    &mut published,
    &mut was_low,
    handles_gone,
    now(),
    &mut wake,
  );
  assert!(!closed);
  assert!(hub.open.load(Ordering::Acquire));

  // Transition the engine to `Stage::Draining` and record the failure of request 2 in `ports`.
  match cause {
    CloseCause::PeerGoAway => {
      let info = &hub.info;
      engine
        .receive(now(), GOAWAY_LAST_1, |item| ports.on_item(item, info))
        .unwrap();
      ports.apply_notes(now(), &mut engine);
    }
    CloseCause::LocalShutdown => {
      engine.shutdown(now());
      let info = &hub.info;
      engine
        .handle_deadline(now(), |item| ports.on_item(item, info))
        .unwrap();
      ports.apply_notes(now(), &mut engine);
    }
  }
  assert_eq!(engine.stage(), Stage::Draining);
  assert!(!engine.is_open());

  // Caller thread (pool client) polls request 2 and checks connection state as soon as the
  // failed answer becomes visible.
  let caller_hub = Arc::clone(&hub);
  let caller_reply = Arc::clone(&reply2);
  let caller = thread::spawn(move || {
    let answer = block_on(poll_fn(|cx| caller_reply.poll_take(cx)));
    let err = match answer {
      Ok(_) => panic!("request 2 must fail when connection drains"),
      Err(err) => err,
    };
    assert_eq!(err.error().kind(), expected_kind);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert!(
      !caller_hub.open.load(Ordering::Acquire),
      "caller saw a failed answer while hub still reported open"
    );
    assert_eq!(
      caller_hub.free.load(Ordering::Acquire),
      0,
      "caller saw a failed answer while free_streams was still non-zero"
    );
    let state = caller_hub.change.with(|told| told.state);
    assert_eq!(
      state,
      Change::NotOpen,
      "caller saw a failed answer while change state was still {state:?}"
    );
  });

  // Owner thread runs Step 5 (`step_hand_over`), which must publish closed hub state before
  // delivering request 2's failed answer through `Reply::put`.
  let (_, closed) = step_hand_over(
    &mut engine,
    &mut ports,
    &hub,
    &mut published,
    &mut was_low,
    handles_gone,
    now(),
    &mut wake,
  );
  assert!(!closed, "stream 1 is still open so connection is draining");

  caller.join().unwrap();
}

#[test]
fn failed_answer_always_sees_closed_connection() {
  for cause in [CloseCause::PeerGoAway, CloseCause::LocalShutdown] {
    let started = Instant::now();
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound.get_or_insert(2);
    builder.check(move || {
      // The engine needs more stack than `loom` gives to a thread by itself.
      let owner = thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || run_case(cause))
        .unwrap();
      owner.join().unwrap();
    });
    eprintln!(
      "loom pool_client {cause:?} ok in {:.3}s",
      started.elapsed().as_secs_f64()
    );
  }
}
