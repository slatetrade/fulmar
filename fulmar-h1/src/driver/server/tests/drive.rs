//! Tests for driving an exchange while work is running.

use super::super::{
  core::{BodyState, Clock, Turn, WriterState},
  futures::ServerConnInner,
};
use crate::{driver::sync, engine::InputFor};
use fulmar_net::NetStream;
use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, Limits, Response, RetryClass, StatusCode, Timeouts,
};
use futures_util::io::AsyncReadExt as _;
use http_sim::{Caller, End, Plan, Trace, link};
use std::{
  future::{Future, pending, ready},
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::Instant,
};

type TokioTcp = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpStream;
type TestConnection = ServerConnInner<TokioTcp, CountingClock>;
type AnswerFuture = Pin<Box<dyn Future<Output = Result<(), Error>>>>;

struct CountingClock {
  now: Instant,
  calls: Arc<AtomicUsize>,
}

impl Clock for CountingClock {
  fn now(&self) -> Instant {
    self.calls.fetch_add(1, Ordering::SeqCst);
    self.now
  }

  fn poll(&mut self, _cx: &mut Context<'_>, _now: Instant, _deadline: Option<Instant>) -> Poll<()> {
    Poll::Pending
  }
}

fn connection(end: End) -> (TestConnection, Arc<AtomicUsize>) {
  let calls = Arc::new(AtomicUsize::new(0));
  let clock = CountingClock {
    now: Instant::now(),
    calls: Arc::clone(&calls),
  };
  let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
  (
    ServerConnInner::new(stream, &Limits::server(), &Timeouts::server(), clock),
    calls,
  )
}

async fn queued_answer() -> (Caller, TestConnection, AnswerFuture, Trace) {
  let (client, server) = link(41_001, Plan::new().with_buffer(128));
  let trace = server.trace();
  let mut caller = Caller::new(client);
  let (mut conn, _) = connection(server);
  caller
    .send(b"GET /queued HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let (_, responder) = conn.next_request().await.unwrap().unwrap();
  let mut answer: AnswerFuture =
    Box::pin(responder.respond(Response::new(StatusCode::OK).with_body(vec![b'x'; 100])));
  let mut cx = Context::from_waker(Waker::noop());
  assert!(answer.as_mut().poll(&mut cx).is_pending());
  {
    let core = sync::lock(&conn.link.core);
    assert_eq!(core.turn, Turn::Out);
    assert_eq!(core.writer_state, WriterState::Complete);
    assert_eq!(core.engine.input_for(), InputFor::Head);
    assert!(core.output_waiting_bytes() > 0);
    // The automatic-output flag is separate from a queued final response.
    assert!(!core.engine.owes_output());
  }
  (caller, conn, answer, trace)
}

#[tokio::test(start_paused = true)]
async fn drive_with_skips_a_completed_exchange() {
  let (client, server) = link(41_002, Plan::new());
  let mut caller = Caller::new(client);
  let (mut conn, clock_calls) = connection(server);
  caller
    .send(b"GET /first HTTP/1.1\r\nHost: h\r\n\r\nGET /next HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let (request, responder) = conn.next_request().await.unwrap().unwrap();
  assert_eq!(request.head().path(), "/first");
  responder
    .respond(Response::new(StatusCode::OK).with_body("first"))
    .await
    .unwrap();
  {
    let core = sync::lock(&conn.link.core);
    assert_eq!(core.turn, Turn::Connection);
    assert_eq!(core.engine.input_for(), InputFor::Head);
    assert!(core.output_empty());
    assert_eq!(core.exchange_no, 1);
  }
  let before = clock_calls.load(Ordering::SeqCst);
  assert_eq!(conn.drive_with(ready(7)).await, 7);
  assert_eq!(
    clock_calls.load(Ordering::SeqCst),
    before,
    "settled ready work must not pump the connection"
  );
  assert_eq!(sync::lock(&conn.link.core).exchange_no, 1);
  let first = caller.answer(false).await.unwrap();
  assert_eq!(first.status(), 200);
  assert_eq!(first.body(), b"first");
  let (next, responder) = conn.next_request().await.unwrap().unwrap();
  assert_eq!(next.head().path(), "/next");
  responder
    .respond(Response::new(StatusCode::OK).with_body("next"))
    .await
    .unwrap();
  assert_eq!(caller.answer(false).await.unwrap().body(), b"next");
}

#[tokio::test(start_paused = true)]
async fn drive_with_flushes_a_queued_answer() {
  let (mut caller, mut conn, mut answer, trace) = queued_answer().await;
  let mut received = [0u8; 256];
  assert!(caller.end_mut().read(&mut received).await.unwrap() > 0);
  let before = trace.sent().len();
  conn.drive_with(ready(())).await;
  let sent = trace.sent();
  assert!(sent.len() > before, "queued answer was not flushed");
  assert!(sent.starts_with(b"HTTP/1.1 200 "));
  assert!(sent.ends_with(&[b'x'; 100]));
  answer.as_mut().await.unwrap();
}

struct TestWaker;

impl Wake for TestWaker {
  fn wake(self: Arc<Self>) {}
}

#[tokio::test(start_paused = true)]
async fn pending_work_drives_and_cancellation_clears_the_loop_waker() {
  let (mut caller, mut conn, mut answer, trace) = queued_answer().await;
  let mut received = [0u8; 256];
  assert!(caller.end_mut().read(&mut received).await.unwrap() > 0);
  let before = trace.sent().len();
  let woken = Arc::new(TestWaker);
  let waker = Waker::from(Arc::clone(&woken));
  let baseline = Arc::strong_count(&woken);
  let mut cx = Context::from_waker(&waker);
  let mut work = Box::pin(conn.drive_with(pending::<()>()));
  assert!(work.as_mut().poll(&mut cx).is_pending());
  assert!(
    trace.sent().len() > before,
    "pending work did not drive output"
  );
  assert!(Arc::strong_count(&woken) > baseline);
  drop(work);
  assert_eq!(Arc::strong_count(&woken), baseline);
  answer.as_mut().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn drive_with_finishes_drain_before_the_next_request() {
  let (client, server) = link(41_003, Plan::new());
  let mut caller = Caller::new(client);
  let (mut conn, _) = connection(server);
  caller
    .send(b"POST /first HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nab")
    .await
    .unwrap();
  let (request, responder) = conn.next_request().await.unwrap().unwrap();
  drop(request);
  responder
    .respond(Response::new(StatusCode::OK).with_body("first"))
    .await
    .unwrap();
  assert_eq!(
    sync::lock(&conn.link.core).engine.input_for(),
    InputFor::Drain
  );
  caller
    .send(b"cdGET /next HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  conn.drive_with(ready(())).await;
  {
    let core = sync::lock(&conn.link.core);
    assert_eq!(core.engine.input_for(), InputFor::Head);
    assert_eq!(core.exchange_no, 1);
  }
  assert_eq!(caller.answer(false).await.unwrap().body(), b"first");
  let (next, responder) = conn.next_request().await.unwrap().unwrap();
  assert_eq!(next.head().path(), "/next");
  responder
    .respond(Response::new(StatusCode::OK).with_body("next"))
    .await
    .unwrap();
  assert_eq!(caller.answer(false).await.unwrap().body(), b"next");
}

#[tokio::test(start_paused = true)]
async fn initial_and_partial_heads_still_go_through_the_pump() {
  let (client, server) = link(41_004, Plan::new());
  let mut caller = Caller::new(client);
  let (mut conn, clock_calls) = connection(server);
  let before = clock_calls.load(Ordering::SeqCst);
  conn.drive_with(ready(())).await;
  assert!(clock_calls.load(Ordering::SeqCst) > before);

  caller
    .send(b"GET /first HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let (_, responder) = conn.next_request().await.unwrap().unwrap();
  responder
    .respond(Response::new(StatusCode::OK).with_body("first"))
    .await
    .unwrap();
  caller
    .send(b"GET /partial HTTP/1.1\r\nHost:")
    .await
    .unwrap();
  {
    let mut next = Box::pin(conn.next_request());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(next.as_mut().poll(&mut cx).is_pending());
  }
  {
    let core = sync::lock(&conn.link.core);
    assert!(core.head_bytes_seen);
    assert_eq!(core.engine.input_for(), InputFor::Head);
  }
  let before = clock_calls.load(Ordering::SeqCst);
  conn.drive_with(ready(())).await;
  assert!(clock_calls.load(Ordering::SeqCst) > before);
  caller.send(b" h\r\n\r\n").await.unwrap();
  let (request, responder) = conn.next_request().await.unwrap().unwrap();
  assert_eq!(request.head().path(), "/partial");
  responder
    .respond(Response::new(StatusCode::OK).with_body("partial"))
    .await
    .unwrap();
  assert_eq!(caller.answer(false).await.unwrap().body(), b"first");
  assert_eq!(caller.answer(false).await.unwrap().body(), b"partial");
}

#[tokio::test(start_paused = true)]
async fn closed_failed_and_handed_over_states_do_not_skip() {
  let (client, server) = link(41_005, Plan::new());
  let mut caller = Caller::new(client);
  let (mut conn, clock_calls) = connection(server);
  caller
    .send(b"GET /first HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let (_, responder) = conn.next_request().await.unwrap().unwrap();
  responder
    .respond(Response::new(StatusCode::OK).with_body("first"))
    .await
    .unwrap();
  {
    let mut core = sync::lock(&conn.link.core);
    assert!(core.drive_is_settled());
    core.turn = Turn::Gone;
    assert!(!core.drive_is_settled());
    core.turn = Turn::Connection;
    core.io_failed = true;
    assert!(!core.drive_is_settled());
    core.io_failed = false;
    core.closed = true;
    assert!(!core.drive_is_settled());
    core.closed = false;
    core.peer_eof = true;
    assert!(!core.drive_is_settled());
    core.peer_eof = false;
    core.lent = 1;
    assert!(!core.drive_is_settled());
    core.lent = 0;
    let body = core.body_state;
    core.body_state = BodyState::Failed;
    assert!(!core.drive_is_settled());
    core.body_state = body;
    core.conn_error = Some(Error::new(ErrorKind::Io, RetryClass::Unknown));
    assert!(!core.drive_is_settled());
    core.conn_error = None;
    assert!(core.drive_is_settled());
  }
  conn.shutdown();
  let before = clock_calls.load(Ordering::SeqCst);
  conn.drive_with(ready(())).await;
  assert!(clock_calls.load(Ordering::SeqCst) > before);
}
