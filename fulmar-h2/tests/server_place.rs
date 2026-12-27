#![cfg(feature = "tokio")]

use fulmar_h2::{BodyWriter, Options, Responder, ServerConnection};
use fulmar_net::NetStream;
use fulmar_proto::{Body, BodyLength, BodySource, Bytes, ConnectInfo, Error, Response, StatusCode};
use h2_proto::{H2Error, StreamId};
use http_sim::{
  Plan,
  h2::{H2Client, ScriptControl},
  link,
};
use std::{
  future::Future,
  pin::pin,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = agnostic_net::tokio::TcpStream;

fn step_client(client: &mut H2Client) {
  let mut cx = Context::from_waker(Waker::noop());
  let mut run = pin!(client.run_script(|_, _| ScriptControl::Continue));
  let _ = run.as_mut().poll(&mut cx);
}

fn pump(server: &mut ServerConnection<TokioNet>, client: &mut H2Client) {
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..4 {
    assert!(
      server.poll_next_request(&mut cx).is_pending(),
      "unexpected request dispatched"
    );
    step_client(client);
  }
}

fn pull(server: &mut ServerConnection<TokioNet>, client: &mut H2Client) -> fulmar_h2::Exchange {
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..16 {
    step_client(client);
    match server.poll_next_request(&mut cx) {
      Poll::Ready(Ok(Some(exchange))) => return exchange,
      Poll::Pending => {}
      other => panic!("expected a request, got {other:?}"),
    }
  }
  panic!("request was not dispatched");
}

fn request(client: &mut H2Client, method: &str) -> StreamId {
  client
    .send_request(method, "http", "sim.test", "/", &[], Vec::new(), None)
    .unwrap()
}

fn setup(seed: u64) -> (ServerConnection<TokioNet>, H2Client) {
  let (client_end, server_end) = link(seed, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(None));
  let options = Options::server().with_max_concurrent_streams(100);
  let mut server = ServerConnection::<TokioNet>::new(stream, &options).unwrap();
  let mut client = H2Client::new(client_end);
  step_client(&mut client);
  pump(&mut server, &mut client);
  (server, client)
}

fn refused(server: &mut ServerConnection<TokioNet>, client: &mut H2Client, method: &str) {
  let sid = request(client, method);
  step_client(client);
  pump(server, client);
  assert_eq!(
    client.stream(sid).and_then(|stream| stream.reset_code),
    Some(H2Error::RefusedStream),
    "the 101st handler must be refused as unprocessed"
  );
}

fn reused(server: &mut ServerConnection<TokioNet>, client: &mut H2Client) {
  pump(server, client);
  let mut fresh = Vec::new();
  for _ in 0..100 {
    let sid = request(client, "GET");
    let (_, responder) = pull(server, client).into_parts();
    fresh.push((sid, responder));
  }
  for (sid, responder) in fresh {
    server
      .respond(responder, Response::new(StatusCode::OK).with_body("reused"))
      .unwrap();
    pump(server, client);
    let answer = client.stream(sid).expect("follow-up response");
    assert_eq!(answer.status(), Some("200"));
    assert_eq!(answer.data, b"reused");
    assert!(answer.end_stream);
  }
}

#[tokio::test(start_paused = true)]
async fn a_reset_responder_holds_its_place() {
  let (mut server, mut client) = setup(71_001);
  let mut responders: Vec<Responder> = Vec::new();
  for _ in 0..100 {
    let sid = request(&mut client, "GET");
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    responders.push(responder);
    client.reset_stream(sid, H2Error::Cancel).unwrap();
    step_client(&mut client);
    pump(&mut server, &mut client);
  }
  refused(&mut server, &mut client, "GET");
  drop(responders);
  reused(&mut server, &mut client);
}

async fn writers_hold_their_places(reset_after_head: bool) {
  let (mut server, mut client) = setup(71_002 + u64::from(reset_after_head));
  let mut writers: Vec<BodyWriter> = Vec::new();
  for _ in 0..100 {
    let sid = request(&mut client, "GET");
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    let writer = responder
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    writers.push(writer);
    if reset_after_head {
      pump(&mut server, &mut client);
      assert_eq!(client.stream(sid).and_then(|s| s.status()), Some("200"));
    }
    client.reset_stream(sid, H2Error::Cancel).unwrap();
    step_client(&mut client);
    pump(&mut server, &mut client);
  }
  refused(&mut server, &mut client, "GET");
  drop(writers);
  reused(&mut server, &mut client);
}

#[tokio::test(start_paused = true)]
async fn a_writer_reset_before_the_head_holds_its_place() {
  writers_hold_their_places(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_client_cannot_pile_up_handlers() {
  writers_hold_their_places(true).await;
}

#[tokio::test(start_paused = true)]
async fn heads_that_never_end() {
  let (mut server, mut client) = setup(71_004);
  let mut writers = Vec::new();
  for _ in 0..100 {
    let sid = request(&mut client, "HEAD");
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    let writer = responder
      .start(
        Response::new(StatusCode::OK)
          .with_field("content-length", "5000000000")
          .unwrap()
          .map_body(|_| ()),
        BodyLength::Exact(5_000_000_000),
      )
      .await
      .unwrap();
    writers.push(writer);
    pump(&mut server, &mut client);
    let answer = client.stream(sid).expect("HEAD answer");
    assert_eq!(answer.status(), Some("200"));
    assert_eq!(answer.header("content-length"), Some(&b"5000000000"[..]));
    assert!(answer.headers_end_stream);
    assert!(answer.data.is_empty());
  }
  refused(&mut server, &mut client, "HEAD");
  drop(writers);
  reused(&mut server, &mut client);
}

struct PendingSource {
  polls: Arc<AtomicUsize>,
  abandoned: Arc<AtomicUsize>,
}

impl BodySource for PendingSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    self.polls.fetch_add(1, Ordering::SeqCst);
    Poll::Pending
  }

  fn length(&self) -> BodyLength {
    BodyLength::Exact(5_000_000_000)
  }

  fn abandon(self: Box<Self>) {
    self.abandoned.fetch_add(1, Ordering::SeqCst);
  }
}

#[tokio::test(start_paused = true)]
async fn a_head_leaves_the_source_alone() {
  let (mut server, mut client) = setup(71_005);
  for (method, status, expected) in [
    ("HEAD", StatusCode::OK, "200"),
    ("GET", StatusCode::NO_CONTENT, "204"),
    ("GET", StatusCode::NOT_MODIFIED, "304"),
  ] {
    let sid = request(&mut client, method);
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    let polls = Arc::new(AtomicUsize::new(0));
    let abandoned = Arc::new(AtomicUsize::new(0));
    let body = Body::from_source(Box::new(PendingSource {
      polls: Arc::clone(&polls),
      abandoned: Arc::clone(&abandoned),
    }));
    let response = Response::new(status)
      .with_field("content-length", "5000000000")
      .unwrap()
      .with_body(body);
    let mut cx = Context::from_waker(Waker::noop());
    let mut respond = pin!(responder.respond(response));
    let mut result = respond.as_mut().poll(&mut cx);
    for _ in 0..4 {
      if result.is_ready() {
        break;
      }
      pump(&mut server, &mut client);
      result = respond.as_mut().poll(&mut cx);
    }
    assert!(
      matches!(result, Poll::Ready(Ok(()))),
      "{method} {expected} must not wait on its source"
    );
    assert_eq!(
      polls.load(Ordering::SeqCst),
      0,
      "{method} {expected} polled its source"
    );
    assert_eq!(
      abandoned.load(Ordering::SeqCst),
      1,
      "{method} {expected} must abandon its source once"
    );
    pump(&mut server, &mut client);
    let answer = client.stream(sid).expect("response head");
    assert_eq!(answer.status(), Some(expected));
    assert!(answer.headers_end_stream);
    assert!(answer.data.is_empty());
    if method == "HEAD" {
      assert_eq!(answer.header("content-length"), Some(&b"5000000000"[..]));
    }
  }
}

#[tokio::test(start_paused = true)]
async fn pending_sources_keep_their_places_after_reset() {
  let (mut server, mut client) = setup(71_007);
  let polls = Arc::new(AtomicUsize::new(0));
  let abandoned = Arc::new(AtomicUsize::new(0));
  let mut responses = Vec::new();
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..100 {
    let sid = request(&mut client, "GET");
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    let source = PendingSource {
      polls: Arc::clone(&polls),
      abandoned: Arc::clone(&abandoned),
    };
    let mut response = Box::pin(
      responder
        .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(source)))),
    );
    assert!(response.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    assert_eq!(client.stream(sid).and_then(|s| s.status()), Some("200"));
    client.reset_stream(sid, H2Error::Cancel).unwrap();
    step_client(&mut client);
    pump(&mut server, &mut client);
    responses.push(response);
  }
  assert_eq!(polls.load(Ordering::SeqCst), 100);
  refused(&mut server, &mut client, "GET");
  drop(responses);
  assert_eq!(abandoned.load(Ordering::SeqCst), 100);
  reused(&mut server, &mut client);
}
