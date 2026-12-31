//! Early data through the driver: handles of an attempt that goes on, and connections that come
//! with their first request.

use super::{
  SERVER_NAME,
  server::{ONE_WAY, SimServerHarness, bounded},
  sim::{SimSocket, SimUdp},
};
use crate::{
  ClientConnection, ClientOptions, Connecting, EarlyData, Limits, ServerConnection, ServerEndpoint,
  ServerOptions, engine::ClientConfig,
};
use ::tokio::{
  spawn,
  task::JoinHandle,
  time::{Instant, sleep},
};
use core::{
  future::{Future, poll_fn},
  pin::{Pin, pin},
  task::Poll,
  time::Duration,
};
use fulmar_proto::{ErrorKind, Request, Response, RetryClass, SendError, StatusCode, pool::Shared};
use quic_sim::Plan;
use std::{net::SocketAddr, sync::Arc};

const SECOND: Duration = Duration::from_secs(1);

/// A server that takes early data, and a client that has its tickets.
struct Early {
  env: SimServerHarness,
  endpoint: ServerEndpoint,
  client: Arc<ClientConfig>,
}

impl Early {
  fn start(seed: u64, limits: Limits) -> Self {
    let (env, endpoint, driver) = SimServerHarness::start(seed, |certs| {
      ServerOptions::new(certs.server.clone())
        .with_limits(limits)
        .with_early_data(EarlyData::SafeOnly)
    });
    drop(spawn(driver));
    let options = ClientOptions::new(env.certs.client.clone()).with_early_data(true);
    let client = ClientConfig::new(options).unwrap();
    Self {
      env,
      endpoint,
      client,
    }
  }

  fn dial(&mut self) -> (Connecting<SimUdp>, SocketAddr) {
    let at = self.env.next_client_addr();
    let io = SimSocket::bind(self.env.world.clone(), at);
    let config = self.client.clone();
    let attempt = Connecting::with_socket(self.env.server_addr, SERVER_NAME, config, io);
    (attempt, at)
  }

  /// An attempt that has sent its first packets, and may send early data.
  async fn dial_early(&mut self) -> (Connecting<SimUdp>, ClientConnection, SocketAddr) {
    let (mut attempt, at) = self.dial();
    assert!(attempt.early().is_none(), "it has not begun");
    assert!(poll_once(&mut attempt).await.is_pending());
    let early = attempt.early().expect("a ticket that allows it");
    (attempt, early, at)
  }

  /// A connection that brings two tickets, and ends.
  async fn get_tickets(&mut self) {
    let (attempt, _) = self.dial();
    let (client, driver) = bounded(attempt).await.unwrap();
    let driver = spawn(driver);
    let conn = bounded(self.endpoint.accept()).await.unwrap();
    // They come right behind the handshake.
    sleep(4 * ONE_WAY).await;
    drop(client);
    bounded(driver).await.unwrap().unwrap();
    sleep(SECOND).await;
    drop(conn);
  }

  /// Whether a connection waits to be accepted.
  async fn has_another(&mut self) -> bool {
    poll_once(pin!(self.endpoint.accept())).await.is_ready()
  }
}

async fn poll_once<F: Future + Unpin>(mut future: F) -> Poll<F::Output> {
  poll_fn(|cx| Poll::Ready(Pin::new(&mut future).poll(cx))).await
}

/// Sends a request over a connection, and goes on.
fn send(over: &ClientConnection, request: Request) -> JoinHandle<Result<Response, SendError>> {
  let over = over.clone();
  spawn(async move { over.send_request(request).await })
}

fn get() -> Request {
  Request::get("https://localhost/").unwrap()
}

fn marked() -> Request {
  get().with_early_data(true)
}

/// Answers the next request, and tells whether it was early, and whether it names a TLS session.
async fn serve_one(conn: &mut ServerConnection) -> (bool, bool) {
  let exchange = bounded(conn.next_request()).await.unwrap().unwrap();
  let said = (exchange.is_early(), exchange.info().tls().is_some());
  let (_, responder) = exchange.into_parts();
  let response = Response::new(StatusCode::OK);
  bounded(responder.respond(response)).await.unwrap();
  said
}

fn said(failed: &SendError) -> (ErrorKind, RetryClass) {
  (failed.error().kind(), failed.error().retry_class())
}

/// Neither the last early handle that goes before the handshake is over, nor one that goes behind
/// it, ends the connection. The last handle of all does.
#[::tokio::test(start_paused = true)]
async fn an_early_handle_ends_nothing() {
  let mut early = Early::start(9_201, Limits::server());
  early.get_tickets().await;
  for go_before in [true, false] {
    let (mut attempt, first, _) = early.dial_early().await;
    let mut handles = vec![first.clone(), attempt.early().unwrap(), first];
    for handle in &handles {
      assert!(!handle.is_open(), "the handshake goes on");
      assert!(handle.info().tls().is_none());
    }
    if go_before {
      handles.clear();
    }
    let (client, driver) = bounded(&mut attempt).await.unwrap();
    assert!(attempt.early().is_none(), "it has ended");
    let driver = spawn(driver);
    let mut conn = bounded(early.endpoint.accept()).await.unwrap();
    assert!(handles.iter().all(ClientConnection::is_open));
    handles.clear();

    sleep(SECOND).await;
    assert!(client.is_open(), "gone before: {go_before}");
    let answer = send(&client, get());
    assert_eq!(serve_one(&mut conn).await, (false, true));
    let answer = bounded(answer).await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(client.info().tls().is_some());
    drop((client, answer));
    bounded(driver).await.unwrap().unwrap();
    assert!(bounded(conn.next_request()).await.unwrap().is_none());
  }
  early.env.stop_pump();
}

/// A request in early data brings its connection along before the handshake is over, and the
/// connection does not come a second time. Who the client is, is said with its later requests.
#[::tokio::test(start_paused = true)]
async fn the_connection_comes_with_its_first_request() {
  let mut early = Early::start(9_202, Limits::server());
  early.get_tickets().await;
  let (attempt, handle, _) = early.dial_early().await;
  let since = Instant::now();
  let first = send(&handle, marked());
  let second = send(&handle, marked());
  let attempt = spawn(attempt);

  let mut conn = bounded(early.endpoint.accept()).await.unwrap();
  assert!(conn.info().tls().is_none());
  assert_eq!(serve_one(&mut conn).await, (true, false));
  assert_eq!(serve_one(&mut conn).await, (true, false));
  assert!(since.elapsed() < 2 * ONE_WAY, "{:?}", since.elapsed());
  let (client, driver) = bounded(attempt).await.unwrap().unwrap();
  let driver = spawn(driver);
  for answer in [first, second] {
    let answer = bounded(answer).await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
  }

  sleep(SECOND).await;
  assert!(!early.has_another().await, "it came twice");
  // A marked request behind the handshake is one like any other.
  for request in [marked(), get()] {
    let answer = send(&client, request);
    assert_eq!(serve_one(&mut conn).await, (false, true));
    let answer = bounded(answer).await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
  }
  assert!(conn.info().tls().is_none(), "it says what it said");
  drop((client, handle));
  bounded(driver).await.unwrap().unwrap();
  assert!(bounded(conn.next_request()).await.unwrap().is_none());
  early.env.stop_pump();
}

/// The client is never heard again behind its first flight. The request was given out, and its
/// connection ends with the handshake. It keeps its place until somebody has taken it, so no more
/// of them wait than the server may have.
#[::tokio::test(start_paused = true)]
async fn an_early_connection_that_dies() {
  let mut early = Early::start(9_203, Limits::server().with_max_connections(4));
  let server = early.endpoint.handle();
  // The first one brings two tickets, and every other one more than it takes.
  for _ in 0..3 {
    early.get_tickets().await;
  }
  for _ in 0..4 {
    let (mut attempt, handle, at) = early.dial_early().await;
    let mut sending = pin!(handle.send_request(marked()));
    assert!(poll_once(sending.as_mut()).await.is_pending());
    assert!(poll_once(&mut attempt).await.is_pending());
    let to = early.env.server_addr;
    sleep(2 * ONE_WAY).await;
    let silence = Plan::new().with_down(true);
    let mut world = early.env.world.lock().unwrap();
    world.net.set_plan_between(at, to, silence);
  }
  // Behind the clock of every handshake.
  sleep(60 * SECOND).await;
  assert_eq!(server.stats().connections(), 4);
  let (attempt, _) = early.dial();
  assert!(bounded(attempt).await.is_err(), "there is no place");

  for _ in 0..4 {
    let mut conn = bounded(early.endpoint.accept()).await.unwrap();
    let exchange = bounded(conn.next_request()).await.unwrap();
    assert!(exchange.expect("it was given out").is_early());
    assert!(bounded(conn.next_request()).await.is_err(), "it has ended");
  }
  assert!(!early.has_another().await);
  sleep(SECOND).await;
  assert_eq!(server.stats().connections(), 0);
  let (attempt, _) = early.dial();
  assert!(bounded(attempt).await.is_ok(), "there is a place again");
  early.env.stop_pump();
}

/// What the caller hears if the attempt ends before the request has gone out, and behind that.
#[::tokio::test(start_paused = true)]
async fn a_moment_too_late() {
  #[derive(Debug, Clone, Copy)]
  enum Ends {
    /// Before the request is given to the handle.
    BeforeThePush,
    /// Before the owner of the connection has looked for it.
    BeforeTheOwnerLooks,
    /// While it waits for the handshake, as it has no mark.
    WhileItWaits,
    /// When it has left.
    Behind,
  }
  let mut early = Early::start(9_204, Limits::server());
  for (ends, class) in [
    (Ends::BeforeThePush, RetryClass::Unprocessed),
    (Ends::BeforeTheOwnerLooks, RetryClass::Unprocessed),
    (Ends::WhileItWaits, RetryClass::Unprocessed),
    (Ends::Behind, RetryClass::Unknown),
  ] {
    early.get_tickets().await;
    let (mut attempt, handle, _) = early.dial_early().await;
    let request = match ends {
      Ends::WhileItWaits => get(),
      _ => marked(),
    };
    let failed = if matches!(ends, Ends::BeforeThePush) {
      drop(attempt);
      bounded(handle.send_request(request)).await
    } else {
      let mut sending = pin!(handle.send_request(request));
      assert!(poll_once(sending.as_mut()).await.is_pending());
      if !matches!(ends, Ends::BeforeTheOwnerLooks) {
        assert!(poll_once(&mut attempt).await.is_pending());
      }
      drop(attempt);
      bounded(sending).await
    };
    let failed = failed.unwrap_err();
    assert_eq!(said(&failed), (ErrorKind::Closed, class), "{ends:?}");
    assert!(failed.into_parts().1.is_some(), "{ends:?}: it comes back");
    sleep(SECOND).await;
  }
  early.env.stop_pump();
}
