#![cfg(feature = "tokio")]

//! Proves that a warm HTTP/1.1 keep-alive server exchange (from `next_request`
//! through `respond` with a 400-byte body) performs exactly three heap
//! allocations on the third request: the request fields' text buffer, the
//! request fields' index, and its target buffer.

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use fulmar_h1::{ConnectInfo, NetStream, ServerConnection, ServerOptions};
use fulmar_proto::{Body, Bytes, Response, StatusCode};
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  future::Future,
  io,
  pin::{Pin, pin},
  task::{Context, Poll, Waker},
};

type TokioNet = agnostic_net::tokio::Net;

/// Zero-allocation in-memory stream holding three pre-buffered GET requests and
/// accepting all outbound writes synchronously.
struct ThreeGetsStream {
  input: Vec<u8>,
  pos: usize,
}

impl ThreeGetsStream {
  fn new(input: Vec<u8>) -> Self {
    Self { input, pos: 0 }
  }
}

impl AsyncRead for ThreeGetsStream {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    let rem = &this.input[this.pos..];
    if rem.is_empty() {
      return Poll::Pending;
    }
    let n = rem.len().min(buf.len());
    buf[..n].copy_from_slice(&rem[..n]);
    this.pos += n;
    Poll::Ready(Ok(n))
  }
}

impl AsyncWrite for ThreeGetsStream {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

fn poll_sync<F: Future>(future: F) -> F::Output {
  let mut future = pin!(future);
  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  match future.as_mut().poll(&mut cx) {
    Poll::Ready(output) => output,
    Poll::Pending => panic!("synchronous ThreeGetsStream exchange unexpectedly yielded Pending"),
  }
}

fn run_three_allocations() {
  let wire_requests = concat!(
    "GET /one HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench/1\r\n\r\n",
    "GET /two HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench/1\r\n\r\n",
    "GET /three HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench/1\r\n\r\n",
  )
  .as_bytes()
  .to_vec();

  let stream = NetStream::boxed(ThreeGetsStream::new(wire_requests), ConnectInfo::new(None));
  let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
  let body_bytes = Bytes::from(vec![b'z'; 400]);

  // Warm up thread-local windows, date cache, and output queue on requests 1 and 2.
  for expected_path in ["/one", "/two"] {
    let ex = poll_sync(conn.next_request())
      .expect("next_request")
      .expect("exchange");
    assert_eq!(ex.request().head().path(), expected_path);
    let (_req, resp) = ex.into_parts();
    let answer = Response::new(StatusCode::OK).with_body(Body::full(body_bytes.clone()));
    poll_sync(resp.respond(answer)).expect("respond");
  }

  // Construct the third response outside the measured span.
  let answer3 = Response::new(StatusCode::OK).with_body(Body::full(body_bytes));

  let (blocks, path) = common::allocations(|| {
    let ex = poll_sync(conn.next_request())
      .expect("next_request 3")
      .expect("exchange 3");
    let (req, resp) = ex.into_parts();
    poll_sync(resp.respond(answer3)).expect("respond 3");
    req.head().path() == "/three"
  });

  assert!(path);
  assert_eq!(
    blocks, 3,
    "expected 3 allocations (fields text, fields index, target buffer), got {blocks}"
  );
}

#[test]
fn three_allocations() {
  run_three_allocations();
}

#[cfg(feature = "websocket")]
#[test]
fn a_request_that_names_nothing_costs_nothing() {
  run_three_allocations();
}
