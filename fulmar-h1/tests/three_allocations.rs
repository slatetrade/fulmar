#![cfg(feature = "tokio")]

//! Proves that a warm HTTP/1.1 keep-alive GET exchange with a 400-byte response
//! performs exactly three heap allocations from `send_request` through `collect`:
//! the response fields' text buffer, the response fields' index, and the
//! collected body vector.

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use fulmar_h1::{ClientConnection, ClientOptions, ConnectInfo, NetStream, Request};
use fulmar_proto::StatusCode;
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  future::Future,
  io,
  pin::{Pin, pin},
  task::{Context, Poll, Waker},
};

type TokioNet = agnostic_net::tokio::Net;

/// Zero-allocation in-memory stream that serves `response` immediately once an
/// HTTP/1.1 request head (`\r\n\r\n`) has been written.
struct ReadyStream {
  response: Vec<u8>,
  pos: usize,
  ready: bool,
  crlf_stage: u8,
}

impl ReadyStream {
  fn new(response: Vec<u8>) -> Self {
    Self {
      response,
      pos: 0,
      ready: false,
      crlf_stage: 0,
    }
  }
}

impl AsyncRead for ReadyStream {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if !this.ready {
      return Poll::Pending;
    }
    let rem = &this.response[this.pos..];
    let n = rem.len().min(buf.len());
    buf[..n].copy_from_slice(&rem[..n]);
    this.pos += n;
    if this.pos >= this.response.len() {
      this.ready = false;
      this.pos = 0;
    }
    Poll::Ready(Ok(n))
  }
}

impl AsyncWrite for ReadyStream {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    for &b in buf {
      this.crlf_stage = match (this.crlf_stage, b) {
        (0, b'\r') => 1,
        (1, b'\n') => 2,
        (2, b'\r') => 3,
        (3, b'\n') => {
          this.ready = true;
          this.pos = 0;
          0
        }
        (_, b'\r') => 1,
        _ => 0,
      };
    }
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
    Poll::Pending => panic!("synchronous ReadyStream exchange unexpectedly yielded Pending"),
  }
}

#[test]
fn three_allocations() {
  let expected_body = vec![b'z'; 400];
  let mut wire_response =
    b"HTTP/1.1 200 OK\r\ncontent-length: 400\r\ncontent-type: text/plain\r\n\r\n".to_vec();
  wire_response.extend_from_slice(&expected_body);

  let stream = NetStream::boxed(ReadyStream::new(wire_response), ConnectInfo::new(None));
  let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());

  // Warm up thread-local window buffers and output queue across two exchanges.
  for path in ["/one", "/two"] {
    let req = Request::get(&format!("http://example.com{path}")).unwrap();
    let resp = poll_sync(conn.send_request(req)).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = poll_sync(resp.into_body().collect(4096)).unwrap();
    assert_eq!(body, expected_body);
  }

  // Construct the third request outside the measured span.
  let req3 = Request::get("http://example.com/three").unwrap();

  let (blocks, (status, body)) = common::allocations(|| {
    let resp = poll_sync(conn.send_request(req3)).unwrap();
    let status = resp.status();
    let body = poll_sync(resp.into_body().collect(4096)).unwrap();
    (status, body)
  });

  assert_eq!(status, StatusCode::OK);
  assert_eq!(body, expected_body);
  assert_eq!(
    blocks, 3,
    "expected 3 allocations (fields text, fields index, collect vec), got {blocks}"
  );
}
