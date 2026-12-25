//! Counts heap allocations on a warm pooled blocking GET over loopback.
//!
//! The tenth GET on one connection, from `send_request` to the end of `collect`, must allocate
//! exactly 3 blocks: the response fields text, the response fields index, and `collect`'s `Vec`.

#![cfg(feature = "blocking")]

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use fulmar_http::{ClientOptions, Request, StatusCode, blocking::Client};
use std::{
  io::{Read, Write},
  net::TcpListener,
  thread,
};

#[test]
fn three_allocations() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let mut response_bytes =
    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 400\r\n\r\n".to_vec();
  response_bytes.extend_from_slice(&[b'a'; 400]);

  let server = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    for _ in 0..10 {
      let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0, "client closed before tenth request");
        buf.extend_from_slice(&tmp[..n]);
      };
      buf.drain(..head_end);
      sock.write_all(&response_bytes).unwrap();
      sock.flush().unwrap();
    }
    // Keep the connection open until the client drops it after measurement.
    while matches!(sock.read(&mut tmp), Ok(n) if n > 0) {}
  });

  #[cfg(feature = "decompress")]
  let options = ClientOptions::new().with_decompress(false);
  #[cfg(not(feature = "decompress"))]
  let options = ClientOptions::new();
  let client = Client::new(options).unwrap();
  let url = format!("http://{addr}/");

  // Warm up connection, pool slot, thread-local window buffers, and lazy expiry sweep.
  for _ in 0..9 {
    let req = Request::get(&url).unwrap();
    let resp = client.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(4096).unwrap();
    assert_eq!(body.len(), 400);
  }

  let tenth = Request::get(&url).unwrap();
  let (blocks, body) = common::allocations(|| {
    let resp = client.send_request(tenth).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    resp.into_body().collect(4096).unwrap()
  });

  assert_eq!(body.len(), 400);
  assert_eq!(
    blocks, 3,
    "expected exactly 3 allocations on the tenth warm GET, got {blocks}"
  );

  drop(client);
  server.join().unwrap();
}
