//! Counts heap allocations on a warm pooled GET over loopback.
//!
//! The tenth GET on one connection, from `send_request` to the end of `collect`, must allocate
//! at most 3 blocks: the response fields text, the response fields index, and `collect`'s `Vec`.

#![cfg(feature = "tokio")]

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use fulmar_http::{ClientOptions, Request, StatusCode, tokio::ClientHandle};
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

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();

  #[cfg(feature = "decompress")]
  let options = ClientOptions::new().with_decompress(false);
  #[cfg(not(feature = "decompress"))]
  let options = ClientOptions::new();
  let client = ClientHandle::new(options).unwrap();
  let url = format!("http://{addr}/");

  // Warm up connection, pool slot, janitor, thread-local window buffers, and runtime parker.
  for _ in 0..9 {
    let req = Request::get(&url).unwrap();
    let body = rt.block_on(async {
      let resp = client.send_request(req).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      resp.into_body().collect(4096).await.unwrap()
    });
    assert_eq!(body.len(), 400);
  }

  // Let any pool janitor wakeup from the final warm-up park settle before measuring.
  rt.block_on(async {
    for _ in 0..4 {
      tokio::time::sleep(std::time::Duration::ZERO).await;
      tokio::task::yield_now().await;
    }
  });

  let tenth = Request::get(&url).unwrap();
  let (blocks, body) = common::allocations(|| {
    rt.block_on(async {
      let resp = client.send_request(tenth).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      resp.into_body().collect(4096).await.unwrap()
    })
  });

  assert_eq!(body.len(), 400);
  assert_eq!(
    blocks, 3,
    "expected exactly 3 allocations on the tenth warm GET, got {blocks}"
  );

  drop(client);
  server.join().unwrap();
}

#[cfg(feature = "h2")]
#[test]
fn h2_exchange_into_parts_does_not_allocate() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, Response, Version,
    tokio::{ServerConnection, ServerOptions},
  };
  use std::net::{IpAddr, Ipv4Addr, SocketAddr};

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();

  rt.block_on(async {
    let listener =
      agnostic_net::tokio::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let client_opts = ClientOptions::new()
      .with_versions(&[Version::H2])
      .with_h2_prior_knowledge(true);
    let client = ClientHandle::new(client_opts).unwrap();
    let url = format!("http://{addr}/unboxed");

    let client_task = tokio::spawn(async move {
      let resp = client
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      resp.into_body().collect(1024).await.unwrap()
    });

    let (tcp, _) = listener.accept().await.unwrap();
    let server_opts = ServerOptions::new(AcceptorOptions::new()).unwrap();
    let mut conn = ServerConnection::accept(tcp, &server_opts).await.unwrap();
    assert_eq!(conn.version(), Version::H2);

    let exchange = conn.next_request().await.unwrap().unwrap();
    let (blocks, (request, responder)) = common::allocations(|| exchange.into_parts());
    assert_eq!(request.head().path(), "/unboxed");
    assert_eq!(
      blocks, 0,
      "HTTP/2 Exchange::into_parts must not allocate a boxed responder (got {blocks})"
    );

    conn
      .drive_with(responder.respond(Response::new(StatusCode::OK).with_body("ok")))
      .await
      .unwrap();
    conn.shutdown();
    while conn.next_request().await.unwrap().is_some() {}

    assert_eq!(client_task.await.unwrap(), b"ok");
  });
}
