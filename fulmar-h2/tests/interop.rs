#![cfg(feature = "tokio")]

//! HTTP/2 client interoperability tests against `nghttpd`, `nginx`, and Go `net/http`.
//!
//! Marked `#[ignore]` because they expect the three servers started by
//! `.github/workflows/h2-interop.yml` on `127.0.0.1:8081`, `8082`, and `8083`.

use fulmar_h2::{ClientConnection, Options};
use fulmar_net::NetStream;
use fulmar_proto::{ConnectInfo, Request, StatusCode};
use std::net::SocketAddr;

type TokioNet = agnostic_net::tokio::Net;

async fn connect_h2(
  port: u16,
) -> (
  ClientConnection,
  tokio::task::JoinHandle<Result<(), fulmar_proto::Error>>,
) {
  let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
  let tcp = <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::connect(addr)
    .await
    .expect("connect interop server");
  let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
  let (conn, driver) =
    ClientConnection::new::<TokioNet>(stream, &Options::client()).expect("ClientConnection::new");
  let handle = tokio::spawn(driver);
  (conn, handle)
}

async fn run_small_and_hundred(conn: &ClientConnection, port: u16) {
  let base = format!("http://127.0.0.1:{port}");

  // Single GET /small -> "hello"
  let resp = conn
    .send_request(Request::get(&format!("{base}/small")).unwrap())
    .await
    .expect("GET /small");
  assert_eq!(resp.status(), StatusCode::OK);
  let body = resp.into_body().collect(64).await.expect("collect /small");
  assert_eq!(body, b"hello");

  // 100 concurrent GET /small requests over the same connection
  let mut tasks = Vec::with_capacity(100);
  for _ in 0..100usize {
    let c = conn.clone();
    let uri = format!("{base}/small");
    tasks.push(tokio::spawn(async move {
      let resp = c
        .send_request(Request::get(&uri).unwrap())
        .await
        .expect("concurrent GET /small");
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(64).await.expect("collect");
      assert_eq!(body, b"hello");
    }));
  }
  for t in tasks {
    t.await.expect("concurrent task");
  }
}

async fn run_echo_one_million(conn: &ClientConnection, port: u16, expected_trailer: &[u8]) {
  let payload: Vec<u8> = (0..1_000_000usize)
    .map(|i| ((i * 31) % 251) as u8)
    .collect();
  let uri = format!("http://127.0.0.1:{port}/echo");
  let resp = conn
    .send_request(Request::post(&uri).unwrap().with_body(payload.clone()))
    .await
    .expect("POST /echo 1_000_000");
  assert_eq!(resp.status(), StatusCode::OK);

  let mut body = resp.into_body();
  let mut got = Vec::with_capacity(payload.len());
  while let Some(chunk) = body.data().await {
    got.extend_from_slice(&chunk.expect("echo chunk"));
  }
  assert_eq!(got.len(), payload.len());
  assert_eq!(got, payload);

  let trailers = body.trailers().expect("expected x-count trailer");
  assert_eq!(trailers.get("x-count"), Some(expected_trailer));
}

#[tokio::test]
#[ignore = "requires nghttpd on 127.0.0.1:8081"]
async fn nghttpd() {
  let (conn, driver) = connect_h2(8081).await;
  run_small_and_hundred(&conn, 8081).await;
  run_echo_one_million(&conn, 8081, b"1").await;
  conn.shutdown();
  drop(conn);
  driver.await.expect("driver join").expect("driver ok");
}

#[tokio::test]
#[ignore = "requires ci/h2_echo.go on 127.0.0.1:8083"]
async fn go_net_http() {
  let (conn, driver) = connect_h2(8083).await;
  run_small_and_hundred(&conn, 8083).await;
  run_echo_one_million(&conn, 8083, b"1000000").await;
  conn.shutdown();
  drop(conn);
  driver.await.expect("driver join").expect("driver ok");
}

#[tokio::test]
#[ignore = "requires nginx on 127.0.0.1:8082"]
async fn nginx() {
  let (conn, driver) = connect_h2(8082).await;
  run_small_and_hundred(&conn, 8082).await;
  conn.shutdown();
  drop(conn);
  driver.await.expect("driver join").expect("driver ok");
}
