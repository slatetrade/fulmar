#![cfg(feature = "smol")]

//! Smol runtime integration tests for `fulmar-h1` client driver.

mod common;

use fulmar_h1::{ClientConnection, ClientOptions, ConnectInfo, NetStream, Request};
use std::{
  io::{Read, Write},
  net::TcpListener as StdTcpListener,
  thread,
};

type SmolNet = agnostic_net::smol::Net;

#[test]
fn spoiled() {
  smol::block_on(common::run_spoiled::<SmolNet>());
}

#[test]
fn upgrade_switches_or_not() {
  smol::block_on(common::run_upgrade_switches_or_not::<SmolNet>());
}

#[test]
fn against_hyper() {
  smol::block_on(common::run_against_hyper::<SmolNet>());
}

#[test]
fn dropped_without_a_runtime() {
  let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
  let addr = listener.local_addr().expect("local_addr");

  let peer = thread::spawn(move || {
    let (mut stream, _) = listener.accept().expect("accept");
    let mut buf = [0u8; 512];
    let _ = stream.read(&mut buf);
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\npartial");
    let _ = stream.flush();
    let _ = stream.read(&mut buf);
  });

  let (conn, body) = smol::block_on(async move {
    let tcp = <agnostic_net::smol::TcpStream as agnostic_net::TcpStream>::connect(addr)
      .await
      .expect("smol connect");
    let mut conn = ClientConnection::<SmolNet>::new(
      NetStream::plain(tcp, ConnectInfo::new(None)),
      &ClientOptions::new(),
    );
    let resp = conn
      .send_request(Request::get(&format!("http://{addr}/drop")).unwrap())
      .await
      .expect("send_request");
    (conn, resp.into_body())
  });

  // Drop body and connection on a plain thread outside `smol::block_on`.
  thread::spawn(move || {
    drop(body);
    drop(conn);
  })
  .join()
  .expect("drop on plain thread must not panic");

  peer.join().expect("peer thread");
}
