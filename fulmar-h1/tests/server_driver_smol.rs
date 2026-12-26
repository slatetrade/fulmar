#![cfg(feature = "smol")]

//! Smol runtime loopback and drop integration tests for `fulmar-h1`'s server driver.

mod server_common;

use agnostic_net::TcpListener as _;
use fulmar_h1::{ConnectInfo, Net, NetStream, ServerConnection, ServerOptions};
use fulmar_proto::{BodyLength, Response, StatusCode};
use std::{
  io::Write,
  net::{Ipv4Addr, SocketAddr, TcpStream as StdTcpStream},
  thread,
};

type SmolNet = agnostic_net::smol::Net;

#[test]
fn two_tasks_echo() {
  smol::block_on(server_common::run_two_tasks_echo::<SmolNet, _>(|fut| {
    smol::spawn(fut).detach();
  }));
}

#[test]
fn an_abort_is_seen_at_once() {
  smol::block_on(server_common::run_an_abort_is_seen_at_once::<SmolNet>());
}

#[test]
fn against_hyper() {
  smol::block_on(server_common::run_against_hyper::<SmolNet>());
}

#[test]
fn dropped_without_a_runtime() {
  let (conn, req, writer) = smol::block_on(async move {
    let listener = <SmolNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let peer = thread::spawn(move || {
      let mut sock = StdTcpStream::connect(addr).expect("connect");
      let _ = sock
        .write_all(b"POST /drop HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\nhello");
      let _ = sock.flush();
    });

    let (tcp, peer_addr) = listener.accept().await.expect("accept");
    let mut conn = ServerConnection::<SmolNet>::new(
      NetStream::plain(tcp, ConnectInfo::new(peer_addr)),
      &ServerOptions::new(),
    );
    let ex = conn
      .next_request()
      .await
      .expect("next_request")
      .expect("exchange");
    let (req, resp) = ex.into_parts();
    let writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(100),
      )
      .await
      .expect("start");
    peer.join().expect("peer");
    (conn, req, writer)
  });

  // Drop body, writer, and connection on a plain thread outside `smol::block_on`.
  thread::spawn(move || {
    drop(req);
    drop(writer);
    drop(conn);
  })
  .join()
  .expect("drops on a plain thread must not panic");
}
