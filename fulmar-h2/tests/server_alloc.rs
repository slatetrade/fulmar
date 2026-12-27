#![cfg(feature = "tokio")]

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use fulmar_h2::{Options, ServerConnection};
use fulmar_net::NetStream;
use fulmar_proto::{ConnectInfo, Response, StatusCode};
use http_sim::{
  Plan,
  h2::{H2Client, ScriptControl},
  link,
};
use std::{
  future::Future,
  io::Write as _,
  pin::pin,
  task::{Context, Poll, Waker},
};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = agnostic_net::tokio::TcpStream;

fn step_client(client: &mut H2Client) {
  let mut cx = Context::from_waker(Waker::noop());
  let mut run = pin!(client.run_script(|_, _| ScriptControl::Continue));
  let _ = run.as_mut().poll(&mut cx);
}

#[tokio::test(start_paused = true)]
async fn warm_server_exchange_allocations() {
  let (client_end, server_end) = link(71_006, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(client_end);
  let mut cx = Context::from_waker(Waker::noop());
  step_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  for iteration in 0..10 {
    let sid = client
      .send_request("GET", "http", "sim.test", "/warm", &[], Vec::new(), None)
      .unwrap();
    step_client(&mut client);
    let response = Response::new(StatusCode::OK).with_body(vec![b'a'; 400]);
    let Poll::Ready(Ok(Some(exchange))) = server.poll_next_request(&mut cx) else {
      panic!("warm request must arrive");
    };
    let (_, responder) = exchange.into_parts();
    if iteration % 2 == 0 {
      assert!(server.poll_next_request(&mut cx).is_pending());
      responder.respond(response).await.unwrap();
    } else {
      server.respond(responder, response).unwrap();
    }
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_client(&mut client);
    let answer = client.stream(sid).expect("warm response");
    assert_eq!(answer.data, vec![b'a'; 400]);
    assert!(answer.end_stream);
    assert!(server.poll_next_request(&mut cx).is_pending());
  }

  let sid = client
    .send_request("GET", "http", "sim.test", "/warm", &[], Vec::new(), None)
    .unwrap();
  step_client(&mut client);
  let response = Response::new(StatusCode::OK).with_body(vec![b'a'; 400]);
  let (async_blocks, ()) = common::allocations(|| {
    let Poll::Ready(Ok(Some(exchange))) = server.poll_next_request(&mut cx) else {
      panic!("measured request must arrive");
    };
    assert!(server.poll_next_request(&mut cx).is_pending());
    let (_, responder) = exchange.into_parts();
    let mut respond = pin!(responder.respond(response));
    assert!(matches!(
      respond.as_mut().poll(&mut cx),
      Poll::Ready(Ok(()))
    ));
    assert!(server.poll_next_request(&mut cx).is_pending());
  });
  step_client(&mut client);
  let answer = client.stream(sid).expect("measured response");
  assert_eq!(answer.data, vec![b'a'; 400]);
  assert!(answer.end_stream);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let sid = client
    .send_request("GET", "http", "sim.test", "/warm", &[], Vec::new(), None)
    .unwrap();
  step_client(&mut client);
  let response = Response::new(StatusCode::OK).with_body(vec![b'a'; 400]);
  let (direct_blocks, ()) = common::allocations(|| {
    let Poll::Ready(Ok(Some(exchange))) = server.poll_next_request(&mut cx) else {
      panic!("measured request must arrive");
    };
    let (_, responder) = exchange.into_parts();
    server.respond(responder, response).unwrap();
    assert!(server.poll_next_request(&mut cx).is_pending());
  });
  step_client(&mut client);
  let answer = client.stream(sid).expect("measured response");
  assert_eq!(answer.data, vec![b'a'; 400]);
  assert!(answer.end_stream);

  writeln!(
    std::io::stdout().lock(),
    "warm server exchange allocations: async={async_blocks}, direct={direct_blocks}"
  )
  .unwrap();
}
