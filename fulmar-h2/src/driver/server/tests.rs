use super::{BodyWriter, Exchange, Responder, ServerConnection};
use crate::Options;
use fulmar_net::NetStream;
use fulmar_proto::{BodyLength, Bytes, ConnectInfo, Response, StatusCode};
use h2_proto::StreamId;
use http_sim::{
  Plan,
  h2::{H2Client, ScriptControl},
  link,
};
use std::{
  future::Future,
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

fn pump(server: &mut ServerConnection<TokioNet>, client: &mut H2Client) {
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..4 {
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_client(client);
  }
}

fn pull(server: &mut ServerConnection<TokioNet>, client: &mut H2Client) -> Exchange {
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..16 {
    step_client(client);
    match server.poll_next_request(&mut cx) {
      Poll::Ready(Ok(Some(exchange))) => return exchange,
      Poll::Pending => {}
      other => panic!("expected a request, got {other:?}"),
    }
  }
  panic!("request was refused or not dispatched");
}

fn request(client: &mut H2Client, method: &str) -> StreamId {
  client
    .send_request(method, "http", "sim.test", "/", &[], Vec::new(), None)
    .unwrap()
}

async fn a_finished_writer_releases_its_place(method: &str, seed: u64) {
  let (client_end, server_end) = link(seed, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(None));
  let options = Options::server().with_max_concurrent_streams(100);
  let mut server = ServerConnection::<TokioNet>::new(stream, &options).unwrap();
  let mut client = H2Client::new(client_end);
  step_client(&mut client);
  pump(&mut server, &mut client);

  let mut writers: Vec<(StreamId, BodyWriter)> = Vec::new();
  for _ in 0..100 {
    let sid = request(&mut client, method);
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    let mut writer = responder
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    writer.send(Bytes::copy_from_slice(b"x")).await.unwrap();
    pump(&mut server, &mut client);
    let answer = client.stream(sid).expect("response head");
    assert_eq!(answer.status(), Some("200"));
    assert_eq!(answer.end_stream, method == "HEAD");
    assert_eq!(answer.reset_code, None);
    writers.push((sid, writer));
  }

  let mut replacements: Vec<(StreamId, Responder)> = Vec::new();
  let mut cx = Context::from_waker(Waker::noop());
  for (sid, writer) in &mut writers {
    // Finish the channel while retaining the writer, as between finish and its drop.
    let sender = writer.inner.sender.as_mut().unwrap();
    sender.send(Bytes::new()).await.unwrap();
    writer.inner.sender.take().unwrap().finish(None);
    writer.inner.clean = true;

    for _ in 0..16 {
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_client(&mut client);
      if client.stream(*sid).is_some_and(|answer| answer.end_stream) {
        break;
      }
    }
    let answer = client.stream(*sid).expect("finished response");
    assert!(answer.end_stream);
    assert_eq!(answer.reset_code, None);
    if method == "HEAD" {
      assert!(answer.data.is_empty());
    } else {
      assert_eq!(answer.data, b"x");
    }

    let next_sid = request(&mut client, "GET");
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    replacements.push((next_sid, responder));
  }

  drop(writers);
  pump(&mut server, &mut client);
  for (sid, responder) in replacements {
    server
      .respond(responder, Response::new(StatusCode::OK).with_body("ok"))
      .unwrap();
    pump(&mut server, &mut client);
    let answer = client.stream(sid).expect("replacement response");
    assert_eq!(answer.status(), Some("200"));
    assert_eq!(answer.data, b"ok");
    assert!(answer.end_stream);
    assert_eq!(answer.reset_code, None);
  }
  assert_eq!(server.stats().refused(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_finished_streaming_writer_releases_its_place() {
  a_finished_writer_releases_its_place("GET", 73_001).await;
}

#[tokio::test(start_paused = true)]
async fn a_finished_omitted_writer_releases_its_place() {
  a_finished_writer_releases_its_place("HEAD", 73_002).await;
}
