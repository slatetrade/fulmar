use super::{BodyWriter, Exchange, INLINE_BODY_LIMIT, Responder, ServerConnection};
use crate::Options;
use fulmar_net::NetStream;
use fulmar_proto::{Body, BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Response, StatusCode};
use h2_proto::{H2Error, StreamId};
use http_sim::{
  Plan,
  h2::{H2Client, ScriptControl},
  link,
};
use std::{
  future::Future,
  pin::{Pin, pin},
  task::{Context, Poll, Waker},
};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = agnostic_net::tokio::TcpStream;

/// A connection whose handshake is done.
fn connect(seed: u64, options: &Options) -> (ServerConnection<TokioNet>, H2Client) {
  let (client_end, server_end) = link(seed, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, options).unwrap();
  let mut client = H2Client::new(client_end);
  step_client(&mut client);
  pump(&mut server, &mut client);
  (server, client)
}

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
  let options = Options::server().with_max_concurrent_streams(100);
  let (mut server, mut client) = connect(seed, &options);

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

/// Reads a body to its end, at once or piece by piece, and says how long it was.
async fn read(mut body: Body, at_once: bool) -> Result<usize, Error> {
  if at_once {
    return body.collect(usize::MAX).await.map(|all| all.len());
  }
  let mut length = 0;
  while let Some(data) = body.data().await {
    length += data?.len();
  }
  Ok(length)
}

/// How far a reader comes when it is polled once.
fn step_reader(
  reader: Pin<&mut impl Future<Output = Result<usize, Error>>>,
) -> Poll<Result<usize, ErrorKind>> {
  let mut cx = Context::from_waker(Waker::noop());
  reader
    .poll(&mut cx)
    .map(|end| end.map_err(|error| error.kind()))
}

/// The answer is whole before anybody has begun to read, so the body is given up. Its writer is
/// still there, and with it what the connection keeps of the exchange.
#[tokio::test(start_paused = true)]
async fn a_first_read_behind_a_whole_answer_ends() {
  for (is_whole, at_once) in [(false, false), (false, true), (true, false), (true, true)] {
    let (mut server, mut client) = connect(73_003, &Options::server());
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/", &[], false)
      .unwrap();
    client.push_data(sid, vec![b'x'; INLINE_BODY_LIMIT + 1], is_whole);
    let (request, responder) = pull(&mut server, &mut client).into_parts();
    pump(&mut server, &mut client);

    let head = Response::new(StatusCode::NO_CONTENT).map_body(|_| ());
    let _writer = responder.start(head, BodyLength::Unknown).await.unwrap();
    let mut reader = pin!(read(request.into_body(), at_once));
    assert_eq!(step_reader(reader.as_mut()), Poll::Pending);
    pump(&mut server, &mut client);
    assert_eq!(
      step_reader(reader.as_mut()),
      Poll::Ready(Err(ErrorKind::Closed)),
      "whole: {is_whole}, at once: {at_once}"
    );
  }
}

/// The client gives up a request that has arrived whole, before anybody has begun to read. The
/// first read says so, and does not find an empty body.
#[tokio::test(start_paused = true)]
async fn a_first_read_behind_a_reset_fails() {
  for at_once in [false, true] {
    let (mut server, mut client) = connect(73_004, &Options::server());
    let body = vec![b'x'; INLINE_BODY_LIMIT + 1];
    let sid = client
      .send_request("POST", "http", "sim.test", "/", &[], body, None)
      .unwrap();
    let (request, _responder) = pull(&mut server, &mut client).into_parts();
    pump(&mut server, &mut client);
    client.reset_stream(sid, H2Error::Cancel).unwrap();
    step_client(&mut client);
    pump(&mut server, &mut client);

    let reader = pin!(read(request.into_body(), at_once));
    assert_eq!(
      step_reader(reader),
      Poll::Ready(Err(ErrorKind::Reset)),
      "at once: {at_once}"
    );
  }
}

/// Tables stay warm across a short pause between bursts and shrink once a connection has had no
/// open stream for one second.
#[tokio::test(start_paused = true)]
async fn burst_pause_burst_keeps_tables_warm_then_idle_second_shrinks() {
  use std::time::Duration;

  let (mut server, mut client) = connect(73_005, &Options::server());
  assert!(server.inner.owner.engine.tables_shrunk);

  let run_burst = |server: &mut ServerConnection<TokioNet>, client: &mut H2Client| {
    let sids: Vec<_> = (0..20).map(|_| request(client, "GET")).collect();
    step_client(client);
    let mut responders = Vec::with_capacity(sids.len());
    for _ in 0..sids.len() {
      let (_, responder) = pull(server, client).into_parts();
      responders.push(responder);
    }
    for responder in responders {
      server
        .respond(responder, Response::new(StatusCode::OK).with_body("ok"))
        .unwrap();
    }
    pump(server, client);
    for sid in sids {
      let stream = client.stream(sid).expect("burst reply");
      assert_eq!(stream.status(), Some("200"));
      assert_eq!(stream.data, b"ok");
      assert!(stream.end_stream);
    }
  };

  run_burst(&mut server, &mut client);
  assert!(!server.inner.owner.engine.tables_shrunk);
  assert!(server.inner.owner.ports().slots_capacity() >= 20);
  assert!(server.inner.owner.engine.streams.capacities().0 >= 20);

  // Short pause (< 1 s): tables remain warm.
  tokio::time::advance(Duration::from_millis(200)).await;
  pump(&mut server, &mut client);
  assert!(!server.inner.owner.engine.tables_shrunk);
  assert!(server.inner.owner.ports().slots_capacity() >= 20);
  assert!(server.inner.owner.engine.streams.capacities().0 >= 20);

  // Second burst runs on the warm tables and resets the idle timer.
  run_burst(&mut server, &mut client);
  tokio::time::advance(Duration::from_millis(900)).await;
  pump(&mut server, &mut client);
  assert!(!server.inner.owner.engine.tables_shrunk);
  assert!(server.inner.owner.ports().slots_capacity() >= 20);

  // Reaching 1 second without open streams shrinks both engine and port tables.
  tokio::time::advance(Duration::from_millis(200)).await;
  pump(&mut server, &mut client);
  assert!(server.inner.owner.engine.tables_shrunk);
  assert_eq!(server.inner.owner.ports().slots_capacity(), 0);
  assert_eq!(server.inner.owner.engine.streams.capacities(), (0, 0));
}

/// Draining an omitted response body (`HEAD`, `204`, `304`) stops at 64 pieces or 32 KiB per
/// stream per round and puts the stream key back into `hub.pulls` for the next round.
#[tokio::test(start_paused = true)]
async fn omit_feed_bounds_pieces_and_bytes_per_round_and_requeues_in_pulls() {
  for (method, status, seed) in [
    ("HEAD", StatusCode::OK, 73_006),
    ("GET", StatusCode::NO_CONTENT, 73_007),
    ("GET", StatusCode::NOT_MODIFIED, 73_008),
  ] {
    let (mut server, mut client) = connect(seed, &Options::server());
    let _sid = request(&mut client, method);
    let (_, responder) = pull(&mut server, &mut client).into_parts();
    let key = responder.inner.key;

    let (mut tx, body) = Body::channel(256 * 1024);
    server
      .respond(responder, Response::new(status).with_body(body))
      .unwrap();

    // Piece bound: 100 chunks of 16 octets -> first round drains 64 and requeues `key` in `pulls`,
    // second round drains the remaining 36 and leaves `pulls` empty.
    let small = Bytes::copy_from_slice(&[b'p'; 16]);
    for _ in 0..100 {
      tx.send(small.clone()).await.unwrap();
    }
    let mut pulled = Vec::new();
    server.inner.owner.hub().pulls.take(&mut pulled);
    assert!(
      pulled.contains(&key),
      "{method}/{status}: channel send must wake stream key in pulls"
    );

    let now = (server.inner.owner.hub().clock)();
    {
      let parts = server.inner.owner.parts_mut();
      assert!(parts.ports.feed(key, now, parts.engine, parts.wake));
    }
    pulled.clear();
    server.inner.owner.hub().pulls.take(&mut pulled);
    assert_eq!(
      pulled,
      vec![key],
      "{method}/{status}: hitting 64-piece limit must requeue key into hub.pulls"
    );
    {
      let parts = server.inner.owner.parts_mut();
      assert!(parts.ports.feed(key, now, parts.engine, parts.wake));
    }
    pulled.clear();
    server.inner.owner.hub().pulls.take(&mut pulled);
    assert!(
      pulled.is_empty(),
      "{method}/{status}: remaining 36 pieces must finish in the second round"
    );

    // Byte bound: 12 chunks of 4 KiB (48 KiB > 32 KiB, 12 < 64) -> first round drains 8 chunks
    // (32 KiB) and requeues `key` in `pulls`, second round drains the remaining 4 chunks (16 KiB).
    let four_k = Bytes::from(vec![b'b'; 4 * 1024]);
    for _ in 0..12 {
      tx.send(four_k.clone()).await.unwrap();
    }
    pulled.clear();
    server.inner.owner.hub().pulls.take(&mut pulled);
    assert!(pulled.contains(&key));

    {
      let parts = server.inner.owner.parts_mut();
      assert!(parts.ports.feed(key, now, parts.engine, parts.wake));
    }
    pulled.clear();
    server.inner.owner.hub().pulls.take(&mut pulled);
    assert_eq!(
      pulled,
      vec![key],
      "{method}/{status}: hitting 32 KiB limit must requeue key into hub.pulls"
    );
    {
      let parts = server.inner.owner.parts_mut();
      assert!(parts.ports.feed(key, now, parts.engine, parts.wake));
    }
    pulled.clear();
    server.inner.owner.hub().pulls.take(&mut pulled);
    assert!(
      pulled.is_empty(),
      "{method}/{status}: remaining 16 KiB must finish in the second round"
    );

    tx.finish(None);
    pump(&mut server, &mut client);
  }
}

/// Saturating past `u64::MAX` in `ServerBodyWriter::send` counts as an exact-length overrun and
/// resets the stream with `INTERNAL_ERROR`.
#[tokio::test(start_paused = true)]
async fn body_writer_checked_add_overflow_counts_as_overrun() {
  let (mut server, mut client) = connect(73_009, &Options::server());
  let sid = request(&mut client, "GET");
  let (_, responder) = pull(&mut server, &mut client).into_parts();
  let mut writer = responder
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Exact(u64::MAX),
    )
    .await
    .unwrap();
  pump(&mut server, &mut client);

  writer.inner.sent = u64::MAX - 2;
  let err = writer
    .send(Bytes::copy_from_slice(b"abc"))
    .await
    .expect_err("checked_add overflow must be treated as overrun");
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert!(writer.send(Bytes::new()).await.is_err());
  assert!(writer.finish(None).await.is_err());

  pump(&mut server, &mut client);
  let st = client.stream(sid).expect("stream");
  assert_eq!(st.reset_code, Some(H2Error::InternalError));
  assert!(st.data.is_empty());
}
