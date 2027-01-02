use super::{BodyWriter, Exchange, INLINE_BODY_LIMIT, Responder, ServerConnection};
use crate::{Options, engine::Stage};
use fulmar_net::NetStream;
use fulmar_proto::{
  Body, BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Fields, Limit, Response, StatusCode, Wait,
};
use h2_proto::{H2Error, Limits, StreamId};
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
  connect_to(seed, options, Limits::for_client())
}

/// [`connect`] to a client with these limits.
fn connect_to(
  seed: u64,
  options: &Options,
  limits: Limits,
) -> (ServerConnection<TokioNet>, H2Client) {
  let (client_end, server_end) = link(seed, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, options).unwrap();
  let mut client = H2Client::with_limits(client_end, limits);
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

/// The lists of the driver go back as well where the engine's tables have stayed small: here
/// behind many commands for one stream. Where nothing has grown no clock runs.
#[tokio::test(start_paused = true)]
async fn many_commands_for_one_stream_give_their_memory_back() {
  use std::time::Duration;

  let (mut server, mut client) = connect(73_024, &Options::server());
  for commands in [1, 50] {
    request(&mut client, "GET");
    let mut exchange = pull(&mut server, &mut client);
    for seconds in 0..commands {
      exchange.set_limit_for(Wait::Body, Some(Duration::from_secs(60 + seconds)));
    }
    pump(&mut server, &mut client);
    let (_, responder) = exchange.into_parts();
    server
      .respond(responder, Response::new(StatusCode::OK).with_body("ok"))
      .unwrap();
    pump(&mut server, &mut client);

    let owner = &server.inner.owner;
    assert!(owner.engine.streams.is_empty() && !owner.engine.has_grown());
    let has_grown = owner.buffer_capacities().iter().any(|&room| room > 8);
    assert_eq!(has_grown, commands == 50);
    assert_eq!(owner.engine.shrink.runs(), commands == 50);
  }

  for _ in 0..3 {
    tokio::time::advance(Duration::from_secs(1)).await;
    pump(&mut server, &mut client);
    let owner = &server.inner.owner;
    assert!(owner.buffer_capacities().iter().all(|&room| room <= 8));
    assert!(!owner.engine.shrink.runs());
  }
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

/// Polls `work` to its end, and moves both sides in between.
fn drive<T>(
  server: &mut ServerConnection<TokioNet>,
  client: &mut H2Client,
  work: impl Future<Output = T>,
) -> T {
  let mut cx = Context::from_waker(Waker::noop());
  let mut work = pin!(work);
  for _ in 0..64 {
    if let Poll::Ready(out) = work.as_mut().poll(&mut cx) {
      return out;
    }
    pump(server, client);
  }
  panic!("nothing moves any more");
}

/// A request with five octets and a trailer, with a `content-length` or without. Either they come
/// whole with the head, or only two of them do.
fn post(
  server: &mut ServerConnection<TokioNet>,
  client: &mut H2Client,
  is_whole: bool,
  is_declared: bool,
) -> (StreamId, Exchange) {
  let push_rest = |client: &mut H2Client, sid| {
    client.push_data(sid, b"llo".to_vec(), false);
    client.push_trailers(sid, vec![("x-tr".to_owned(), "1".to_owned())]);
  };
  let fields: &[_] = if is_declared {
    &[("content-length", "5")]
  } else {
    &[]
  };
  let sid = client
    .send_request_head("POST", "http", "sim.test", "/", fields, false)
    .unwrap();
  client.push_data(sid, b"he".to_vec(), false);
  if is_whole {
    push_rest(client, sid);
  }
  let exchange = pull(server, client);
  assert_eq!(exchange.inner.inlined.is_some(), is_whole);
  if !is_whole {
    push_rest(client, sid);
  }
  (sid, exchange)
}

/// Reads to the end, and gives the kind of the error that came instead.
async fn read_out(body: &mut Body) -> Option<ErrorKind> {
  while let Some(data) = body.data().await {
    if let Err(error) = data {
      return Some(error.kind());
    }
  }
  None
}

/// What a handler does with five octets under a limit of four, and the error that it meets. It
/// never answers.
async fn under_low_limit(case: &str, mut exchange: Exchange) -> Option<ErrorKind> {
  exchange.set_max_body(Some(4));
  match case {
    "unread" => None,
    "read" => read_out(exchange.request_mut().body_mut()).await,
    "raised" => {
      exchange.set_max_body(None);
      let body = exchange.request_mut().body_mut();
      let met = read_out(body).await;
      let trailers = body.trailers().expect("they come with the body");
      assert_eq!(trailers.get("x-tr"), Some(b"1".as_slice()));
      met
    }
    "raised too late" => {
      let met = read_out(exchange.request_mut().body_mut()).await;
      exchange.set_max_body(None);
      assert_eq!(read_out(exchange.request_mut().body_mut()).await, met);
      met
    }
    "collected" => {
      let (request, _responder) = exchange.into_parts();
      let error = request.into_body().collect(4).await.unwrap_err();
      Some(error.kind())
    }
    "discarded" => {
      let (request, _responder) = exchange.into_parts();
      let error = request.into_body().discard(4).await.unwrap_err();
      Some(error.kind())
    }
    "replaced" => {
      *exchange.request_mut().body_mut() = Body::from("mine");
      exchange.set_max_body(None);
      let data = exchange.request_mut().body_mut().data().await;
      assert_eq!(&data.unwrap().unwrap()[..], b"mine");
      None
    }
    other => unreachable!("{other}"),
  }
}

/// Whether a body comes whole with its head is a matter of its length and of time. A handler cannot
/// tell, so a limit that it sets has to do the same in both cases.
#[tokio::test(start_paused = true)]
async fn a_late_limit_does_the_same_to_a_whole_body_and_to_one_that_still_comes() {
  for (case, error, status) in [
    ("unread", None, "500"),
    ("read", Some(Limit::Body), "413"),
    ("raised", None, "500"),
    ("raised too late", Some(Limit::Body), "413"),
    ("collected", Some(Limit::Body), "413"),
    ("discarded", Some(Limit::Body), "413"),
    ("replaced", None, "500"),
  ] {
    for (is_whole, is_declared) in [(true, true), (true, false), (false, true), (false, false)] {
      let about = format!("{case}, whole: {is_whole}, declared: {is_declared}");
      let (error, status) = match case {
        // Whoever collects sees the declared length, and refuses it without asking for an octet.
        "collected" | "discarded" if is_declared => (Some(Limit::Collect), "500"),
        _ => (error, status),
      };
      let (mut server, mut client) = connect(73_021, &Options::server());
      let (sid, exchange) = post(&mut server, &mut client, is_whole, is_declared);
      let handler = under_low_limit(case, exchange);
      let met = drive(&mut server, &mut client, handler);
      assert_eq!(met, error.map(ErrorKind::Refused), "{about}");

      pump(&mut server, &mut client);
      let stream = client.stream(sid).expect("stream");
      assert_eq!(stream.status(), Some(status), "{about}");
    }
  }
}

/// A limit counts the whole body, also when it is set behind the first read.
#[tokio::test(start_paused = true)]
async fn a_limit_behind_the_first_read_counts_what_was_read_before() {
  let (mut server, mut client) = connect(73_022, &Options::server());
  let (sid, mut exchange) = post(&mut server, &mut client, true, true);
  let mut two = [0; 2];
  let read = exchange.request_mut().body_mut().read(&mut two).await;
  assert_eq!(read.unwrap(), 2);

  exchange.set_max_body(Some(4));
  let met = read_out(exchange.request_mut().body_mut()).await;
  assert_eq!(met, Some(ErrorKind::Refused(Limit::Body)));

  drop(exchange);
  pump(&mut server, &mut client);
  let stream = client.stream(sid).expect("stream");
  assert_eq!(stream.status(), Some("413"));
}

/// An empty send puts nothing on the wire, but it says whether somebody is still there.
#[tokio::test(start_paused = true)]
async fn an_empty_send_fails_behind_a_reset() {
  let (mut server, mut client) = connect(73_023, &Options::server());
  let sid = request(&mut client, "GET");
  let (_, responder) = pull(&mut server, &mut client).into_parts();
  let mut writer = responder
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Exact(3),
    )
    .await
    .unwrap();
  pump(&mut server, &mut client);
  writer.send(Bytes::new()).await.unwrap();

  client.reset_stream(sid, H2Error::Cancel).unwrap();
  pump(&mut server, &mut client);
  let error = writer.send(Bytes::new()).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Closed);
}

/// What the client got of an answer, but for the `date`.
fn received(client: &H2Client, sid: StreamId) -> String {
  let mut answer = client.stream(sid).expect("an answer").clone();
  assert!(answer.end_stream);
  answer.headers.retain(|field| field.name != b"date");
  format!("{answer:?}")
}

/// The engine sends an answer in one step where it can, and in its four calls otherwise. The
/// client gets the same, whoever gives the answer.
#[tokio::test(start_paused = true)]
async fn an_answer_is_the_same_in_one_step_and_in_four_calls() {
  for (method, status, len, has_trailers) in [
    ("GET", 200, 2, false),
    ("GET", 200, 0, false),
    ("GET", 200, 2, true),
    ("GET", 404, 20_000, false),
    ("GET", 204, 0, false),
    ("GET", 304, 0, false),
    ("HEAD", 200, 2, false),
    ("POST", 413, 2, false),
  ] {
    let mut seen = Vec::new();
    for (step_by_step, direct) in [(false, false), (false, true), (true, false), (true, true)] {
      let (mut server, mut client) = connect(73_030, &Options::server());
      server.inner.owner.engine.step_by_step = step_by_step;
      // The body of the `POST` is not there yet.
      let sid = client
        .send_request_head(method, "http", "sim.test", "/", &[], method != "POST")
        .unwrap();
      let (_, responder) = pull(&mut server, &mut client).into_parts();

      let mut body = Body::from(vec![b'x'; len]);
      if has_trailers {
        let mut trailers = Fields::new();
        trailers.append("x-end", b"1").unwrap();
        body = Body::full_with_trailers(vec![b'x'; len], trailers);
      }
      let response = Response::new(StatusCode::new(status).unwrap()).with_body(body);
      if direct {
        server.respond(responder, response).unwrap();
      } else {
        responder.respond(response).await.unwrap();
      }
      pump(&mut server, &mut client);
      assert!(server.inner.owner.engine.streams.is_empty());
      seen.push(received(&client, sid));
    }
    for other in &seen[1..] {
      assert_eq!(*other, seen[0], "{method} {status} {len}");
    }
  }
}

/// The long head of the second answer fits into the queue as long as the encoder's table has what
/// the first answer has put there. It is then no reason for a `500`.
#[tokio::test(start_paused = true)]
async fn a_long_head_goes_out_behind_another_one() {
  let limits = Limits::for_client().with_max_header_list_size(1 << 20);
  for step_by_step in [false, true] {
    let (mut server, mut client) = connect_to(73_033, &Options::server(), limits);
    server.inner.owner.engine.step_by_step = step_by_step;
    let fields = [("x-a", 2_500), ("x-b", 2_500), ("x-c", 61_000)];
    for count in [1, 3] {
      let sid = request(&mut client, "GET");
      let (_, responder) = pull(&mut server, &mut client).into_parts();
      let mut response = Response::new(StatusCode::OK).with_body(vec![b'x'; 4_096]);
      for &(name, len) in &fields[..count] {
        response = response.with_field(name, vec![b'~'; len]).unwrap();
      }
      server.respond(responder, response).unwrap();
      pump(&mut server, &mut client);

      let answer = client.stream(sid).expect("an answer");
      assert_eq!(answer.status(), Some("200"), "{step_by_step} {count}");
      assert_eq!(answer.data.len(), 4_096, "{step_by_step} {count}");
      assert!(answer.end_stream, "{step_by_step} {count}");
    }
  }
}

/// An answer that waits in the inbox goes ahead of the one of the connection's own task, and the
/// clocks know of both before the connection is polled again.
#[tokio::test(start_paused = true)]
async fn answers_reach_the_engine_before_the_next_turn() {
  for step_by_step in [false, true] {
    let (mut server, mut client) = connect(73_031, &Options::server());
    server.inner.owner.engine.step_by_step = step_by_step;
    let sids = [(); 2].map(|()| request(&mut client, "GET"));
    let [first, second] = [(); 2].map(|()| pull(&mut server, &mut client).into_parts().1);
    let response = |body| Response::new(StatusCode::OK).with_body(body);
    first.respond(response("first")).await.unwrap();
    server.respond(second, response("second")).unwrap();

    assert_eq!(server.inner.owner.parts_mut().ports.live, 0);
    let engine = &server.inner.owner.engine;
    assert_eq!(engine.streams.len(), if step_by_step { 2 } else { 0 });
    assert!(!engine.owes_settle && engine.conn_write.runs());
    assert_eq!(engine.idle.runs(), !step_by_step);

    pump(&mut server, &mut client);
    for (sid, body) in sids.into_iter().zip(["first", "second"]) {
      assert_eq!(client.stream(sid).unwrap().data, body.as_bytes());
    }
  }
}

/// The last answer arrives while the two sides still agree on the end, behind that, and when the
/// client has closed its side before.
#[tokio::test(start_paused = true)]
async fn the_last_answer_of_a_shutdown_arrives() {
  let mut cx = Context::from_waker(Waker::noop());
  for (is_agreed, client_ends) in [(false, false), (true, false), (true, true)] {
    for (body, direct) in [("", false), ("", true), ("bye", false), ("bye", true)] {
      for step_by_step in [false, true] {
        if step_by_step && client_ends && !body.is_empty() {
          // The four calls leave the body to the next turn, which reads the client's end first.
          continue;
        }
        let about = format!("{is_agreed} {client_ends} {body:?} {direct} {step_by_step}");
        let (mut server, mut client) = connect(73_032, &Options::server());
        server.inner.owner.engine.step_by_step = step_by_step;
        let sid = request(&mut client, "GET");
        let (_, responder) = pull(&mut server, &mut client).into_parts();
        server.shutdown();
        assert!(server.poll_next_request(&mut cx).is_pending());
        if is_agreed {
          pump(&mut server, &mut client);
        }
        assert_eq!(client.goaways().len(), if is_agreed { 2 } else { 0 });
        assert_eq!(server.inner.owner.engine.stage(), Stage::Draining);
        if client_ends {
          client.close().await.unwrap();
        }

        let response = Response::new(StatusCode::OK).with_body(body);
        if direct {
          server.respond(responder, response).unwrap();
        } else {
          responder.respond(response).await.unwrap();
        }
        for _ in 0..4 {
          let turn = server.poll_next_request(&mut cx);
          assert!(!matches!(turn, Poll::Ready(Err(_))), "{about}: {turn:?}");
          step_client(&mut client);
        }
        let answer = client.stream(sid).expect("an answer");
        assert_eq!(answer.status(), Some("200"), "{about}");
        assert_eq!(answer.data, body.as_bytes(), "{about}");
        assert!(answer.end_stream, "{about}");
        assert_eq!(client.goaways().len(), 2, "{about}");

        let _ = client.close().await;
        let end = server.poll_next_request(&mut cx);
        assert!(matches!(end, Poll::Ready(Ok(None))), "{about}: {end:?}");
      }
    }
  }
}

#[test]
fn probe_fulmar_h2_sizes() {
  use crate::driver::{
    owner::{Hub, Owner, Published},
    server::{ServerCommand, ServerConn, ServerPort, ServerPorts},
  };
  use crate::engine::{
    Engine, Outbound, Server,
    clocks::{Clock, Clocks},
    sched::Scheduler,
  };
  use fulmar_net::{LazyTimer, NetStream};
  use fulmar_proto::{HeadBuilder, mux::Threads};
  use std::alloc::Global;
  use std::mem::size_of;

  eprintln!(
    "PROBE_FULMAR_H2: ServerConnection<TokioNet> = {}",
    size_of::<ServerConnection<TokioNet>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2: ServerConn<TokioNet, Threads> = {}",
    size_of::<ServerConn<TokioNet, Threads>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2: Owner<Server, TokioNet, Threads> = {}",
    size_of::<Owner<Server, TokioNet, Threads>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:   Engine<Server, Bytes> = {}",
    size_of::<Engine<Server, Bytes>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:     options (Options) = {}",
    size_of::<Options>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:     core (h2_proto::Connection<Server>) = {}",
    size_of::<h2_proto::Connection<Server>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:     scheduler (Scheduler) = {}",
    size_of::<Scheduler<Global>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:     out (Outbound<Bytes>) = {}",
    size_of::<Outbound<Bytes, Global>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:     head_builder (HeadBuilder) = {}",
    size_of::<HeadBuilder<Global>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:     clocks (Clocks) = {}",
    size_of::<Clocks>()
  );
  eprintln!("PROBE_FULMAR_H2:     Clock = {}", size_of::<Clock>());
  eprintln!(
    "PROBE_FULMAR_H2:   io (Option<NetStream<TokioTcp>>) = {}",
    size_of::<Option<NetStream<TokioTcp>>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:   timer (LazyTimer) = {}",
    size_of::<LazyTimer<<TokioNet as agnostic_net::Net>::Runtime>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:   ports (ServerPorts<Threads>) = {}",
    size_of::<ServerPorts<Threads>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:   ServerPort<Threads> = {}",
    size_of::<ServerPort<Threads>>()
  );
  eprintln!(
    "PROBE_FULMAR_H2:   ServerCommand<Threads> = {}",
    size_of::<ServerCommand<Threads>>()
  );
  eprintln!("PROBE_FULMAR_H2:   Published = {}", size_of::<Published>());
  eprintln!(
    "PROBE_FULMAR_H2: Hub<Server, Threads> = {}",
    size_of::<Hub<Server, Threads>>()
  );
  panic!("PROBE_FULMAR_H2_DUMP");
}
