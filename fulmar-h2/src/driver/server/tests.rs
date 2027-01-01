use super::{BodyWriter, Exchange, INLINE_BODY_LIMIT, Responder, ServerConnection};
use crate::Options;
use fulmar_net::NetStream;
use fulmar_proto::{
  Body, BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Limit, Response, StatusCode,
};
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

#[test]
fn jitter_max_age_follows_runtime_randomness_and_falls_back_without_it() {
  use super::jitter_max_age;
  use agnostic_lite::{LocalRuntimeLite, RandomError};
  use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
  };

  type BaseRt = <agnostic_net::tokio::Net as agnostic_net::Net>::Runtime;

  static SAMPLE: AtomicU64 = AtomicU64::new(0);

  #[derive(Debug, Clone, Copy)]
  struct FixedRandomRt;

  impl LocalRuntimeLite for FixedRandomRt {
    type LocalSpawner = <BaseRt as LocalRuntimeLite>::LocalSpawner;
    type BlockingSpawner = <BaseRt as LocalRuntimeLite>::BlockingSpawner;
    type Instant = <BaseRt as LocalRuntimeLite>::Instant;
    type LocalInterval = <BaseRt as LocalRuntimeLite>::LocalInterval;
    type LocalSleep = <BaseRt as LocalRuntimeLite>::LocalSleep;
    type LocalDelay<F>
      = <BaseRt as LocalRuntimeLite>::LocalDelay<F>
    where
      F: Future;
    type LocalTimeout<F>
      = <BaseRt as LocalRuntimeLite>::LocalTimeout<F>
    where
      F: Future;

    fn new() -> Self {
      Self
    }

    fn name() -> &'static str {
      "fixed-random"
    }

    fn fqname() -> &'static str {
      "fixed-random"
    }

    fn block_on<F: Future>(f: F) -> F::Output {
      BaseRt::block_on(f)
    }

    fn fill_random(out: &mut [u8]) -> Result<(), RandomError> {
      let bytes = SAMPLE.load(Ordering::SeqCst).to_le_bytes();
      for (i, b) in out.iter_mut().enumerate() {
        *b = bytes[i % bytes.len()];
      }
      Ok(())
    }

    fn interval_local(interval: Duration) -> Self::LocalInterval {
      BaseRt::interval_local(interval)
    }

    fn interval_local_at(start: Self::Instant, period: Duration) -> Self::LocalInterval {
      BaseRt::interval_local_at(start, period)
    }

    fn sleep_local(duration: Duration) -> Self::LocalSleep {
      BaseRt::sleep_local(duration)
    }

    fn sleep_local_until(instant: Self::Instant) -> Self::LocalSleep {
      BaseRt::sleep_local_until(instant)
    }

    fn delay_local<F: Future>(duration: Duration, fut: F) -> Self::LocalDelay<F> {
      BaseRt::delay_local(duration, fut)
    }

    fn delay_local_at<F: Future>(deadline: Self::Instant, fut: F) -> Self::LocalDelay<F> {
      BaseRt::delay_local_at(deadline, fut)
    }

    fn timeout_local<F: Future>(duration: Duration, future: F) -> Self::LocalTimeout<F> {
      BaseRt::timeout_local(duration, future)
    }

    fn timeout_local_at<F: Future>(deadline: Self::Instant, future: F) -> Self::LocalTimeout<F> {
      BaseRt::timeout_local_at(deadline, future)
    }
  }

  #[derive(Debug, Clone, Copy)]
  struct NoRandomRt;

  impl LocalRuntimeLite for NoRandomRt {
    type LocalSpawner = <BaseRt as LocalRuntimeLite>::LocalSpawner;
    type BlockingSpawner = <BaseRt as LocalRuntimeLite>::BlockingSpawner;
    type Instant = <BaseRt as LocalRuntimeLite>::Instant;
    type LocalInterval = <BaseRt as LocalRuntimeLite>::LocalInterval;
    type LocalSleep = <BaseRt as LocalRuntimeLite>::LocalSleep;
    type LocalDelay<F>
      = <BaseRt as LocalRuntimeLite>::LocalDelay<F>
    where
      F: Future;
    type LocalTimeout<F>
      = <BaseRt as LocalRuntimeLite>::LocalTimeout<F>
    where
      F: Future;

    fn new() -> Self {
      Self
    }

    fn name() -> &'static str {
      "no-random"
    }

    fn fqname() -> &'static str {
      "no-random"
    }

    fn block_on<F: Future>(f: F) -> F::Output {
      BaseRt::block_on(f)
    }

    fn fill_random(_out: &mut [u8]) -> Result<(), RandomError> {
      Err(RandomError::unavailable())
    }

    fn interval_local(interval: Duration) -> Self::LocalInterval {
      BaseRt::interval_local(interval)
    }

    fn interval_local_at(start: Self::Instant, period: Duration) -> Self::LocalInterval {
      BaseRt::interval_local_at(start, period)
    }

    fn sleep_local(duration: Duration) -> Self::LocalSleep {
      BaseRt::sleep_local(duration)
    }

    fn sleep_local_until(instant: Self::Instant) -> Self::LocalSleep {
      BaseRt::sleep_local_until(instant)
    }

    fn delay_local<F: Future>(duration: Duration, fut: F) -> Self::LocalDelay<F> {
      BaseRt::delay_local(duration, fut)
    }

    fn delay_local_at<F: Future>(deadline: Self::Instant, fut: F) -> Self::LocalDelay<F> {
      BaseRt::delay_local_at(deadline, fut)
    }

    fn timeout_local<F: Future>(duration: Duration, future: F) -> Self::LocalTimeout<F> {
      BaseRt::timeout_local(duration, future)
    }

    fn timeout_local_at<F: Future>(deadline: Self::Instant, future: F) -> Self::LocalTimeout<F> {
      BaseRt::timeout_local_at(deadline, future)
    }
  }

  let base = Duration::from_secs(100);
  SAMPLE.store(0x0123_4567_89ab_cdef, Ordering::SeqCst);
  let first = jitter_max_age::<FixedRandomRt>(base);
  let second = jitter_max_age::<FixedRandomRt>(base);
  assert_eq!(first, second);
  assert!(first >= Duration::from_secs(90) && first <= base);

  SAMPLE.store(0xfedc_ba98_7654_3210, Ordering::SeqCst);
  let third = jitter_max_age::<FixedRandomRt>(base);
  assert_ne!(first, third);
  assert!(third >= Duration::from_secs(90) && third <= base);

  assert_eq!(jitter_max_age::<NoRandomRt>(base), base);
}

#[tokio::test(start_paused = true)]
async fn response_date_follows_runtime_calendar() {
  use agnostic_lite::{LocalRuntimeLite, RuntimeLite};
  use std::{
    convert::Infallible,
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
  };

  type BaseRt = <TokioNet as agnostic_net::Net>::Runtime;

  #[derive(Clone, Copy)]
  struct FixedDateRt<const SECS: u64>;

  impl<const SECS: u64> LocalRuntimeLite for FixedDateRt<SECS> {
    type LocalSpawner = <BaseRt as LocalRuntimeLite>::LocalSpawner;
    type BlockingSpawner = <BaseRt as LocalRuntimeLite>::BlockingSpawner;
    type Instant = <BaseRt as LocalRuntimeLite>::Instant;
    type LocalInterval = <BaseRt as LocalRuntimeLite>::LocalInterval;
    type LocalSleep = <BaseRt as LocalRuntimeLite>::LocalSleep;
    type LocalDelay<F>
      = <BaseRt as LocalRuntimeLite>::LocalDelay<F>
    where
      F: Future;
    type LocalTimeout<F>
      = <BaseRt as LocalRuntimeLite>::LocalTimeout<F>
    where
      F: Future;

    fn new() -> Self {
      Self
    }

    fn name() -> &'static str {
      "fixed-date"
    }

    fn fqname() -> &'static str {
      "fixed-date"
    }

    fn block_on<F: Future>(f: F) -> F::Output {
      BaseRt::block_on(f)
    }

    fn unix_time() -> Option<Duration> {
      (SECS != u64::MAX).then_some(Duration::from_secs(SECS))
    }

    fn interval_local(interval: Duration) -> Self::LocalInterval {
      BaseRt::interval_local(interval)
    }

    fn interval_local_at(start: Self::Instant, period: Duration) -> Self::LocalInterval {
      BaseRt::interval_local_at(start, period)
    }

    fn sleep_local(duration: Duration) -> Self::LocalSleep {
      BaseRt::sleep_local(duration)
    }

    fn sleep_local_until(instant: Self::Instant) -> Self::LocalSleep {
      BaseRt::sleep_local_until(instant)
    }

    fn delay_local<F: Future>(duration: Duration, fut: F) -> Self::LocalDelay<F> {
      BaseRt::delay_local(duration, fut)
    }

    fn delay_local_at<F: Future>(deadline: Self::Instant, fut: F) -> Self::LocalDelay<F> {
      BaseRt::delay_local_at(deadline, fut)
    }

    fn timeout_local<F: Future>(duration: Duration, future: F) -> Self::LocalTimeout<F> {
      BaseRt::timeout_local(duration, future)
    }

    fn timeout_local_at<F: Future>(deadline: Self::Instant, future: F) -> Self::LocalTimeout<F> {
      BaseRt::timeout_local_at(deadline, future)
    }
  }

  impl<const SECS: u64> RuntimeLite for FixedDateRt<SECS> {
    type Spawner = <BaseRt as RuntimeLite>::Spawner;
    type AfterSpawner = <BaseRt as RuntimeLite>::AfterSpawner;
    type Interval = <BaseRt as RuntimeLite>::Interval;
    type Sleep = <BaseRt as RuntimeLite>::Sleep;
    type Delay<F>
      = <BaseRt as RuntimeLite>::Delay<F>
    where
      F: Future + Send;
    type Timeout<F>
      = <BaseRt as RuntimeLite>::Timeout<F>
    where
      F: Future + Send;

    fn yield_now() -> impl Future<Output = ()> + Send {
      BaseRt::yield_now()
    }

    fn interval(interval: Duration) -> Self::Interval {
      BaseRt::interval(interval)
    }

    fn interval_at(start: Self::Instant, period: Duration) -> Self::Interval {
      BaseRt::interval_at(start, period)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
      BaseRt::sleep(duration)
    }

    fn sleep_until(instant: Self::Instant) -> Self::Sleep {
      BaseRt::sleep_until(instant)
    }

    fn delay<F: Future + Send>(duration: Duration, fut: F) -> Self::Delay<F> {
      BaseRt::delay(duration, fut)
    }

    fn delay_at<F: Future + Send>(deadline: Self::Instant, fut: F) -> Self::Delay<F> {
      BaseRt::delay_at(deadline, fut)
    }

    fn timeout<F: Future + Send>(duration: Duration, future: F) -> Self::Timeout<F> {
      BaseRt::timeout(duration, future)
    }

    fn timeout_at<F: Future + Send>(deadline: Self::Instant, future: F) -> Self::Timeout<F> {
      BaseRt::timeout_at(deadline, future)
    }
  }

  struct StubIo<const SECS: u64>(Infallible);

  #[derive(Debug)]
  struct StubReuniteErr<const SECS: u64>(Infallible);

  impl<const SECS: u64> fmt::Display for StubReuniteErr<SECS> {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self.0 {}
    }
  }

  impl<const SECS: u64> std::error::Error for StubReuniteErr<SECS> {}

  impl<const SECS: u64> agnostic_net::ReuniteError<StubIo<SECS>> for StubReuniteErr<SECS> {
    fn into_components(
      self,
    ) -> (
      <StubIo<SECS> as agnostic_net::TcpStream>::OwnedReadHalf,
      <StubIo<SECS> as agnostic_net::TcpStream>::OwnedWriteHalf,
    ) {
      match self.0 {}
    }
  }

  #[cfg(unix)]
  impl<const SECS: u64> agnostic_net::os::AsFd for StubIo<SECS> {
    fn as_fd(&self) -> agnostic_net::os::BorrowedFd<'_> {
      match self.0 {}
    }
  }

  #[cfg(unix)]
  impl<const SECS: u64> agnostic_net::os::AsRawFd for StubIo<SECS> {
    fn as_raw_fd(&self) -> agnostic_net::os::RawFd {
      match self.0 {}
    }
  }

  #[cfg(windows)]
  impl<const SECS: u64> agnostic_net::os::AsSocket for StubIo<SECS> {
    fn as_socket(&self) -> agnostic_net::os::BorrowedSocket<'_> {
      match self.0 {}
    }
  }

  #[cfg(windows)]
  impl<const SECS: u64> agnostic_net::os::AsRawSocket for StubIo<SECS> {
    fn as_raw_socket(&self) -> agnostic_net::os::RawSocket {
      match self.0 {}
    }
  }

  impl<const SECS: u64> TryFrom<std::net::TcpStream> for StubIo<SECS> {
    type Error = io::Error;
    fn try_from(_: std::net::TcpStream) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
  }

  impl<const SECS: u64> TryFrom<std::net::TcpListener> for StubIo<SECS> {
    type Error = io::Error;
    fn try_from(_: std::net::TcpListener) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
  }

  impl<const SECS: u64> TryFrom<std::net::UdpSocket> for StubIo<SECS> {
    type Error = io::Error;
    fn try_from(_: std::net::UdpSocket) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
  }

  impl<const SECS: u64> agnostic_net::io::futures_io::AsyncRead for StubIo<SECS> {
    fn poll_read(
      self: Pin<&mut Self>,
      _: &mut Context<'_>,
      _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      match self.0 {}
    }
  }

  impl<const SECS: u64> agnostic_net::io::futures_io::AsyncWrite for StubIo<SECS> {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
      match self.0 {}
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
      match self.0 {}
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
      match self.0 {}
    }
  }

  impl<const SECS: u64> agnostic_net::io::tokio_io::AsyncRead for StubIo<SECS> {
    fn poll_read(
      self: Pin<&mut Self>,
      _: &mut Context<'_>,
      _: &mut agnostic_net::io::tokio_io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
      match self.0 {}
    }
  }

  impl<const SECS: u64> agnostic_net::io::tokio_io::AsyncWrite for StubIo<SECS> {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
      match self.0 {}
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
      match self.0 {}
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
      match self.0 {}
    }
  }

  impl<const SECS: u64> agnostic_net::TcpStream for StubIo<SECS> {
    type Runtime = FixedDateRt<SECS>;
    type OwnedReadHalf = <TokioTcp as agnostic_net::TcpStream>::OwnedReadHalf;
    type OwnedWriteHalf = <TokioTcp as agnostic_net::TcpStream>::OwnedWriteHalf;
    type ReuniteError = StubReuniteErr<SECS>;

    async fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(_: A) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
    async fn connect_timeout(_: &SocketAddr, _: Duration) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
    async fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
      match self.0 {}
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
      match self.0 {}
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
      match self.0 {}
    }
    fn set_ttl(&self, _: u32) -> io::Result<()> {
      match self.0 {}
    }
    fn ttl(&self) -> io::Result<u32> {
      match self.0 {}
    }
    fn set_nodelay(&self, _: bool) -> io::Result<()> {
      match self.0 {}
    }
    fn nodelay(&self) -> io::Result<bool> {
      match self.0 {}
    }
    fn into_split(self) -> (Self::OwnedReadHalf, Self::OwnedWriteHalf) {
      match self.0 {}
    }
    fn reunite(
      _: Self::OwnedReadHalf,
      _: Self::OwnedWriteHalf,
    ) -> Result<Self, Self::ReuniteError> {
      unreachable!("stub")
    }
  }

  struct StubIncoming<const SECS: u64>;

  impl<const SECS: u64> futures_util::stream::Stream for StubIncoming<SECS> {
    type Item = io::Result<StubIo<SECS>>;
    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
      Poll::Ready(None)
    }
  }

  impl<const SECS: u64> agnostic_net::TcpListener for StubIo<SECS> {
    type Runtime = FixedDateRt<SECS>;
    type Stream = StubIo<SECS>;
    type Incoming<'a> = StubIncoming<SECS>;

    async fn bind<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(_: A) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
    async fn accept(&self) -> io::Result<(Self::Stream, SocketAddr)> {
      match self.0 {}
    }
    fn incoming(&self) -> Self::Incoming<'_> {
      StubIncoming
    }
    fn into_incoming(
      self,
    ) -> impl futures_util::stream::Stream<Item = io::Result<Self::Stream>> + Send {
      let _ = self;
      StubIncoming
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
      match self.0 {}
    }
    fn set_ttl(&self, _: u32) -> io::Result<()> {
      match self.0 {}
    }
    fn ttl(&self) -> io::Result<u32> {
      match self.0 {}
    }
  }

  impl<const SECS: u64> agnostic_net::UdpSocket for StubIo<SECS> {
    type Runtime = FixedDateRt<SECS>;

    async fn bind<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(_: A) -> io::Result<Self> {
      Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
    }
    async fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(&self, _: A) -> io::Result<()> {
      match self.0 {}
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
      match self.0 {}
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
      match self.0 {}
    }
    async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
      match self.0 {}
    }
    async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
      match self.0 {}
    }
    async fn send(&self, _: &[u8]) -> io::Result<usize> {
      match self.0 {}
    }
    async fn send_to<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(
      &self,
      _: &[u8],
      _: A,
    ) -> io::Result<usize> {
      match self.0 {}
    }
    async fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
      match self.0 {}
    }
    async fn peek_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
      match self.0 {}
    }
    fn join_multicast_v4(&self, _: Ipv4Addr, _: Ipv4Addr) -> io::Result<()> {
      match self.0 {}
    }
    fn join_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
      match self.0 {}
    }
    fn leave_multicast_v4(&self, _: Ipv4Addr, _: Ipv4Addr) -> io::Result<()> {
      match self.0 {}
    }
    fn leave_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
      match self.0 {}
    }
    fn multicast_loop_v4(&self) -> io::Result<bool> {
      match self.0 {}
    }
    fn set_multicast_loop_v4(&self, _: bool) -> io::Result<()> {
      match self.0 {}
    }
    fn multicast_ttl_v4(&self) -> io::Result<u32> {
      match self.0 {}
    }
    fn set_multicast_ttl_v4(&self, _: u32) -> io::Result<()> {
      match self.0 {}
    }
    fn multicast_loop_v6(&self) -> io::Result<bool> {
      match self.0 {}
    }
    fn set_multicast_loop_v6(&self, _: bool) -> io::Result<()> {
      match self.0 {}
    }
    fn set_ttl(&self, _: u32) -> io::Result<()> {
      match self.0 {}
    }
    fn ttl(&self) -> io::Result<u32> {
      match self.0 {}
    }
    fn set_broadcast(&self, _: bool) -> io::Result<()> {
      match self.0 {}
    }
    fn broadcast(&self) -> io::Result<bool> {
      match self.0 {}
    }
    fn poll_recv_from(
      &self,
      _: &mut Context<'_>,
      _: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
      match self.0 {}
    }
    fn poll_send_to(
      &self,
      _: &mut Context<'_>,
      _: &[u8],
      _: SocketAddr,
    ) -> Poll<io::Result<usize>> {
      match self.0 {}
    }
  }

  struct FixedDateNet<const SECS: u64>;

  impl<const SECS: u64> agnostic_net::Net for FixedDateNet<SECS> {
    type Runtime = FixedDateRt<SECS>;
    type TcpListener = StubIo<SECS>;
    type TcpStream = StubIo<SECS>;
    type UdpSocket = StubIo<SECS>;
  }

  fn exchange_date<const SECS: u64>(seed: u64, custom_date: Option<&str>) -> Option<Vec<u8>> {
    let options = Options::server();
    let (client_end, server_end) = link(seed, Plan::new());
    let stream = NetStream::<StubIo<SECS>>::boxed(server_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<FixedDateNet<SECS>>::new(stream, &options).unwrap();
    let mut client = H2Client::new(client_end);
    let mut cx = Context::from_waker(Waker::noop());
    step_client(&mut client);
    for _ in 0..4 {
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_client(&mut client);
    }

    let sid = request(&mut client, "GET");
    let mut exchange = None;
    for _ in 0..16 {
      step_client(&mut client);
      if let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) {
        exchange = Some(ex);
        break;
      }
    }
    let (_, responder) = exchange.expect("request").into_parts();
    let mut response = Response::new(StatusCode::OK).with_body("ok");
    if let Some(val) = custom_date {
      response = response.with_field("date", val).unwrap();
    }
    server.respond(responder, response).unwrap();
    for _ in 0..8 {
      let _ = server.poll_next_request(&mut cx);
      step_client(&mut client);
    }
    let answer = client.stream(sid).expect("response");
    assert_eq!(answer.status(), Some("200"));
    answer.header("date").map(<[u8]>::to_vec)
  }

  assert_eq!(
    exchange_date::<784_111_777>(71, None).as_deref(),
    Some(b"Sun, 06 Nov 1994 08:49:37 GMT".as_slice())
  );
  assert_eq!(exchange_date::<{ u64::MAX }>(72, None), None);
  assert_eq!(
    exchange_date::<{ u64::MAX }>(73, Some("Wed, 21 Oct 2015 07:28:00 GMT")).as_deref(),
    Some(b"Wed, 21 Oct 2015 07:28:00 GMT".as_slice())
  );

  // Automatic 431 refusal omits Date when unix_time() is None.
  {
    let options =
      Options::server().with_limits(fulmar_proto::Limits::server().with_max_head_bytes(64));
    let (client_end, server_end) = link(74, Plan::new());
    let stream = NetStream::<StubIo<{ u64::MAX }>>::boxed(server_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<FixedDateNet<{ u64::MAX }>>::new(stream, &options).unwrap();
    let mut client = H2Client::new(client_end);
    let mut cx = Context::from_waker(Waker::noop());
    step_client(&mut client);
    for _ in 0..4 {
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_client(&mut client);
    }
    let big = "a".repeat(256);
    let sid = client
      .send_request(
        "GET",
        "http",
        "sim.test",
        "/big",
        &[("x-big", big.as_str())],
        Vec::new(),
        None,
      )
      .unwrap();
    for _ in 0..16 {
      step_client(&mut client);
      let _ = server.poll_next_request(&mut cx);
    }
    let answer = client.stream(sid).expect("431 response");
    assert_eq!(answer.status(), Some("431"));
    assert_eq!(
      answer.header("date"),
      None,
      "HTTP/2 431 without calendar must omit Date header"
    );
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
