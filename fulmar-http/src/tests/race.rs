//! The race between HTTP/3 and TCP on tokio's paused clock, with dials that end when the test says so.

use super::h2_sim::{SimConnector, boxed_with_version, make_client_with, spawn_h2_echo_server};
use crate::{
  ClientOptions, DialOptions, Error, ErrorKind, Origin, Phase, PoolLimits, Request, RetryClass,
  StatusCode, Timeouts, TlsClient, TlsServer, Version,
  client::Client,
  http1::{Connector, Http},
  http3::{Http3, QuicDialer},
  race::{Dial, Other, QuicDial, Race, Won, counts},
  wire::Wire as _,
};
use agnostic_lite::tokio::TokioRuntime;
use fulmar_h2::H2;
use fulmar_h3::{ClientConnection, EarlyData, ServerEndpoint, tokio::TokioUdp};
use fulmar_net::{Dialer, Forward, NetStream, Protocol as _};
#[cfg(feature = "tls-aws-lc-rs")]
use fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
#[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
use fulmar_tls::rustls_ring::DEFAULT_PROVIDER;
use fulmar_tls::{
  SystemClock,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  },
};
use futures_util::future::join_all;
use http_sim::{Plan, link};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use std::{
  cell::Cell,
  future::{Future, pending},
  net::{Ipv4Addr, UdpSocket},
  pin::{Pin, pin},
  rc::Rc,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker, ready},
  time::Duration,
};
use tokio::{
  runtime::{Builder, Runtime},
  time::{Instant, Sleep, advance, pause, sleep, sleep_until, timeout},
};

/// The moments at which something happens, in milliseconds.
const MOMENTS: [u64; 12] = [0, 1, 50, 99, 100, 101, 150, 199, 200, 201, 300, 5_000];

/// Behind everything that ends at all.
const LONG: Duration = Duration::from_secs(60);

const fn ms(ms: u64) -> Duration {
  Duration::from_millis(ms)
}

/// How a dial ends, and after how many milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
  Ready(u64),
  Fails(u64, ErrorKind),
  Never,
}

impl End {
  /// When it ends, for a dial that began at `since`.
  fn at(self, since: Instant) -> Option<Instant> {
    match self {
      Self::Ready(ms) | Self::Fails(ms, _) => Some(since + Duration::from_millis(ms)),
      Self::Never => None,
    }
  }

  fn result(self) -> Result<(), Error> {
    match self {
      Self::Fails(_, kind) => Err(Error::new(kind, RetryClass::Unprocessed)),
      Self::Ready(_) | Self::Never => Ok(()),
    }
  }
}

/// A moment, and what wakes whoever waits for it.
struct Clock {
  at: Option<Instant>,
  sleep: Option<Pin<Box<Sleep>>>,
}

impl Clock {
  fn new(at: Option<Instant>) -> Self {
    Self { at, sleep: None }
  }

  fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    match self.at {
      Some(at) if Instant::now() >= at => Poll::Ready(()),
      Some(at) => {
        let sleep = self.sleep.get_or_insert_with(|| Box::pin(sleep_until(at)));
        sleep.as_mut().poll(cx)
      }
      None => Poll::Pending,
    }
  }
}

/// A dial over HTTP/3. As the real one it knows what has come back as of its last poll.
struct Quic {
  end: End,
  ends: Clock,
  hears: Clock,
  heard: bool,
}

impl Quic {
  fn new(end: End, heard: Option<u64>) -> Self {
    let since = Instant::now();
    Self {
      end,
      ends: Clock::new(end.at(since)),
      hears: Clock::new(heard.map(|ms| since + Duration::from_millis(ms))),
      heard: false,
    }
  }
}

impl Future for Quic {
  type Output = Result<(), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    if !this.heard {
      this.heard = this.hears.poll(cx).is_ready();
    }
    this.ends.poll(cx).map(|()| this.end.result())
  }
}

impl QuicDial<()> for Quic {
  fn heard(&self) -> bool {
    self.heard
  }
}

/// A dial over TCP that begins now. `token` lives as long as it does.
fn tcp(end: End, token: Arc<()>) -> Dial<()> {
  let mut ends = Clock::new(end.at(Instant::now()));
  Box::pin(async move {
    let _token = token;
    std::future::poll_fn(|cx| ends.poll(cx)).await;
    end.result()
  })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
  Quic,
  Tcp,
  ErrorOfTcp,
  Pending,
}

/// What the race says about the side that was not first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rest {
  /// HTTP/3 was first, or there is no result.
  Unsaid,
  UnderWay,
  /// It has failed, and that counts.
  Failed,
  /// It has failed, and that does not count.
  Nothing,
}

/// What is known of the origin when both sides are over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Learnt {
  Nothing,
  Failed,
  /// Nothing. A late connection is ready at this moment.
  Offered(u64),
  /// Nothing: HTTP/3 never ends.
  Open,
}

/// One line of the table. All moments are in milliseconds from the start of the race.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Line {
  tcp_begun: Option<u64>,
  outcome: Outcome,
  moment: Option<u64>,
  rest: Rest,
  learnt: Learnt,
}

impl Line {
  fn numbers(&self) -> [u32; 6] {
    let or_none = |ms: Option<u64>| ms.map_or(u32::MAX, |ms| ms as u32);
    let (learnt, offered) = match self.learnt {
      Learnt::Nothing => (0, None),
      Learnt::Failed => (1, None),
      Learnt::Offered(at) => (2, Some(at)),
      Learnt::Open => (3, None),
    };
    [
      or_none(self.tcp_begun),
      self.outcome as u32,
      or_none(self.moment),
      self.rest as u32,
      learnt,
      or_none(offered),
    ]
  }
}

/// What the rules say. `tcp` counts from the moment at which TCP begins.
///
/// - TCP begins when HTTP/3 fails, after 100 ms if no packet has come back by then, or after 200 ms.
///   A packet at 100 ms has come back. If HTTP/3 is ready by then, or in that moment, TCP does not
///   begin at all. Where HTTP/3 has no start, TCP begins with it.
/// - The first that is ready is the result, and HTTP/3 if both are ready in one moment.
/// - One that fails waits for the other. If both have failed the error is that of TCP, at the moment of
///   the later failure.
/// - HTTP/3 has failed at this origin if TCP was ready and HTTP/3 was not in the end, but for a failure
///   of the kind `Connect` before anything was heard.
fn expected(has_start: bool, quic: End, heard: Option<u64>, tcp: End) -> Line {
  let heard_by = |at: u64| heard.is_some_and(|heard| heard <= at);
  let alone = match has_start {
    true if heard_by(100) => 200,
    true => 100,
    false => 0,
  };
  let tcp_begun = match quic {
    End::Ready(at) if at <= alone => None,
    End::Fails(at, _) => Some(at.min(alone)),
    End::Ready(_) | End::Never => Some(alone),
  };
  let line = |outcome, moment, rest, learnt| Line {
    tcp_begun,
    outcome,
    moment,
    rest,
    learnt,
  };
  let first = |at| line(Outcome::Quic, Some(at), Rest::Unsaid, Learnt::Nothing);
  let pending = line(Outcome::Pending, None, Rest::Unsaid, Learnt::Nothing);
  let Some(begun) = tcp_begun else {
    let End::Ready(at) = quic else {
      unreachable!("TCP always begins behind a failure");
    };
    return first(at);
  };
  let counts = match quic {
    End::Fails(at, kind) => kind != ErrorKind::Connect || heard_by(at),
    End::Ready(_) | End::Never => false,
  };
  let (rest, learnt) = if counts {
    (Rest::Failed, Learnt::Failed)
  } else {
    (Rest::Nothing, Learnt::Nothing)
  };
  match (quic, tcp) {
    (End::Ready(at), End::Ready(after)) if at <= begun + after => first(at),
    (End::Ready(at), End::Ready(after)) => line(
      Outcome::Tcp,
      Some(begun + after),
      Rest::UnderWay,
      Learnt::Offered(at),
    ),
    (End::Fails(at, _), End::Ready(after)) if at <= begun + after => {
      line(Outcome::Tcp, Some(begun + after), rest, learnt)
    }
    (End::Fails(..), End::Ready(after)) => {
      line(Outcome::Tcp, Some(begun + after), Rest::UnderWay, learnt)
    }
    (End::Never, End::Ready(after)) => line(
      Outcome::Tcp,
      Some(begun + after),
      Rest::UnderWay,
      Learnt::Open,
    ),
    (End::Ready(at), End::Fails(..) | End::Never) => first(at),
    (End::Fails(at, _), End::Fails(after, _)) => line(
      Outcome::ErrorOfTcp,
      Some(at.max(begun + after)),
      Rest::Unsaid,
      Learnt::Nothing,
    ),
    (End::Never, End::Fails(..) | End::Never) | (End::Fails(..), End::Never) => pending,
  }
}

/// What the race does.
async fn seen(has_start: bool, quic: End, heard: Option<u64>, over_tcp: End) -> Line {
  let since = Instant::now();
  let elapsed = || since.elapsed().as_millis() as u64;
  let tcp_begun = Rc::new(Cell::new(None));
  let token = Arc::new(());
  let start = {
    let (tcp_begun, token) = (Rc::clone(&tcp_begun), Arc::clone(&token));
    move || {
      tcp_begun.set(Some(elapsed()));
      tcp(over_tcp, token)
    }
  };
  let mut race = Race::<TokioRuntime, (), (), _>::new(Box::pin(Quic::new(quic, heard)), start);
  if !has_start {
    race = race.without_start();
  }
  let mut race = pin!(race);
  let result = timeout(LONG, race.as_mut()).await;
  let moment = result.is_ok().then(elapsed);
  let (outcome, rest, learnt) = match result {
    Err(_) => (Outcome::Pending, Rest::Unsaid, Learnt::Nothing),
    Ok(Err(error)) => {
      assert_eq!(error.kind(), ErrorKind::Tls, "the error is that of TCP");
      (Outcome::ErrorOfTcp, Rest::Unsaid, Learnt::Nothing)
    }
    Ok(Ok(Won::Quic(()))) => {
      assert_eq!(Arc::strong_count(&token), 1, "the dial over TCP is dropped");
      (Outcome::Quic, Rest::Unsaid, Learnt::Nothing)
    }
    Ok(Ok(Won::Tcp((), Other::Failed))) => (Outcome::Tcp, Rest::Failed, Learnt::Failed),
    Ok(Ok(Won::Tcp((), Other::Nothing))) => (Outcome::Tcp, Rest::Nothing, Learnt::Nothing),
    Ok(Ok(Won::Tcp((), Other::UnderWay(mut quic)))) => {
      let end = timeout(LONG, quic.as_mut()).await;
      let learnt = match end {
        Ok(Ok(())) => Learnt::Offered(elapsed()),
        Ok(Err(error)) if counts(quic.heard(), &error) => Learnt::Failed,
        Ok(Err(_)) => Learnt::Nothing,
        Err(_) => Learnt::Open,
      };
      (Outcome::Tcp, Rest::UnderWay, learnt)
    }
  };
  Line {
    tcp_begun: tcp_begun.get(),
    outcome,
    moment,
    rest,
    learnt,
  }
}

/// Runs every order in which the two sides can end, and the first packet can come back. Gives the
/// number of the lines, and a digest of what the rules say.
async fn whole_table(has_start: bool) -> (usize, u64) {
  let ready = MOMENTS.map(End::Ready);
  let fails = |kind| MOMENTS.map(|ms| End::Fails(ms, kind));
  let timed_out = ErrorKind::Timeout(Phase::Connect);
  let quic = [
    &ready[..],
    &fails(ErrorKind::Connect),
    &fails(timed_out),
    &[End::Never],
  ]
  .concat();
  let heard = [&MOMENTS.map(Some)[..], &[None]].concat();
  let tcp = [&ready[..], &fails(ErrorKind::Tls), &[End::Never]].concat();

  let mut lines = 0_usize;
  let mut digest = 0xcbf2_9ce4_8422_2325_u64;
  for &quic in &quic {
    for &heard in &heard {
      for &tcp in &tcp {
        let line = expected(has_start, quic, heard, tcp);
        assert_eq!(
          seen(has_start, quic, heard, tcp).await,
          line,
          "HTTP/3 {quic:?}, heard {heard:?}, TCP {tcp:?}"
        );
        lines += 1;
        // FNV-1a.
        for octet in line.numbers().into_iter().flat_map(u32::to_le_bytes) {
          digest = (digest ^ u64::from(octet)).wrapping_mul(0x0100_0000_01b3);
        }
      }
    }
  }
  (lines, digest)
}

#[tokio::test(start_paused = true)]
async fn every_order() {
  /// Of the whole table, as it was written from the rules alone.
  const DIGEST: u64 = 0xf6b4_e20d_e324_d53e;

  let (lines, digest) = whole_table(true).await;
  assert_eq!(lines, 12_025);
  assert_eq!(digest, DIGEST, "the table itself has changed: {digest:#x}");
}

/// The same where HTTP/3 has had its start already.
#[tokio::test(start_paused = true)]
async fn every_order_without_a_start() {
  let (lines, _) = whole_table(false).await;
  assert_eq!(lines, 12_025);
}

/// What can be said by anybody on the path, or by our own system, says nothing about an origin.
#[test]
fn counts_is_for_the_origin() {
  let error = |kind| Error::new(kind, RetryClass::Unprocessed);
  assert!(!counts(false, &error(ErrorKind::Connect)));
  assert!(counts(true, &error(ErrorKind::Connect)));
  for kind in [
    ErrorKind::Timeout(Phase::Connect),
    ErrorKind::Tls,
    ErrorKind::OtherVersion,
    ErrorKind::Resolve,
  ] {
    for heard in [false, true] {
      assert!(counts(heard, &error(kind)), "{kind:?}, heard: {heard}");
    }
  }
}

/// Dials over HTTP/3 to which nothing ever comes back. They never end, or fail.
struct StuckDialer {
  end: Mutex<End>,
  dials: AtomicUsize,
  /// Each dial has a clone of it.
  token: Arc<()>,
}

impl StuckDialer {
  fn new(end: End) -> Arc<Self> {
    Arc::new(Self {
      end: Mutex::new(end),
      dials: AtomicUsize::new(0),
      token: Arc::new(()),
    })
  }

  /// How the dials from now on end.
  fn set(&self, end: End) {
    *self.end.lock().unwrap() = end;
  }

  fn dials(&self) -> usize {
    self.dials.load(Ordering::Relaxed)
  }

  /// How many dials have not been dropped.
  fn under_way(&self) -> usize {
    Arc::strong_count(&self.token) - 1
  }
}

struct Stuck {
  dial: Quic,
  _token: Arc<()>,
}

impl Future for Stuck {
  type Output = Result<ClientConnection, Error>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let end = ready!(Pin::new(&mut self.dial).poll(cx));
    Poll::Ready(Err(end.expect_err("there is no connection to give")))
  }
}

impl QuicDial<ClientConnection> for Stuck {
  fn heard(&self) -> bool {
    self.dial.heard()
  }
}

impl QuicDialer for StuckDialer {
  fn dial(&self, _to: &Origin) -> Pin<Box<dyn QuicDial<ClientConnection>>> {
    self.dials.fetch_add(1, Ordering::Relaxed);
    Box::pin(Stuck {
      dial: Quic::new(*self.end.lock().unwrap(), None),
      _token: Arc::clone(&self.token),
    })
  }
}

fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
  future.poll(&mut Context::from_waker(Waker::noop()))
}

/// An origin has one attempt at a time, and its entry is gone when the dial is, however that ends.
#[tokio::test]
async fn one_attempt() {
  let one = Origin::parse("https://one.example").unwrap();
  let two = Origin::parse("https://two.example").unwrap();
  let unknown = Origin::parse("https://one.example:8443").unwrap();
  let at = || vec![one.clone(), two.clone()];
  let h3 = Http3::over::<TokioRuntime>(StuckDialer::new(End::Never), at(), None);

  let first = h3.dial(&one).unwrap();
  assert!(h3.dial(&one).is_none(), "one is under way");
  let other = h3.dial(&two).expect("another origin has its own");
  assert!(h3.dial(&unknown).is_none(), "nobody has named it");

  // It was never polled.
  drop(first);
  let (mut second, _) = h3.dial(&one).expect("the entry is gone with the dial");
  assert!(poll_once(second.as_mut()).is_pending());
  assert!(h3.dial(&one).is_none());
  drop(second);

  // A race holds it, and is dropped under way.
  let start = || -> Dial<()> { Box::pin(pending()) };
  let (quic, _) = h3.dial(&one).expect("the entry is gone with the dial");
  let mut race = Box::pin(Race::<TokioRuntime, _, _, _>::new(quic, start));
  assert!(poll_once(race.as_mut()).is_pending());
  assert!(h3.dial(&one).is_none());
  drop(race);
  let last = h3.dial(&one).expect("the entry is gone with the race");
  drop((other, last));

  // One that has failed ends its entry when the race drops it, and TCP goes on.
  let fails = StuckDialer::new(End::Fails(0, ErrorKind::Tls));
  let h3 = Arc::new(Http3::over::<TokioRuntime>(fails, at(), None));
  let (quic, _) = h3.dial(&one).unwrap();
  let mut race = pin!(Race::<TokioRuntime, _, _, _>::new(quic, start));
  assert!(poll_once(race.as_mut()).is_pending());
  let (late, _) = h3.dial(&one).expect("the entry is gone with the failure");

  // A late one has it until it is known what became of it. From then on nobody tries there.
  let mut late = pin!(Arc::clone(&h3).late::<TokioRuntime>(late, one.clone()));
  assert!(!h3.has_failed(&one));
  assert!(h3.dial(&one).is_none());
  assert!(poll_once(late.as_mut()).is_ready());
  assert!(h3.has_failed(&one) && !h3.has_failed(&two));
  assert!(h3.dial(&one).is_none());
  assert!(h3.dial(&two).is_some());
}

/// The start belongs to the origin. An attempt whose caller has given up leaves none for the next
/// one, and one that has failed does not either.
#[tokio::test(start_paused = true)]
async fn one_start() {
  let one = Origin::parse("https://one.example").unwrap();
  let two = Origin::parse("https://two.example").unwrap();
  let quic = StuckDialer::new(End::Never);
  let h3 = Http3::over::<TokioRuntime>(quic.clone(), vec![one.clone(), two.clone()], None);
  let h3 = Arc::new(h3);

  // The first one is never polled.
  let (attempt, has_start) = h3.dial(&one).unwrap();
  assert!(has_start);
  drop(attempt);
  for _ in 0..2 {
    let (mut attempt, has_start) = h3.dial(&one).unwrap();
    assert!(!has_start, "nobody has waited for the end");
    assert!(poll_once(attempt.as_mut()).is_pending());
  }
  let (_, has_start) = h3.dial(&two).unwrap();
  assert!(has_start, "it is another origin");

  quic.set(End::Fails(0, ErrorKind::Connect));
  let (mut attempt, has_start) = h3.dial(&one).unwrap();
  assert!(!has_start, "nobody has waited for the end");
  assert!(poll_once(attempt.as_mut()).is_ready());
  drop(attempt);

  // One that goes on behind TCP has not been given up.
  quic.set(End::Fails(50, ErrorKind::Connect));
  let (attempt, has_start) = h3.dial(&one).unwrap();
  assert!(!has_start, "the last one has failed");
  let late = Arc::clone(&h3).late::<TokioRuntime>(attempt, one.clone());
  let late = tokio::spawn(late);
  sleep(ms(49)).await;
  assert!(h3.dial(&one).is_none(), "it is under way");
  late.await.unwrap();
  let (_, has_start) = h3.dial(&one).unwrap();
  assert!(!has_start, "the late one has failed");
}

const URL: &str = "https://one.example/";

type SimClient = Client<Http<TokioNet, SimConnector>>;

/// A client that knows that `URL` speaks HTTP/3. A connection over TCP takes `tcp`, and speaks
/// HTTP/2.
fn client(
  options: ClientOptions,
  quic: &Arc<StuckDialer>,
  tcp: Duration,
) -> (SimClient, Arc<Http3>) {
  let connector = SimConnector::new(move |_to, _alpn| {
    Box::pin(async move {
      sleep(tcp).await;
      let (client, server) = link(1, Plan::new());
      drop(spawn_h2_echo_server(server, 100));
      Ok(boxed_with_version(client, Some(Version::H2)))
    })
  });
  client_over(connector, options, quic)
}

/// The same, over any connector.
fn client_over(
  connector: SimConnector,
  options: ClientOptions,
  quic: &Arc<StuckDialer>,
) -> (SimClient, Arc<Http3>) {
  let origins = vec![Origin::parse(URL).unwrap()];
  let h3 = Http3::over::<TokioRuntime>(quic.clone(), origins, options.timeouts().connect());
  let h3 = Arc::new(h3);
  let (client, _) = make_client_with(connector, options, |http| http.with_h3(Some(h3.clone())));
  (client, h3)
}

/// What each of 100 callers hears. One comes every `gap` milliseconds.
async fn what_callers_hear(client: &SimClient, gap: u64) -> Vec<Result<StatusCode, ErrorKind>> {
  let callers = (0..100).map(|caller| async move {
    sleep(ms(caller * gap)).await;
    let answer = client.send_request(Request::get(URL).unwrap()).await;
    let status = answer.map(|answer| answer.status());
    status.map_err(|failed| failed.error().kind())
  });
  join_all(callers).await
}

/// UDP is dropped without a word, and each caller gives up before HTTP/3 has had its start and TCP
/// is ready behind it. The race goes on without the one that has begun it, and who dials meanwhile
/// has TCP at once. So only the first few go without an answer.
#[tokio::test(start_paused = true)]
async fn callers_who_give_up() {
  // How long a caller waits, how long TCP takes, how long it is until the next caller comes, and how
  // many go without an answer.
  for (total, tcp, gap, lost) in [
    (80, 5, 500, 1),
    (80, 5, 20, 1),
    (50, 2, 10, 1),
    (100, 5, 100, 1),
    (120, 30, 40, 1),
    // The next one comes before TCP is ready.
    (80, 5, 4, 3),
    (80, 5, 2, 4),
    (120, 30, 20, 2),
    (150, 60, 30, 2),
  ] {
    let label = format!("total {total}, TCP {tcp}, one each {gap} ms");
    let quic = StuckDialer::new(End::Never);
    let options = ClientOptions::new().with_total_timeout(ms(total));
    let (client, _) = client(options, &quic, ms(tcp));
    let heard = what_callers_hear(&client, gap).await;
    for (caller, heard) in heard.into_iter().enumerate() {
      let expected = if caller < lost {
        Err(ErrorKind::Timeout(Phase::Total))
      } else {
        Ok(StatusCode::OK)
      };
      assert_eq!(heard, expected, "{label}: {caller}");
    }
    assert_eq!(quic.dials(), 1, "{label}: one attempt for all of them");
  }
}

/// A runtime with a paused clock of its own.
fn paused() -> Runtime {
  let mut builder = Builder::new_current_thread();
  builder.enable_all().start_paused(true).build().unwrap()
}

/// The pool cannot go on with a dial on another runtime of tokio than that of its task, and not
/// without a permit or a place for another one. Such a dial ends with its caller. The first caller
/// has waited in vain. The second one has TCP at once, and all the others with it.
#[test]
fn callers_who_give_up_with_their_dials() {
  let limits = PoolLimits::default();
  for (why, limits, is_elsewhere) in [
    ("another runtime", limits, true),
    // The connection to another origin has one of the two, and is never closed.
    ("no permit", limits.with_max_connections(2), false),
    ("no place", limits.with_max_connections_per_origin(1), false),
  ] {
    // As above.
    for (total, tcp, gap) in [(80, 5, 500), (80, 5, 20), (120, 30, 40)] {
      let label = format!("{why}: total {total}, TCP {tcp}, one each {gap} ms");
      let quic = StuckDialer::new(End::Never);
      let timeouts = Timeouts::client()
        .with_total(Some(ms(total)))
        .with_idle(None);
      let options = ClientOptions::new()
        .with_timeouts(timeouts)
        .with_pool(limits);
      let (first, second) = (paused(), paused());
      // The task of the pool begins on the first one.
      let client = first.block_on(async {
        let (client, _) = client(options, &quic, ms(tcp));
        let request = Request::get("https://two.example/").unwrap();
        let answer = client.send_request(request).await;
        assert_eq!(answer.unwrap().status(), StatusCode::OK, "{label}");
        client
      });
      let runtime = if is_elsewhere { &second } else { &first };
      let heard = runtime.block_on(what_callers_hear(&client, gap));
      let answered = heard.iter().filter(|heard| heard.is_ok()).count();
      assert_eq!(answered, 99, "{label}");
      assert_eq!(quic.dials(), 2, "{label}: one attempt beside TCP");
    }
  }
}

/// Neither a dial that has ended with its caller nor one that has failed leaves a start.
#[tokio::test(start_paused = true)]
async fn the_start_after_a_caller_who_gave_up() {
  // With one place the pool cannot go on. Then how long HTTP/3 is alone the second time.
  for (places, alone) in [(2, 0), (1, 0)] {
    // Neither side brings a connection, and that says nothing about the origin.
    let quic = StuckDialer::new(End::Fails(150, ErrorKind::Connect));
    let tcp_begun = Arc::new(Mutex::new(None));
    let begins = Arc::clone(&tcp_begun);
    let connector = SimConnector::new(move |_to, _alpn| {
      *begins.lock().unwrap() = Some(Instant::now());
      Box::pin(async { Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed)) })
    });
    let limits = PoolLimits::default().with_max_connections_per_origin(places);
    let options = ClientOptions::new()
      .with_total_timeout(ms(80))
      .with_pool(limits);
    let (client, _) = client_over(connector, options, &quic);
    let give_up = async || {
      let since = Instant::now();
      let answer = client.send_request(Request::get(URL).unwrap()).await;
      let kind = answer.unwrap_err().error().kind();
      assert_eq!(kind, ErrorKind::Timeout(Phase::Total), "{places} places");
      // Behind the end of every dial.
      sleep(ms(500)).await;
      since
    };
    give_up().await;
    let since = give_up().await;
    let tcp_begun = tcp_begun.lock().unwrap().map(|at| (at - since).as_millis());
    assert_eq!(tcp_begun, Some(alone), "{places} places");
    assert_eq!(quic.dials(), 2, "{places} places");
  }
}

/// An attempt that goes on behind TCP ends after `connect`, and after 10 s if that has no limit,
/// also when its client is gone. HTTP/3 has failed at the origin then.
#[tokio::test(start_paused = true)]
async fn late_has_a_clock() {
  let origin = Origin::parse(URL).unwrap();
  for (connect, limit) in [(None, 10_000), (Some(ms(3_000)), 3_000)] {
    let quic = StuckDialer::new(End::Never);
    let timeouts = Timeouts::client().with_connect(connect).with_idle(None);
    let options = ClientOptions::new().with_timeouts(timeouts);
    let (client, h3) = client(options, &quic, ms(5));
    let answer = client.send_request(Request::get(URL).unwrap()).await;
    assert_eq!(answer.unwrap().status(), StatusCode::OK);
    drop(client);

    sleep(ms(limit - 1)).await;
    assert_eq!(quic.under_way(), 1, "{connect:?}");
    assert!(!h3.has_failed(&origin), "{connect:?}");
    sleep(ms(2)).await;
    assert_eq!(quic.under_way(), 0, "{connect:?}");
    assert!(h3.has_failed(&origin), "{connect:?}");
  }
}

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

/// Dials over TCP that never end, behind a proxy or not.
#[derive(Clone)]
struct StuckTcp {
  is_proxied: bool,
}

impl Connector<TokioNet> for StuckTcp {
  async fn dial(&self, _to: &Origin, _alpn: &[Version]) -> Result<NetStream<TokioTcp>, Error> {
    pending().await
  }

  async fn dial_forward(&self, _to: &Origin) -> Result<Option<Forward<TokioNet>>, Error> {
    pending().await
  }

  fn is_proxied(&self, _to: &Origin) -> bool {
    self.is_proxied
  }
}

/// A dial tries HTTP/3 at an https origin that somebody has named, without a proxy, and if the
/// request may go over HTTP/3. A repeat over a lower version may not, also where HTTP/3 is known to
/// work: HTTP/2 can say that it wants HTTP/1.1.
#[tokio::test]
async fn who_may_race() {
  let named = Origin::parse("https://one.example").unwrap();
  let origins = [
    named.clone(),
    Origin::parse("https://two.example").unwrap(),
    Origin::parse("http://one.example:443").unwrap(),
  ];
  for versions in [&[Version::H2, Version::Http11][..], &[Version::Http11]] {
    for is_proxied in [false, true] {
      for to in &origins {
        for at_most in [Version::Http11, Version::H2, Version::H3] {
          let options = ClientOptions::new().with_versions(versions);
          let split = options.validate_and_split().unwrap();
          let dialer = Dialer::<TokioNet>::new(DialOptions::new()).unwrap();
          let http = Http::with_connector(
            StuckTcp { is_proxied },
            H2::new(dialer, split.h2).unwrap(),
            split.limits,
            split.timeouts,
            split.config.versions,
            split.h2_prior_knowledge,
          );
          let quic = StuckDialer::new(End::Never);
          let h3 = Http3::over::<TokioRuntime>(quic.clone(), vec![named.clone()], None);
          let http = http.with_h3(Some(Arc::new(h3)));

          let mut connect = http.connect(to, at_most);
          assert!(poll_once(connect.as_mut()).is_pending());
          let races = *to == named && !is_proxied && at_most == Version::H3;
          let label = format!("{to}, at most {at_most:?}, {versions:?}, proxy: {is_proxied}");
          assert_eq!(quic.dials(), usize::from(races), "{label}");

          // HTTP/3 brings a shared connection, whatever TCP does.
          let may_share = to.is_tls() && (!is_proxied || versions.contains(&Version::H2));
          assert_eq!(http.only_exclusive(to), !may_share, "{label}");
        }
      }
    }
  }
}

/// The origin of a server over HTTP/3 that says nothing any more, and what a client has for it:
/// three tickets that allow early data. The port stays as long as the socket.
async fn an_origin_with_tickets() -> (Origin, Arc<Http3>, UdpSocket) {
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone()).unwrap();
  let params = CertificateParams::new(["127.0.0.1".to_owned()]).unwrap();
  let key = KeyPair::generate().unwrap();
  let certificate: CertificateDer<'static> = params.signed_by(&key, &issuer).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![certificate]).unwrap());
  let mut server =
    ServerConfig::builder_with_details(Arc::new(DEFAULT_PROVIDER), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(key))
      .unwrap();
  server.send_tls13_tickets.default = 3;
  let client =
    ClientConfig::builder_with_details(Arc::new(DEFAULT_PROVIDER), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();

  let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
  let port = socket.try_clone().unwrap();
  let origin = Origin::parse(&format!("https://{}", socket.local_addr().unwrap())).unwrap();
  let tls = TlsServer::from_config(server, &[Version::Http11]).unwrap();
  let options = fulmar_h3::ServerOptions::new(Arc::clone(tls.quic_config()))
    .with_early_data(EarlyData::SafeOnly);
  let (endpoint, drivers) = ServerEndpoint::new::<TokioUdp>(vec![socket], options).unwrap();
  let drivers: Vec<_> = drivers.into_iter().map(tokio::spawn).collect();

  let dial = DialOptions::new().with_tls(TlsClient::from_config(Arc::new(client)));
  let options = fulmar_h3::ClientOptions::default().with_early_data(true);
  let h3 = Http3::new::<TokioNet>(vec![origin.clone()], &dial, options).unwrap();
  let h3 = h3.unwrap();
  let (attempt, _) = h3.dial(&origin).unwrap();
  let connection = attempt.await.unwrap();
  // The tickets come right behind the handshake, before an answer to this.
  let request = Request::get(&format!("{origin}/")).unwrap();
  let answer = timeout(ms(200), connection.send_request(request)).await;
  assert!(answer.is_err(), "nobody answers");
  for driver in drivers {
    driver.abort();
  }
  drop((endpoint, connection));
  (origin, h3, port)
}

/// An attempt takes marked requests along for 100 ms from when it can, and no longer than it is
/// there. Not past a proxy, not over http, and not where HTTP/3 has failed.
#[tokio::test]
async fn early_for_a_moment() {
  let (origin, h3, _port) = an_origin_with_tickets().await;
  let http = |is_proxied| {
    let split = ClientOptions::new().validate_and_split().unwrap();
    let dialer = Dialer::<TokioNet>::new(DialOptions::new()).unwrap();
    let http = Http::with_connector(
      StuckTcp { is_proxied },
      H2::new(dialer, split.h2).unwrap(),
      split.limits,
      split.timeouts,
      split.config.versions,
      split.h2_prior_knowledge,
    );
    http.with_h3(Some(Arc::clone(&h3)))
  };
  let (direct, proxied) = (http(false), http(true));
  let takes = |to: &Origin| direct.early(to).is_some();

  let begin = || {
    let (mut attempt, _) = h3.dial(&origin).unwrap();
    assert!(!takes(&origin), "nobody has moved the attempt");
    assert!(poll_once(attempt.as_mut()).is_pending());
    assert!(takes(&origin));
    attempt
  };

  pause();
  assert!(!takes(&origin), "nobody dials");
  let attempt = begin();
  let others = [
    origin.to_string().replace("https", "http"),
    "https://two.example".to_owned(),
  ];
  for other in others {
    assert!(!takes(&Origin::parse(&other).unwrap()), "{other}");
  }
  assert!(proxied.early(&origin).is_none(), "a proxy");
  drop(attempt);
  assert!(!takes(&origin), "it goes with its attempt");

  let mut attempt = begin();
  advance(ms(60)).await;
  // A later poll makes it no younger.
  assert!(poll_once(attempt.as_mut()).is_pending());
  advance(ms(40)).await;
  assert!(takes(&origin), "it is 100 ms old");
  advance(ms(1)).await;
  assert!(!takes(&origin), "it is 101 ms old");
  drop(attempt);

  let _attempt = begin();
  h3.failed(&origin);
  assert!(!takes(&origin), "HTTP/3 has failed there meanwhile");
}
