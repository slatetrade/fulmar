//! A request whose first copy goes out before the handshake of its connection has ended, on tokio's
//! paused clock, over connections that do what the test says.
//!
//! What becomes of such a request. "Again" is the second copy, without the mark, over what the pool
//! gives. There is never a third.
//!
//! - E1: the server answers. That is the answer.
//! - E2: the answer is 425. Again. The second answer counts, also if it is a 425.
//! - E3: the server refuses early data: `Connect`, `Unknown`. Again.
//! - E4: the attempt ends before its handshake does: `Connect`, `Tls`, `Timeout(Connect)`,
//!   `Closed`. Again.
//! - E5: the pool has another connection, and the early one takes no requests yet. The first copy
//!   is given up. Again, at once, over that connection.
//! - E7: the same, and the early one takes requests. That connection goes back, and the first copy
//!   goes on.
//! - E8: early data was taken, and the connection is lost: `Closed`, `Io`, `Unknown`. Again.
//! - E9: the server says that it has done nothing. Again, but over no connection that takes no
//!   requests any more.
//! - E10: a clock or a limit of ours, an answer that cannot be read, another reset. That error, and
//!   not again.
//! - E11: it comes a moment too late, or the queue is full: `Closed`, `PoolFull`, `Unprocessed`.
//!   Again.
//! - E12: the handshake ends before it has left. An ordinary request.
//! - E13: the pool gives an error, and the early connection takes no requests yet. The first copy
//!   is given up. That error, `Unknown`.
//! - E14: the second copy fails, or there is no connection for it. That error, with the worse class
//!   of the two.
//! - E15: `total` is over: `Timeout(Total)`, `Unknown` if a copy is out.
//! - E16: the server wants another version. Again, with HTTP/2 at most. The origin hears of it.

use crate::{
  Body, ClientOptions, Error, ErrorKind, Method, Origin, Phase, PoolLimits, Request, Response,
  RetryClass, SendError, StatusCode, Timeouts, Version, client::Client, early::may_go, wire::Wire,
};
use agnostic_lite::tokio::TokioRuntime;
use fulmar_net::{
  Change, ClientPool, Established, Exclusive, Lease, Parking as _, Protocol, SharedConnection,
};
use fulmar_proto::{
  Fields, Limit,
  pool::{PoolStats, Shared},
};
use std::{
  future::{Future, pending, poll_fn},
  pin::{Pin, pin},
  sync::{Arc, Mutex, MutexGuard},
  task::{Context, Poll},
  time::Duration,
};
use tokio::{
  join, select,
  task::yield_now,
  time::{Instant, sleep, sleep_until, timeout},
};

const URL: &str = "https://localhost/";

/// Behind everything that ends at all.
const LONG: Duration = Duration::from_secs(60);

const fn ms(ms: u64) -> Duration {
  Duration::from_millis(ms)
}

/// What one copy of a request hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
  Status(u16),
  Fails(ErrorKind, RetryClass),
  /// The same with a code of the peer.
  Refuses(ErrorKind, RetryClass, u64),
  Never,
}

/// What a dial of the pool brings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Brings {
  /// A connection over HTTP/1.1, for one request at a time.
  H1,
  H2,
  /// The connection that the first copy has gone over.
  Early,
  Fails(ErrorKind),
  Never,
}

/// What the connections of one test do. All moments are in milliseconds from its start, but those
/// of a dial, which count from its own.
#[derive(Clone, Debug)]
struct Script {
  /// What the first copy hears, and when. `None`: no attempt takes requests along.
  first: Option<(Says, u64)>,
  /// From when on the early connection takes requests, and from when on it takes none any more.
  opens: Option<u64>,
  closes: Option<u64>,
  /// What the dials of the pool bring, and when. The last one stands for all behind it.
  dials: Vec<(Brings, u64)>,
  /// What every other copy hears, at once.
  others: Says,
  /// An origin that wants another version is remembered.
  remembers: bool,
}

impl Default for Script {
  /// Nothing happens, but that a second copy has an answer.
  fn default() -> Self {
    Self {
      first: Some((Says::Never, 0)),
      opens: None,
      closes: None,
      dials: vec![(Brings::Never, 0)],
      others: Says::Status(202),
      remembers: true,
    }
  }
}

/// Which connection an exchange goes over: the early one, or that of a dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Over {
  Early,
  Dial(usize),
}

/// One copy of a request, as it begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Copied {
  at: u64,
  over: Over,
  /// The connection was in the pool before its checkout began.
  is_reused: bool,
  is_marked: bool,
  after_refusal: bool,
}

/// The first copy.
const FIRST: Copied = Copied {
  at: 0,
  over: Over::Early,
  is_reused: false,
  is_marked: true,
  after_refusal: false,
};

/// What the connections have seen.
#[derive(Default)]
struct Seen {
  /// When each dial began, and the highest version that it may bring.
  dials: Vec<(u64, Version)>,
  copies: Vec<Copied>,
  /// How often somebody has asked for an early connection.
  asked: usize,
  /// How often the origin has heard that its server wants another version, and how many dials there
  /// were by then.
  other_versions: Vec<usize>,
}

struct World {
  since: Instant,
  script: Script,
  seen: Mutex<Seen>,
}

impl World {
  fn now(&self) -> u64 {
    u64::try_from(self.since.elapsed().as_millis()).unwrap()
  }

  fn seen(&self) -> MutexGuard<'_, Seen> {
    self.seen.lock().unwrap()
  }

  /// Waits for a moment, and not at all if it is over.
  async fn until(&self, at: u64) {
    let at = self.since + ms(at);
    if Instant::now() < at {
      sleep_until(at).await;
    }
  }
}

/// A connection that requests share.
#[derive(Clone)]
struct Conn {
  world: Arc<World>,
  over: Over,
  version: Version,
}

impl Shared for Conn {
  fn version(&self) -> Version {
    self.version
  }

  fn is_open(&self) -> bool {
    let script = &self.world.script;
    let now = self.world.now();
    match self.over {
      Over::Early => {
        script.opens.is_some_and(|at| at <= now) && script.closes.is_none_or(|at| now < at)
      }
      Over::Dial(_) => true,
    }
  }

  fn free_streams(&self) -> usize {
    100
  }

  fn queued(&self) -> usize {
    0
  }
}

impl SharedConnection for Conn {
  fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
    Poll::Pending
  }
}

/// A connection for one request at a time.
struct Alone(Conn);

impl Exclusive for Alone {
  fn poll_spoiled(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
    Poll::Pending
  }
}

struct Scripted(Arc<World>);

impl Protocol for Scripted {
  type Exclusive = Alone;
  type Shared = Conn;

  fn connect(
    &self,
    _to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let world = Arc::clone(&self.0);
    let begun = world.now();
    let nth = {
      let mut seen = world.seen();
      seen.dials.push((begun, at_most));
      seen.dials.len() - 1
    };
    let dials = &world.script.dials;
    let (brings, after) = *dials.get(nth).or(dials.last()).unwrap();
    Box::pin(async move {
      // Not at its first poll. A connection that is there by then takes the request itself.
      yield_now().await;
      world.until(begun + after).await;
      let conn = |over, version| Conn {
        world: Arc::clone(&world),
        over,
        version,
      };
      match brings {
        Brings::H1 => {
          let conn = conn(Over::Dial(nth), Version::Http11);
          Ok(Established::Exclusive(Alone(conn)))
        }
        Brings::H2 => Ok(Established::Shared(conn(Over::Dial(nth), Version::H2))),
        Brings::Early => Ok(Established::Shared(conn(Over::Early, Version::H3))),
        Brings::Fails(kind) => Err(Error::new(kind, RetryClass::Unprocessed)),
        Brings::Never => pending().await,
      }
    })
  }
}

impl Wire for Scripted {
  type Runtime = TokioRuntime;

  async fn exchange(
    lease: Lease<Self>,
    request: Request,
    total: Option<std::time::Instant>,
  ) -> Result<Response, SendError> {
    let (conn, is_reused, home) = match lease {
      Lease::Exclusive { connection, home } => (connection.0, home.is_reused(), Some(home)),
      Lease::Shared { connection, reused } => (connection, reused, None),
    };
    let world = Arc::clone(&conn.world);
    let copy = Copied {
      at: world.now(),
      over: conn.over,
      is_reused,
      is_marked: request.options().early_data(),
      after_refusal: request.options().after_refusal(),
    };
    let nth = {
      let mut seen = world.seen();
      seen.copies.push(copy);
      seen.copies.len() - 1
    };
    let (says, at) = match world.script.first {
      Some(first) if nth == 0 && conn.over == Over::Early => first,
      _ => (world.script.others, copy.at),
    };
    let ends = async {
      if says == Says::Never {
        pending::<()>().await;
      }
      world.until(at).await;
    };
    // The clock of an exchange. Until its handshake has ended a connection is moved by its dial,
    // and here nobody polls that.
    let clock = async {
      let Some(total) = total else {
        return pending().await;
      };
      sleep_until(total.into()).await;
      if !conn.is_open() {
        pending::<()>().await;
      }
    };
    let result = select! {
      biased;
      () = ends => match says {
        Says::Status(code) => Ok(Response::new(StatusCode::new(code).unwrap())),
        Says::Fails(kind, class) => Err(Error::new(kind, class)),
        Says::Refuses(kind, class, code) => Err(Error::new(kind, class).with_code(code)),
        Says::Never => pending().await,
      },
      () = clock => Err(Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unknown)),
    };
    if let Some(home) = home
      && result.is_ok()
    {
      home.park(Alone(conn), None);
    }
    result.map_err(|error| SendError::new(error, Some(Box::new(request))))
  }

  fn other_version(&self, _to: &Origin) {
    let mut seen = self.0.seen();
    let dials = seen.dials.len();
    seen.other_versions.push(dials);
  }

  fn highest(&self, _to: &Origin) -> Version {
    if self.0.script.remembers && !self.0.seen().other_versions.is_empty() {
      Version::H2
    } else {
      Version::H3
    }
  }

  fn early(&self, to: &Origin) -> Option<Conn> {
    let highest = self.highest(to);
    self.0.seen().asked += 1;
    self.0.script.first.filter(|_| highest == Version::H3)?;
    Some(Conn {
      world: Arc::clone(&self.0),
      over: Over::Early,
      version: Version::H3,
    })
  }
}

fn client(script: Script, options: ClientOptions) -> (Client<Scripted>, Arc<World>) {
  let split = options.validate_and_split().unwrap();
  let world = Arc::new(World {
    since: Instant::now(),
    script,
    seen: Mutex::default(),
  });
  let pool = ClientPool::new(Scripted(Arc::clone(&world)), split.pool, &split.timeouts);
  (Client::new(pool, split.config), world)
}

/// Without a clock that a test does not name.
fn no_clocks() -> Timeouts {
  Timeouts::client().with_pool_wait(None).with_idle(None)
}

fn marked() -> Request {
  Request::get(URL).unwrap().with_early_data(true)
}

/// What became of one request.
struct Ran {
  /// `None`: it still waits.
  result: Option<Result<StatusCode, (ErrorKind, RetryClass)>>,
  /// When it had its result.
  at: u64,
  copies: Vec<Copied>,
  dials: Vec<(u64, Version)>,
  other_versions: Vec<usize>,
  /// What the pool had a millisecond behind the moment that the test has named.
  stats: PoolStats,
}

/// Sends one marked request, and looks into the pool behind the moment `look`.
async fn run_and_look(script: Script, options: ClientOptions, look: u64) -> Ran {
  let label = format!("{script:?}");
  let (client, world) = client(script, options);
  let sends = async {
    let result = timeout(LONG, client.send_request(marked())).await;
    (result, world.now())
  };
  let looks = async {
    world.until(look + 1).await;
    client.stats()
  };
  let ((result, at), stats) = join!(sends, looks);
  let result = result.ok().map(|result| match result {
    Ok(response) => Ok(response.status()),
    Err(failed) => {
      let (error, request) = failed.into_parts();
      let request = request.expect("the request comes back");
      assert!(request.options().early_data(), "{label}: without its mark");
      assert!(!request.options().after_refusal(), "{label}");
      Err((error.kind(), error.retry_class()))
    }
  });
  let mut seen = world.seen();
  Ran {
    result,
    at,
    copies: std::mem::take(&mut seen.copies),
    dials: std::mem::take(&mut seen.dials),
    other_versions: std::mem::take(&mut seen.other_versions),
    stats,
  }
}

async fn run(script: Script) -> Ran {
  run_and_look(script, ClientOptions::new().with_timeouts(no_clocks()), 0).await
}

impl Ran {
  /// It has had this answer, and at this moment.
  fn answered(&self, code: u16, at: u64) {
    assert_eq!(self.result, Some(Ok(StatusCode::new(code).unwrap())));
    assert_eq!(self.at, at);
  }

  fn failed(&self, kind: ErrorKind, class: RetryClass, at: u64) {
    assert_eq!(self.result, Some(Err((kind, class))));
    assert_eq!(self.at, at);
  }
}

/// A second copy, without the mark.
fn second(at: u64, over: Over) -> Copied {
  Copied {
    at,
    over,
    is_marked: false,
    ..FIRST
  }
}

/// Each row of the table above, by its name.
mod every_row {
  use super::*;
  use ErrorKind::{
    BodySource, Closed, Connect, Decode, Internal, InvalidMessage, Io, OtherVersion, PoolFull,
    Protocol, Refused, Reset, Resolve, ShutDown, Timeout, Tls,
  };
  use RetryClass::{IdleClosed, Unknown, Unprocessed};

  /// `H3_REQUEST_REJECTED`, `H3_NO_ERROR` of a GOAWAY, `H3_VERSION_FALLBACK`.
  const REJECTED: u64 = 0x010b;
  const NO_ERROR: u64 = 0x0100;
  const VERSION_FALLBACK: u64 = 0x0110;

  #[tokio::test(start_paused = true)]
  async fn e01_an_answer() {
    for dial in [(Brings::Early, 20), (Brings::H2, 500), (Brings::Never, 0)] {
      let ran = run(Script {
        first: Some((Says::Status(200), 20)),
        opens: Some(20),
        dials: vec![dial],
        ..Script::default()
      })
      .await;
      ran.answered(200, 20);
      assert_eq!(ran.copies, [FIRST], "{dial:?}");
      assert_eq!(ran.dials.len(), 1, "{dial:?}");
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e02_a_425() {
    for (others, code) in [(Says::Status(202), 202), (Says::Status(425), 425)] {
      let ran = run(Script {
        first: Some((Says::Status(425), 20)),
        opens: Some(20),
        dials: vec![(Brings::Early, 20)],
        others,
        ..Script::default()
      })
      .await;
      ran.answered(code, 20);
      assert_eq!(ran.copies, [FIRST, second(20, Over::Early)]);
      assert!(ran.other_versions.is_empty());
    }
  }

  /// The second copy goes over the same connection, whose handshake has ended.
  #[tokio::test(start_paused = true)]
  async fn e03_early_data_is_refused() {
    for (others, result) in [
      (Says::Status(202), Ok(202)),
      (
        Says::Fails(Closed, Unprocessed),
        // Another instance may have acted on the first copy.
        Err((Closed, Unknown)),
      ),
    ] {
      let ran = run(Script {
        first: Some((Says::Fails(Connect, Unknown), 20)),
        opens: Some(20),
        dials: vec![(Brings::Early, 20)],
        others,
        ..Script::default()
      })
      .await;
      match result {
        Ok(code) => ran.answered(code, 20),
        Err((kind, class)) => ran.failed(kind, class, 20),
      }
      assert_eq!(ran.copies, [FIRST, second(20, Over::Early)]);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e04_the_attempt_ends() {
    for kind in [Connect, Tls, Timeout(Phase::Connect), Closed] {
      for class in [Unknown, Unprocessed] {
        let script = Script {
          first: Some((Says::Fails(kind, class), 20)),
          dials: vec![(Brings::H2, 100)],
          ..Script::default()
        };
        let ran = run(script.clone()).await;
        ran.answered(202, 100);
        assert_eq!(ran.copies, [FIRST, second(100, Over::Dial(0))], "{kind:?}");

        let others = Says::Fails(Io, Unprocessed);
        let ran = run(Script { others, ..script }).await;
        ran.failed(Io, class, 100);
        assert_eq!(ran.copies.len(), 2, "{kind:?}, {class:?}");
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e05_another_connection_is_first() {
    for brings in [Brings::H1, Brings::H2] {
      let script = Script {
        // Early data was taken, and its answer is on the way.
        first: Some((Says::Status(200), 31)),
        opens: Some(31),
        dials: vec![(brings, 30)],
        ..Script::default()
      };
      let ran = run(script.clone()).await;
      ran.answered(202, 30);
      assert_eq!(ran.copies, [FIRST, second(30, Over::Dial(0))], "{brings:?}");
      let others = Says::Fails(Io, Unprocessed);
      let ran = run(Script { others, ..script }).await;
      ran.failed(Io, Unknown, 30);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e07_the_early_one_takes_requests() {
    for (brings, idle, shared) in [
      (Brings::H1, 1, 0),
      (Brings::H2, 0, 1),
      (Brings::Early, 0, 1),
    ] {
      let script = Script {
        first: Some((Says::Status(200), 80)),
        opens: Some(30),
        dials: vec![(brings, 30)],
        ..Script::default()
      };
      let options = ClientOptions::new().with_timeouts(no_clocks());
      let ran = run_and_look(script, options, 30).await;
      ran.answered(200, 80);
      assert_eq!(ran.copies, [FIRST], "{brings:?}");
      let stats = (ran.stats.idle(), ran.stats.shared());
      assert_eq!(stats, (idle, shared), "{brings:?}: it is in the pool");
      assert_eq!(ran.stats.busy(), 0, "{brings:?}");
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e08_the_connection_is_lost() {
    for says in [
      Says::Fails(Closed, Unknown),
      Says::Fails(Io, Unknown),
      // A GOAWAY that leaves the request out, behind an interim answer.
      Says::Refuses(Closed, Unknown, NO_ERROR),
    ] {
      let script = Script {
        first: Some((says, 60)),
        opens: Some(20),
        closes: Some(60),
        // The pool has the early connection, and makes another one when that is gone.
        dials: vec![(Brings::Early, 20), (Brings::H2, 5)],
        ..Script::default()
      };
      let ran = run(script.clone()).await;
      ran.answered(202, 65);
      assert_eq!(ran.copies, [FIRST, second(65, Over::Dial(1))], "{says:?}");
      let others = Says::Fails(Io, Unprocessed);
      let ran = run(Script { others, ..script }).await;
      ran.failed(Io, Unknown, 65);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e09_nothing_was_done() {
    // One stream was refused. Its connection goes on, and the repeat says that it is one.
    let script = Script {
      first: Some((Says::Refuses(Reset, Unprocessed, REJECTED), 60)),
      opens: Some(20),
      dials: vec![(Brings::Early, 20)],
      ..Script::default()
    };
    let ran = run(script.clone()).await;
    ran.answered(202, 60);
    let again = Copied {
      is_reused: true,
      after_refusal: true,
      ..second(60, Over::Early)
    };
    assert_eq!(ran.copies, [FIRST, again]);
    let others = Says::Fails(Io, Unprocessed);
    let ran = run(Script { others, ..script }).await;
    ran.failed(Io, Unprocessed, 60);

    // A GOAWAY: that connection takes no requests any more. It comes behind the handshake, or with
    // its end, and then the pool has just given that connection to the checkout.
    for at in [60, 20] {
      let ran = run(Script {
        first: Some((Says::Refuses(Closed, Unprocessed, NO_ERROR), at)),
        opens: Some(20),
        closes: Some(at),
        dials: vec![(Brings::Early, 20), (Brings::H2, 5)],
        ..Script::default()
      })
      .await;
      ran.answered(202, at + 5);
      assert_eq!(ran.copies, [FIRST, second(at + 5, Over::Dial(1))], "{at}");
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e10_not_again() {
    for says in [
      Says::Fails(Timeout(Phase::ResponseHead), Unknown),
      Says::Fails(Timeout(Phase::Write), Unknown),
      Says::Fails(Timeout(Phase::Body), Unknown),
      Says::Fails(Timeout(Phase::Total), Unknown),
      Says::Fails(Refused(Limit::Head), Unknown),
      Says::Fails(InvalidMessage, Unprocessed),
      Says::Fails(Protocol, Unknown),
      Says::Fails(Decode, Unknown),
      Says::Fails(BodySource, Unknown),
      Says::Refuses(Reset, Unknown, REJECTED),
      Says::Refuses(Reset, Unknown, 0x0102),
      Says::Fails(ShutDown, Unknown),
      Says::Fails(ShutDown, Unprocessed),
      Says::Fails(Internal, Unknown),
    ] {
      for opens in [None, Some(20)] {
        let ran = run(Script {
          first: Some((says, 60)),
          opens,
          dials: vec![(Brings::H2, 100)],
          ..Script::default()
        })
        .await;
        let (Says::Fails(kind, class) | Says::Refuses(kind, class, _)) = says else {
          unreachable!("each of them fails");
        };
        ran.failed(kind, class, 60);
        assert_eq!(ran.copies, [FIRST], "{says:?}");
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn e11_a_moment_too_late() {
    for says in [
      Says::Fails(Closed, Unprocessed),
      Says::Fails(PoolFull, Unprocessed),
    ] {
      let script = Script {
        first: Some((says, 0)),
        dials: vec![(Brings::H1, 30)],
        ..Script::default()
      };
      let ran = run(script.clone()).await;
      ran.answered(202, 30);
      assert_eq!(ran.copies, [FIRST, second(30, Over::Dial(0))], "{says:?}");
      let others = Says::Fails(Io, IdleClosed);
      let ran = run(Script { others, ..script }).await;
      ran.failed(Io, IdleClosed, 30);
    }
  }

  /// The mark says nothing any more, and the connection of the pool is not needed.
  #[tokio::test(start_paused = true)]
  async fn e12_the_handshake_ends_first() {
    let ran = run(Script {
      first: Some((Says::Status(200), 40)),
      opens: Some(0),
      dials: vec![(Brings::Early, 0)],
      ..Script::default()
    })
    .await;
    ran.answered(200, 40);
    assert_eq!(ran.copies, [FIRST]);
    assert_eq!(ran.stats.shared(), 1);
  }

  #[tokio::test(start_paused = true)]
  async fn e13_the_pool_gives_an_error() {
    let fails = Script {
      dials: vec![(Brings::Fails(Resolve), 50)],
      ..Script::default()
    };
    let ran = run(fails.clone()).await;
    ran.failed(Resolve, Unknown, 50);
    assert_eq!(ran.copies, [FIRST]);

    // Or its clock. The only place is that of another request, which dials.
    let options = ClientOptions::new()
      .with_timeouts(no_clocks().with_pool_wait(Some(ms(300))))
      .with_pool(PoolLimits::default().with_max_connections_per_origin(1));
    let (client, world) = client(Script::default(), options);
    let mut other = pin!(client.send_request(Request::get(URL).unwrap()));
    let is_ready = poll_fn(|cx| Poll::Ready(other.as_mut().poll(cx).is_ready())).await;
    assert!(!is_ready);
    let failed = client.send_request(marked()).await.unwrap_err();
    assert_eq!(failed.error().kind(), Timeout(Phase::PoolWait));
    assert_eq!(failed.error().retry_class(), Unknown);
    assert_eq!(world.now(), 300);
    assert_eq!(world.seen().copies, [FIRST]);

    // The early connection takes requests by then: the error is forgotten.
    let ran = run(Script {
      first: Some((Says::Status(200), 90)),
      opens: Some(50),
      ..fails
    })
    .await;
    ran.answered(200, 90);
    assert_eq!(ran.copies, [FIRST]);
  }

  #[tokio::test(start_paused = true)]
  async fn e14_the_second_copy_fails() {
    // The class of each copy, and of both.
    for (first, second, both) in [
      (Unprocessed, Unprocessed, Unprocessed),
      (Unprocessed, IdleClosed, IdleClosed),
      (Unprocessed, Unknown, Unknown),
      (Unknown, Unprocessed, Unknown),
      (Unknown, IdleClosed, Unknown),
      (Unknown, Unknown, Unknown),
    ] {
      for kind in [Closed, Io, Reset] {
        let script = Script {
          first: Some((Says::Fails(Connect, first), 40)),
          // As in row E7, so it goes over a connection that has waited, which may have died. An
          // ordinary request would be repeated.
          opens: Some(30),
          dials: vec![(Brings::H1, 30)],
          others: Says::Fails(kind, second),
          ..Script::default()
        };
        let ran = run(script).await;
        ran.failed(kind, both, 40);
        assert_eq!(ran.copies.len(), 2, "{kind:?}: never a third");
        assert!(ran.copies[1].is_reused);
        assert_eq!(ran.dials.len(), 1);
      }
    }
    // The pool has no connection for it.
    for (first, class) in [
      (Says::Status(425), Unprocessed),
      (Says::Fails(Tls, Unknown), Unknown),
    ] {
      let ran = run(Script {
        first: Some((first, 20)),
        dials: vec![(Brings::Fails(Resolve), 60)],
        ..Script::default()
      })
      .await;
      ran.failed(Resolve, class, 60);
      assert_eq!(ran.copies, [FIRST]);
    }
  }

  /// At that moment, whoever moves the early connection.
  #[tokio::test(start_paused = true)]
  async fn e15_total_is_over() {
    let total = || {
      let options = ClientOptions::new().with_timeouts(no_clocks());
      options.with_total_timeout(ms(300))
    };
    for (what, script, class, copies) in [
      ("the handshake goes on", Script::default(), Unknown, 1),
      (
        "the handshake has ended",
        Script {
          opens: Some(20),
          dials: vec![(Brings::Early, 20)],
          ..Script::default()
        },
        Unknown,
        1,
      ),
      (
        "the second copy waits for its connection",
        Script {
          first: Some((Says::Status(425), 20)),
          ..Script::default()
        },
        Unprocessed,
        1,
      ),
      (
        "the second copy is out",
        Script {
          first: Some((Says::Status(425), 20)),
          opens: Some(20),
          dials: vec![(Brings::Early, 20)],
          others: Says::Never,
          ..Script::default()
        },
        Unknown,
        2,
      ),
    ] {
      let ran = run_and_look(script, total(), 0).await;
      ran.failed(Timeout(Phase::Total), class, 300);
      assert_eq!(ran.copies.len(), copies, "{what}");
    }

    // Nobody waits for it any more: both copies end with it.
    let options = ClientOptions::new().with_timeouts(no_clocks());
    let (client, world) = client(Script::default(), options);
    let request = timeout(ms(50), client.send_request(marked())).await;
    assert!(request.is_err());
    assert_eq!(world.seen().copies, [FIRST]);
    drop(client);
    sleep(ms(1)).await;
    assert_eq!(
      Arc::strong_count(&world),
      1,
      "an exchange or a dial goes on"
    );
  }

  #[tokio::test(start_paused = true)]
  async fn e16_another_version() {
    for class in [Unknown, Unprocessed] {
      for remembers in [true, false] {
        // The pool has said nothing yet, or has given the very same connection back, or an error.
        for (dial, opens) in [
          ((Brings::Never, 0), None),
          ((Brings::Early, 20), Some(20)),
          ((Brings::Fails(Resolve), 20), Some(20)),
        ] {
          let label = format!("{class:?}, {dial:?}, remembers: {remembers}");
          let script = Script {
            first: Some((Says::Refuses(OtherVersion, class, VERSION_FALLBACK), 60)),
            opens,
            dials: vec![dial, (Brings::H2, 5)],
            remembers,
            ..Script::default()
          };
          let ran = run(script.clone()).await;
          ran.answered(202, 65);
          assert_eq!(ran.copies, [FIRST, second(65, Over::Dial(1))], "{label}");
          assert_eq!(ran.dials, [(0, Version::H3), (60, Version::H2)], "{label}");
          assert_eq!(ran.other_versions, [1], "{label}: before the second dial");
          let others = Says::Fails(Io, Unprocessed);
          let ran = run(Script { others, ..script }).await;
          ran.failed(Io, class, 65);
        }
      }
    }

    // The next request does not ask for HTTP/3 again.
    let options = ClientOptions::new().with_timeouts(no_clocks());
    let script = Script {
      first: Some((Says::Refuses(OtherVersion, Unknown, VERSION_FALLBACK), 20)),
      opens: Some(20),
      dials: vec![(Brings::Early, 20), (Brings::H2, 5)],
      ..Script::default()
    };
    let (client, world) = client(script, options);
    for _ in 0..3 {
      let answer = client.send_request(marked()).await.unwrap();
      assert_eq!(answer.status().code(), 202);
    }
    let seen = world.seen();
    assert_eq!(seen.copies.len(), 4);
    for copy in &seen.copies[2..] {
      assert_eq!((copy.over, copy.is_reused), (Over::Dial(1), true));
    }
    assert_eq!(seen.dials.len(), 2);
  }
}

/// Nothing goes early that must not, or that need not: one copy, over a connection of the pool.
#[tokio::test(start_paused = true)]
async fn an_open_connection_is_used() {
  // Every method, body and mark. Trailers are looked at behind this, where the request goes out.
  let safe = ["GET", "HEAD", "OPTIONS", "TRACE"];
  let others = ["POST", "PUT", "PATCH", "DELETE", "get", "PURGE"];
  for method in safe.into_iter().chain(others) {
    for (content, body) in [
      ("none", Body::empty()),
      ("empty", Body::from("")),
      ("body", Body::from("body")),
      ("unknown", Body::channel(1).1),
    ] {
      let is_empty = matches!(content, "none" | "empty");
      let head = Method::new(method).unwrap();
      let request = Request::new(head, URL).unwrap().with_body(body);
      assert!(!may_go(&request), "{method}, {content}: without a mark");
      // Its caller calls it idempotent, so the method alone stands against it.
      let request = request.with_early_data(true).with_idempotent(true);
      let may = safe.contains(&method) && is_empty;
      assert_eq!(may_go(&request), may, "{method}, {content}");
      let request = request.with_retry(false);
      assert!(!may_go(&request), "{method}, {content}: not to be repeated");
      let request = request.with_retry(true).with_idempotent(false);
      assert!(!may_go(&request), "{method}, {content}: not idempotent");
    }
  }
  let mut trailers = Fields::new();
  trailers.append("x-end", "1").unwrap();
  let body = Body::full_with_trailers(Vec::new(), trailers);
  assert!(may_go(&marked().with_body(body)));

  // Nobody asks for an early connection.
  let options = || ClientOptions::new().with_timeouts(no_clocks());
  let script = Script {
    first: Some((Says::Status(200), 0)),
    dials: vec![(Brings::H2, 5)],
    ..Script::default()
  };
  let post = Request::new(Method::POST, URL).unwrap();
  let http = Request::get("http://localhost/").unwrap();
  for (what, request, options) in [
    ("no mark", Request::get(URL).unwrap(), options()),
    ("an order", post.with_early_data(true), options()),
    ("a body", marked().with_body("body"), options()),
    ("no repeat", marked().with_retry(false), options()),
    ("http", http.with_early_data(true), options()),
    ("redirects", marked(), options().with_redirects(1)),
  ] {
    let (client, world) = client(script.clone(), options);
    let answer = client.send_request(request).await.unwrap();
    assert_eq!(answer.status().code(), 202, "{what}");
    let seen = world.seen();
    assert_eq!(seen.asked, 0, "{what}");
    assert_eq!(seen.copies.len(), 1, "{what}");
    assert_eq!((seen.copies[0].at, seen.copies[0].over), (5, Over::Dial(0)));
  }

  // Here it is asked for, and no attempt has begun a moment ago.
  let none = Script {
    first: None,
    ..script.clone()
  };
  let (client, world) = client(none, options());
  let answer = client.send_request(marked()).await.unwrap();
  assert_eq!(answer.status().code(), 202);
  let asked = world.seen().asked;
  assert!(asked > 0);
  // Now the pool has an open connection. That wins, and nobody asks.
  let answer = client.send_request(marked()).await.unwrap();
  assert_eq!(answer.status().code(), 202);
  let seen = world.seen();
  assert_eq!(seen.asked, asked);
  let copies: Vec<_> = seen
    .copies
    .iter()
    .map(|copy| (copy.at, copy.over))
    .collect();
  assert_eq!(copies, [(5, Over::Dial(0)); 2]);
}

// ---------------------------------------------------------------------------------------------
// every_order
// ---------------------------------------------------------------------------------------------

/// The moments at which something happens, in milliseconds.
const MOMENTS: [u64; 4] = [0, 50, 100, 5_000];

/// One way in which the first copy ends.
struct Way {
  name: &'static str,
  row: &'static str,
  /// A second copy follows.
  follows: bool,
  class: &'static str,
  says: Says,
}

const fn way(
  name: &'static str,
  row: &'static str,
  follows: bool,
  class: &'static str,
  says: Says,
) -> Way {
  Way {
    name,
    row,
    follows,
    class,
    says,
  }
}

const UNKNOWN: &str = "Unknown";
const UNPROCESSED: &str = "Unprocessed";

static WAYS: [Way; 10] = {
  use ErrorKind::{Connect, Io, OtherVersion, PoolFull, Reset, Timeout, Tls};
  use RetryClass::{Unknown, Unprocessed};
  let head = Timeout(Phase::ResponseHead);
  [
    way("answer", "E1", false, "-", Says::Status(200)),
    way("425", "E2", true, UNPROCESSED, Says::Status(425)),
    way(
      "refused",
      "E3",
      true,
      UNKNOWN,
      Says::Fails(Connect, Unknown),
    ),
    way(
      "attempt-unknown",
      "E4",
      true,
      UNKNOWN,
      Says::Fails(Tls, Unknown),
    ),
    way(
      "attempt-unprocessed",
      "E4",
      true,
      UNPROCESSED,
      Says::Fails(Tls, Unprocessed),
    ),
    way("lost", "E8", true, UNKNOWN, Says::Fails(Io, Unknown)),
    way(
      "says-no",
      "E9",
      true,
      UNPROCESSED,
      Says::Refuses(Reset, Unprocessed, 0x010b),
    ),
    way(
      "not-again",
      "E10",
      false,
      UNKNOWN,
      Says::Fails(head, Unknown),
    ),
    way(
      "too-late",
      "E11",
      true,
      UNPROCESSED,
      Says::Fails(PoolFull, Unprocessed),
    ),
    way(
      "other-version",
      "E16",
      true,
      UNKNOWN,
      Says::Fails(OtherVersion, Unknown),
    ),
  ]
};

/// What the pool says to the checkout beside the first copy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PoolSays {
  Lease(u64),
  Error(u64),
  Never,
}

/// What of the pool's word is left when the first copy ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Beside {
  /// It has not spoken yet.
  Waits,
  /// Its connection went back at this moment.
  Returned(u64),
  /// Its error was forgotten.
  Forgotten,
}

/// One line of the table.
struct Line {
  /// `answer(1st)`, `error(1st)`, `error(pool)`, `second` or `pending`.
  result: &'static str,
  /// When the result is there, or when the second copy or its checkout begins.
  moment: Option<u64>,
  copies: usize,
  /// What the second copy goes over.
  over: &'static str,
  /// What became of the connection of the checkout beside the first copy.
  lease: String,
  /// Of an error. Of a second copy: the best class that it can fail with.
  class: &'static str,
  other_version: bool,
  rows: Vec<&'static str>,
  ties: String,
}

/// What the rules say.
///
/// - What the pool says first ends the wait for the first copy, be it a connection or an error,
///   unless the early connection takes requests by then.
/// - If both come in one moment the end of the first copy counts, and the early connection takes
///   requests by then if it does so in that moment.
/// - The second copy goes over what the checkout beside the first one gives, or, if that has spoken
///   already, over what a new one gives.
fn expected(first: Option<(&Way, u64)>, pool: PoolSays, opens: Option<u64>) -> Line {
  let never = u64::MAX;
  let ends = first.map_or(never, |(_, at)| at);
  let (speaks, is_lease) = match pool {
    PoolSays::Lease(at) => (at, true),
    PoolSays::Error(at) => (at, false),
    PoolSays::Never => (never, false),
  };
  let opens = opens.unwrap_or(never);

  if ends <= speaks {
    let is_tie = ends == speaks && pool != PoolSays::Never;
    let ties = if is_tie { "D" } else { "" };
    return first_ends(first, pool, Beside::Waits, Vec::new(), ties);
  }
  if opens <= speaks {
    let ties = if opens == speaks { "O" } else { "" };
    return if is_lease {
      first_ends(first, pool, Beside::Returned(speaks), vec!["E7"], ties)
    } else {
      let rows = vec!["E13(forgotten)"];
      first_ends(first, pool, Beside::Forgotten, rows, ties)
    };
  }
  let line = Line {
    result: "second",
    moment: Some(speaks),
    copies: 2,
    over: "lease",
    lease: "used".to_owned(),
    class: UNKNOWN,
    other_version: false,
    rows: vec!["E5"],
    ties: String::new(),
  };
  if is_lease {
    return line;
  }
  Line {
    result: "error(pool)",
    copies: 1,
    over: "-",
    lease: "not-taken".to_owned(),
    rows: vec!["E13"],
    ..line
  }
}

fn first_ends(
  first: Option<(&Way, u64)>,
  pool: PoolSays,
  beside: Beside,
  mut rows: Vec<&'static str>,
  ties: &str,
) -> Line {
  let lease = match beside {
    Beside::Returned(at) => format!("back@{at}"),
    Beside::Waits | Beside::Forgotten => "not-taken".to_owned(),
  };
  let mut line = Line {
    result: "pending",
    moment: None,
    copies: 1,
    over: "-",
    lease,
    class: UNKNOWN,
    other_version: false,
    rows: Vec::new(),
    ties: ties.to_owned(),
  };
  if let Some((way, at)) = first {
    rows.push(way.row);
    line.class = way.class;
    if !way.follows {
      line.moment = Some(at);
      line.result = match way.name {
        "answer" => "answer(1st)",
        _ => "error(1st)",
      };
    } else if way.name == "other-version" || beside != Beside::Waits {
      line.moment = Some(at);
      line.result = "second";
      line.copies = 2;
      line.other_version = way.name == "other-version";
      line.over = if line.other_version {
        "new-checkout<=h2"
      } else {
        "new-checkout"
      };
    } else if let PoolSays::Lease(speaks) = pool {
      line.moment = Some(speaks);
      line.result = "second";
      line.copies = 2;
      line.over = "lease";
      line.lease = "used".to_owned();
    } else if let PoolSays::Error(speaks) = pool {
      // The pool's own errors are `Unprocessed`, so the class is that of the first copy.
      rows.push("E14");
      line.moment = Some(speaks);
      line.result = "error(pool)";
    }
  }
  line.rows = rows;
  line
}

/// Every end of the first copy, every word of the pool, and every moment from which on the early
/// connection takes requests, each at each of the four moments or never.
///
/// The table was written from the rules alone, before this code was there. The digest is that of
/// its text.
#[tokio::test(start_paused = true)]
async fn every_order() {
  const DIGEST: u64 = 0x665a_c0ee_5f65_c112;

  let ends = WAYS
    .iter()
    .flat_map(|way| MOMENTS.map(|at| Some((way, at))));
  let firsts: Vec<_> = ends.chain([None]).collect();
  let pools: Vec<_> = MOMENTS
    .map(PoolSays::Lease)
    .into_iter()
    .chain(MOMENTS.map(PoolSays::Error))
    .chain([PoolSays::Never])
    .collect();
  let opens: Vec<_> = MOMENTS.map(Some).into_iter().chain([None]).collect();

  let or_dash = |text: String| {
    if text.is_empty() {
      "-".to_owned()
    } else {
      text
    }
  };
  let or_never = |at: Option<u64>| at.map_or("never".to_owned(), |at| at.to_string());
  let mut lines = 0_usize;
  let mut ties = 0_usize;
  let mut digest = 0xcbf2_9ce4_8422_2325_u64;
  for &first in &firsts {
    for &pool in &pools {
      for &opens in &opens {
        let line = expected(first, pool, opens);
        let case = format!(
          "first={:<24} checkout={:<10} open={:<5}",
          first.map_or("never".to_owned(), |(way, at)| format!("{}@{at}", way.name)),
          match pool {
            PoolSays::Lease(at) => format!("lease@{at}"),
            PoolSays::Error(at) => format!("error@{at}"),
            PoolSays::Never => "never".to_owned(),
          },
          or_never(opens),
        );
        compare(&case, first, pool, opens, &line).await;

        lines += 1;
        ties += usize::from(!line.ties.is_empty());
        let text = format!(
          "{case} -> result={:<14} moment={:<5} n={} over={:<16} lease={:<9} class={:<11} \
           ov={:<3} row={:<18} ties={}\n",
          line.result,
          line.moment.map_or("-".to_owned(), |at| at.to_string()),
          line.copies,
          line.over,
          line.lease,
          line.class,
          if line.other_version { "yes" } else { "no" },
          or_dash(line.rows.join("+")),
          or_dash(line.ties),
        );
        // FNV-1a.
        for octet in text.bytes() {
          digest = (digest ^ u64::from(octet)).wrapping_mul(0x0100_0000_01b3);
        }
      }
    }
  }
  assert_eq!((lines, ties), (1_845, 528));
  assert_eq!(digest, DIGEST, "the table itself has changed: {digest:#x}");
}

/// The error of the pool. Nothing else fails like this.
const OF_THE_POOL: ErrorKind = ErrorKind::Resolve;

/// Runs one line of the table, with a connection for one request and with one that requests share.
async fn compare(
  case: &str,
  first: Option<(&Way, u64)>,
  pool: PoolSays,
  opens: Option<u64>,
  line: &Line,
) {
  let class_of = |class: RetryClass| match class {
    RetryClass::Unprocessed => UNPROCESSED,
    RetryClass::IdleClosed => "IdleClosed",
    RetryClass::Unknown => UNKNOWN,
  };
  for brings in [Brings::H1, Brings::H2] {
    let label = format!("{case}, {brings:?}");
    let script = Script {
      first: Some(first.map_or((Says::Never, 0), |(way, at)| (way.says, at))),
      opens,
      dials: vec![
        match pool {
          PoolSays::Lease(at) => (brings, at),
          PoolSays::Error(at) => (Brings::Fails(OF_THE_POOL), at),
          PoolSays::Never => (Brings::Never, 0),
        },
        (Brings::H1, 0),
      ],
      ..Script::default()
    };
    let returned = line.lease.strip_prefix("back@");
    let look = returned.map_or(0, |at| at.parse().unwrap());
    let options = || ClientOptions::new().with_timeouts(no_clocks());
    let ran = run_and_look(script.clone(), options(), look).await;

    let result = match ran.result {
      None => "pending",
      Some(Ok(status)) if status.code() == 202 => "second",
      Some(Ok(status)) => {
        assert_eq!(status.code(), 200, "{label}");
        "answer(1st)"
      }
      Some(Err((OF_THE_POOL, class))) => {
        assert_eq!(class_of(class), line.class, "{label}");
        "error(pool)"
      }
      Some(Err((kind, class))) => {
        let (way, _) = first.unwrap();
        assert_eq!(way.says, Says::Fails(kind, class), "{label}");
        assert_eq!(class_of(class), line.class, "{label}");
        "error(1st)"
      }
    };
    assert_eq!(result, line.result, "{label}");
    assert_eq!(ran.copies.len(), line.copies, "{label}");
    assert_eq!(ran.copies[0], FIRST, "{label}");
    let told = usize::from(line.other_version);
    assert_eq!(ran.other_versions.len(), told, "{label}");
    if returned.is_some() {
      let in_pool = ran.stats.idle() + ran.stats.shared();
      assert_eq!(in_pool, 1, "{label}: it went back");
    }
    if result != "second" {
      let at = ran.result.is_some().then_some(ran.at);
      assert_eq!(at, line.moment, "{label}");
      continue;
    }

    let copy = ran.copies[1];
    assert_eq!(Some(copy.at), line.moment, "{label}");
    assert!(!copy.is_marked, "{label}");
    let is_refusal = matches!(first, Some((way, _)) if way.name == "says-no");
    let is_refusal = is_refusal && !line.rows.contains(&"E5");
    assert_eq!(copy.after_refusal, is_refusal, "{label}");
    // A connection that is given out directly was made for this request.
    let over = match (copy.over, copy.is_reused) {
      (Over::Dial(0), false) => "lease",
      (Over::Dial(0), true) if returned.is_some() => line.over,
      (Over::Dial(1), false) if returned.is_none() => {
        let at_most = match line.over {
          "new-checkout<=h2" => Version::H2,
          _ => Version::H3,
        };
        assert_eq!(ran.dials[1], (copy.at, at_most), "{label}");
        line.over
      }
      _ => "another one",
    };
    assert_eq!(over, line.over, "{label}");

    // The same, and the second copy fails as well as it can.
    let fails = Says::Fails(ErrorKind::Closed, RetryClass::Unprocessed);
    let script = Script {
      others: fails,
      ..script
    };
    let ran = run_and_look(script, options(), 0).await;
    let Some(Err((ErrorKind::Closed, class))) = ran.result else {
      panic!("{label}: {:?}", ran.result);
    };
    assert_eq!(class_of(class), line.class, "{label}");
    assert_eq!(ran.copies.len(), 2, "{label}: never a third");
  }
}
