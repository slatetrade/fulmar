use super::*;
use std::{cell::Cell, mem, rc::Rc};

/// A shared connection that answers what a test has set.
#[derive(Clone)]
struct Line(Rc<LineState>);

struct LineState {
  version: Version,
  is_open: Cell<bool>,
  free: Cell<usize>,
  queued: Cell<usize>,
}

impl Line {
  fn new(version: Version, free: usize) -> Self {
    Self(Rc::new(LineState {
      version,
      is_open: Cell::new(true),
      free: Cell::new(free),
      queued: Cell::new(0),
    }))
  }
}

impl Shared for Line {
  fn version(&self) -> Version {
    self.0.version
  }

  fn is_open(&self) -> bool {
    self.0.is_open.get()
  }

  fn free_streams(&self) -> usize {
    self.0.free.get()
  }

  fn queued(&self) -> usize {
    self.0.queued.get()
  }
}

impl PartialEq for Line {
  fn eq(&self, other: &Self) -> bool {
    Rc::ptr_eq(&self.0, &other.0)
  }
}

/// Requests and exclusive connections are numbers.
type Order = Go<u32, Line>;
type Answer = Checkout<u32, Line>;

const DIALS: Answer = Checkout::Go(Go::Dial);
const WAITS_FOR_A_DIAL: Answer = Checkout::Wait(WaitsFor::Dial);
const WAITS_FOR_A_PLACE: Answer = Checkout::Wait(WaitsFor::Place);

fn takes(connection: u32) -> Answer {
  Checkout::Go(Go::Take(connection))
}

fn shares(line: &Line) -> Answer {
  Checkout::Go(Go::Share(line.clone()))
}

/// A pool, and what it has told since somebody asked.
struct Bench {
  pool: Pool<u32, Line, u32>,
  now: Instant,
  told: Vec<(u32, Order)>,
}

impl Bench {
  /// An origin that may give shared connections. An idle one is kept for a minute.
  fn new(limits: PoolLimits) -> Self {
    Self::with(limits, false)
  }

  /// An origin that gives none.
  fn exclusive(limits: PoolLimits) -> Self {
    Self::with(limits, true)
  }

  fn with(limits: PoolLimits, exclusive: bool) -> Self {
    Self {
      pool: Pool::new(limits, Some(Duration::from_secs(60)), exclusive),
      now: Instant::now(),
      told: Vec::new(),
    }
  }

  /// Calls the machine, and looks at its state after that.
  fn call<R>(
    &mut self,
    call: impl FnOnce(&mut Pool<u32, Line, u32>, Instant, &mut dyn FnMut(u32, Order)) -> R,
  ) -> R {
    let told = &mut self.told;
    let result = call(&mut self.pool, self.now, &mut |waiter, go| {
      told.push((waiter, go));
    });
    self.check();
    result
  }

  /// Every waiter has a reason that holds, and stands in its lane.
  fn check(&self) {
    let pool = &self.pool;
    let most = pool.limits.max_shared_per_origin();
    for known in &pool.waiters {
      let open = pool.open_for(known.want).count;
      let alike = pool.dials_like(known.want);
      let holds = match known.reason {
        WaitsFor::Dial => alike > 0 && open < most,
        WaitsFor::Place => open == 0 && !pool.may_dial(known.want),
        WaitsFor::Beside => alike > 0,
      };
      assert!(holds, "{} waits for {:?}", known.waiter, known.reason);
    }
    let is_normal = |known: &Waiter<u32>| known.want.lane() == Lane::Normal;
    assert!(pool.waiters.iter().is_sorted_by_key(is_normal));
    assert!(pool.places() <= pool.limits.max_connections_per_origin());
  }

  /// A request without any wish asks, and nobody follows what it hears.
  fn checkout(&mut self) -> Answer {
    self.call(|pool, now, _| pool.checkout(now, Want::new()))
  }

  /// A request asks, and does in the same critical section what it has to.
  fn request(&mut self, number: u32, want: Want) -> Answer {
    let answer = self.pool.checkout(self.now, want);
    self.follow(number, want, &answer);
    answer
  }

  fn follow(&mut self, number: u32, want: Want, answer: &Answer) {
    let reason = match answer {
      Checkout::Wait(reason) => Some(*reason),
      Checkout::Go(Go::Dial | Go::Replace(_)) => {
        let waits = self.pool.is_exclusive(want);
        waits.then_some(WaitsFor::Beside)
      }
      Checkout::Go(_) | Checkout::Full => None,
    };
    if let Some(reason) = reason {
      self.pool.wait(want, reason, number);
    }
    self.check();
  }

  /// The end of a dial: what the request does now that has begun it, and a connection to be closed.
  fn dialed(
    &mut self,
    want: Want,
    by: Option<u32>,
    outcome: Dialed<u32, Line>,
  ) -> (Option<Answer>, Option<Line>) {
    let mut settled = self.call(|pool, now, tell| pool.dialed(now, want, by, outcome, tell));
    let (next, surplus) = (settled.next(), settled.surplus());
    if let (Some(by), Some(next)) = (by, &next) {
      self.follow(by, want, next);
    }
    (next, surplus)
  }

  fn gave_up(&mut self, want: Want) {
    self.call(|pool, now, tell| pool.gave_up(now, want, tell));
  }

  fn goes_on(&mut self, want: Want) -> bool {
    self.call(|pool, now, tell| pool.goes_on(now, want, tell))
  }

  fn late_dialed(&mut self, want: Want, outcome: Dialed<u32, Line>) -> Option<Line> {
    self.call(|pool, now, tell| pool.late_dialed(now, want, outcome, tell))
  }

  fn park(&mut self, connection: u32, hint: Option<Duration>) -> Option<u32> {
    self.call(|pool, now, tell| pool.park(now, connection, hint, tell))
  }

  fn closed(&mut self) {
    self.call(|pool, now, tell| pool.closed(now, tell));
  }

  fn changed(&mut self) {
    self.call(|pool, now, tell| pool.changed(now, tell));
  }

  fn offer(&mut self, line: &Line) -> Option<Line> {
    self.call(|pool, now, tell| pool.offer(now, line.clone(), tell))
  }

  fn ended(&mut self, line: &Line) -> Option<Line> {
    line.0.is_open.set(false);
    self.call(|pool, now, tell| pool.ended(now, |known| known == line, tell))
  }

  fn expire(&mut self) -> Option<u32> {
    self.call(|pool, now, tell| pool.expire(now, tell))
  }

  /// A shared connection that is there from the start.
  fn line(&mut self, version: Version, free: usize) -> Line {
    let line = Line::new(version, free);
    assert!(self.offer(&line).is_none());
    line
  }

  /// So many exclusive connections, each made for a request that has it still. They have the
  /// numbers from 1 on.
  fn busy(&mut self, count: u32) {
    let want = at_most(Version::Http11);
    for number in 1..=count {
      assert_eq!(self.pool.checkout(self.now, want), DIALS);
      let (next, _) = self.dialed(want, Some(0), Dialed::Exclusive(number));
      assert_eq!(next, Some(takes(number)));
    }
  }

  /// Opens a connection again, or closes it for new requests.
  fn set_open(&mut self, line: &Line, yes: bool) {
    line.0.is_open.set(yes);
    self.changed();
  }

  fn told(&mut self) -> Vec<(u32, Order)> {
    mem::take(&mut self.told)
  }

  /// Dialing, busy, idle, shared, draining, waiting.
  fn counts(&self) -> [usize; 6] {
    let stats = self.pool.stats();
    [
      stats.dialing(),
      stats.busy(),
      stats.idle(),
      stats.shared(),
      stats.draining(),
      stats.waiting(),
    ]
  }

  fn pass(&mut self, seconds: u64) {
    self.now += Duration::from_secs(seconds);
  }
}

fn at_most(version: Version) -> Want {
  Want::new().with_at_most(version)
}

fn urgent() -> Want {
  Want::new().with_lane(Lane::Urgent)
}

fn fresh() -> Want {
  Want::new().with_fresh(true)
}

fn places(places: usize) -> PoolLimits {
  PoolLimits::default().with_max_connections_per_origin(places)
}

#[test]
fn row_p0() {
  let mut bench = Bench::new(places(5));
  let line = bench.line(Version::H2, 4);
  assert_eq!(bench.checkout(), shares(&line));

  // Streams are free, but it is not open. So it is as if it were not there.
  bench.set_open(&line, false);
  assert_eq!(bench.counts(), [0, 0, 0, 0, 1, 0]);
  assert_eq!(bench.checkout(), DIALS);
  bench.gave_up(Want::new());

  bench.set_open(&line, true);
  assert_eq!(bench.checkout(), shares(&line));
  assert!(bench.ended(&line).is_some());
  assert!(bench.ended(&line).is_none());
  assert!(bench.pool.is_empty());
}

#[test]
fn row_p0a() {
  // One place, and a connection that is not open. Request 1 dials, and the others wait.
  let mut bench = Bench::new(places(1));
  let line = bench.line(Version::H2, 1);
  bench.set_open(&line, false);
  assert_eq!(bench.request(1, at_most(Version::Http11)), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_PLACE);
  assert_eq!(
    bench.request(3, at_most(Version::Http11)),
    WAITS_FOR_A_PLACE
  );
  assert_eq!(bench.request(4, urgent()), WAITS_FOR_A_PLACE);
  // It is open again: whoever may use it goes on, and the others wait as before.
  bench.set_open(&line, true);
  let share = || Go::Share(line.clone());
  assert_eq!(bench.told(), [(4, share()), (2, share())]);
  assert_eq!(bench.counts(), [1, 0, 0, 1, 0, 1]);

  // A request that dials goes into it too, and does not dial once more. Its dial goes on.
  let mut bench = Bench::exclusive(places(5));
  let line = bench.line(Version::H2, 1);
  bench.set_open(&line, false);
  assert_eq!(bench.request(1, Want::new()), DIALS);
  bench.changed();
  assert!(bench.told().is_empty());
  bench.set_open(&line, true);
  assert_eq!(bench.told(), [(1, Go::Share(line.clone()))]);
  let (next, _) = bench.dialed(Want::new(), None, Dialed::Exclusive(9));
  assert_eq!(next, None);
  assert_eq!(bench.counts(), [0, 0, 1, 1, 0, 0]);
}

/// A connection that takes no more requests can bring others into play that are full.
#[test]
fn row_p0a_when_one_closes() {
  for says_so_before in [true, false] {
    let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
    let versions = [Version::H3, Version::H2, Version::H2];
    let [three, one, two] = versions.map(|version| bench.line(version, 0));
    two.0.queued.set(1);
    // Beside the one of HTTP/3 there may be another one, and request 2 waits for that.
    assert_eq!(bench.request(1, Want::new()), DIALS);
    assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
    if says_so_before {
      bench.set_open(&three, false);
    } else {
      assert!(bench.ended(&three).is_some());
    }
    // Of HTTP/2 there are as many as may be.
    assert_eq!(bench.told(), [(2, Go::Share(one))]);
  }
}

#[test]
fn row_p0b() {
  let mut bench = Bench::new(places(5));
  let old = bench.line(Version::H3, 5);
  bench.set_open(&old, false);
  let young = bench.line(Version::H3, 1);
  bench.set_open(&old, true);
  // Both are open. The one that came last counts, although the other one has more free streams.
  assert_eq!(bench.counts(), [0, 0, 0, 1, 1, 0]);
  assert_eq!(bench.checkout(), shares(&young));
}

#[test]
fn row_p1() {
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(3));
  bench.busy(1);
  assert_eq!(bench.park(1, None), None);
  let lines = [1, 3, 2].map(|free| bench.line(Version::H2, free));
  assert_eq!(bench.checkout(), shares(&lines[1]));
  lines[1].0.free.set(0);
  assert_eq!(bench.checkout(), shares(&lines[2]));
}

#[test]
fn row_p1a() {
  // With a free stream it is P1, and without one there may be a second connection.
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
  let line = bench.line(Version::H2, 1);
  assert_eq!(bench.checkout(), shares(&line));
  line.0.free.set(0);
  assert_eq!(bench.checkout(), DIALS);

  // An idle connection does not keep a request from it: the origin is not known as exclusive.
  let mut bench = Bench::new(places(5));
  bench.busy(1);
  assert_eq!(bench.park(1, None), None);
  assert_eq!(bench.checkout(), DIALS);
}

#[test]
fn row_p1c() {
  let mut bench = Bench::new(places(5));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
  // Only a dial like its own is worth waiting for.
  assert_eq!(bench.request(3, at_most(Version::H2)), DIALS);
  assert_eq!(bench.request(4, at_most(Version::Http11)), DIALS);

  // Beside a full connection too, as long as its result would be kept.
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
  bench.line(Version::H2, 0);
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
}

#[test]
fn row_p1b() {
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
  let lines = [3, 1].map(|queued| {
    let line = bench.line(Version::H2, 0);
    line.0.queued.set(queued);
    line
  });
  // As many as may be are there, and all are full.
  assert_eq!(bench.request(1, Want::new()), shares(&lines[1]));
  lines[1].0.queued.set(4);
  assert_eq!(bench.request(2, Want::new()), shares(&lines[0]));
  assert_eq!(bench.counts(), [0, 0, 0, 2, 0, 0]);
}

#[test]
fn row_p2() {
  let mut bench = Bench::exclusive(places(5));
  bench.busy(3);
  for connection in [2, 1, 3] {
    assert_eq!(bench.park(connection, None), None);
  }
  // The one that was used last, although a dial is allowed.
  assert_eq!(bench.checkout(), takes(3));
  assert_eq!(bench.checkout(), takes(1));
  assert_eq!(bench.pool.checkout(bench.now, fresh()), DIALS);
  // One that is too old is passed over, also if nobody has taken it out yet.
  bench.pass(60);
  assert_eq!(bench.checkout(), DIALS);
  assert_eq!(bench.counts(), [2, 2, 1, 0, 0, 0]);
}

#[test]
fn row_p3() {
  let mut bench = Bench::exclusive(places(3).with_urgent_reserve(1));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), DIALS);
  // The last place is for the urgent ones.
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_PLACE);
  assert_eq!(bench.request(4, urgent()), DIALS);
  assert_eq!(bench.request(5, urgent()), WAITS_FOR_A_PLACE);
}

#[test]
fn row_p4() {
  let mut bench = Bench::exclusive(places(2));
  bench.busy(2);
  assert_eq!(bench.park(1, None), None);
  bench.pass(1);
  assert_eq!(bench.park(2, None), None);
  // No place is free, and it takes none that was idle.
  let replaces = |connection| Checkout::Go(Go::Replace(connection));
  assert_eq!(bench.pool.checkout(bench.now, fresh()), replaces(1));
  assert_eq!(bench.counts(), [1, 0, 1, 0, 0, 0]);
  // The other one is too old for everybody.
  bench.pass(60);
  assert_eq!(bench.checkout(), replaces(2));
  assert_eq!(bench.counts(), [2, 0, 0, 0, 0, 0]);

  // No dial is allowed while too many are draining, in no place.
  let mut bench = Bench::new(places(1).with_max_draining_per_origin(1));
  bench.busy(1);
  assert_eq!(bench.park(1, None), None);
  let line = bench.line(Version::H2, 1);
  bench.set_open(&line, false);
  assert_eq!(bench.request(2, fresh()), WAITS_FOR_A_PLACE);
}

#[test]
fn row_p5() {
  let mut bench = Bench::exclusive(places(1));
  bench.busy(1);
  assert_eq!(bench.request(2, fresh()), WAITS_FOR_A_PLACE);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_PLACE);
  assert_eq!(bench.counts(), [0, 1, 0, 0, 0, 2]);
}

#[test]
fn row_p6() {
  let mut bench = Bench::exclusive(places(1).with_max_waiters_per_origin(1));
  // A request that dials is in the queue as well, and is not counted.
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_PLACE);
  assert_eq!(bench.request(3, urgent()), Checkout::Full);
  bench.pool.cancel(2);
  assert_eq!(bench.request(3, urgent()), WAITS_FOR_A_PLACE);
}

#[test]
fn row_p7() {
  // Whatever they wait for, and the urgent ones first: a place, a dial, their own dial.
  let mut bench = Bench::new(places(3));
  bench.busy(1);
  assert_eq!(bench.request(2, Want::new()), DIALS);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_DIAL);
  assert_eq!(bench.request(4, at_most(Version::Http11)), DIALS);
  let http1 = urgent().with_at_most(Version::Http11);
  assert_eq!(bench.request(5, http1), WAITS_FOR_A_PLACE);
  for waiter in [5, 3, 4] {
    assert_eq!(bench.park(1, None), None);
    assert_eq!(bench.told(), [(waiter, Go::Take(1))]);
  }
  assert_eq!(bench.park(1, None), None);
  assert!(bench.told().is_empty());
  assert_eq!(bench.counts(), [2, 0, 1, 0, 0, 0]);
}

#[test]
fn row_p8() {
  let mut bench = Bench::exclusive(places(2));
  bench.busy(2);
  assert_eq!(bench.park(1, None), None);
  assert_eq!(bench.counts(), [0, 1, 1, 0, 0, 0]);
  assert_eq!(bench.pool.oldest_idle(), Some(bench.now));
  // A peer that keeps nothing: it comes back, and does not count any more.
  assert_eq!(bench.park(2, Some(Duration::ZERO)), Some(2));
  assert_eq!(bench.counts(), [0, 0, 1, 0, 0, 0]);
}

#[test]
fn row_p9() {
  let mut bench = Bench::exclusive(places(2));
  bench.busy(2);
  for number in 3..6 {
    assert_eq!(bench.request(number, Want::new()), WAITS_FOR_A_PLACE);
  }
  // One place, and so one goes on.
  bench.closed();
  assert_eq!(bench.told(), [(3, Go::Dial)]);
  assert_eq!(bench.counts(), [1, 1, 0, 0, 0, 2]);
  bench.closed();
  assert_eq!(bench.told(), [(4, Go::Dial)]);
}

#[test]
fn row_p9a() {
  let mut bench = Bench::new(places(1));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, at_most(Version::H2)), WAITS_FOR_A_PLACE);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_DIAL);
  assert_eq!(bench.request(4, Want::new()), WAITS_FOR_A_DIAL);
  // Request 2 came first, but the dial is one that 3 and 4 wait for.
  bench.gave_up(Want::new());
  assert_eq!(bench.told(), [(3, Go::Dial)]);
  // Request 4 waits for that one now, and dials when it is given up too.
  bench.gave_up(Want::new());
  assert_eq!(bench.told(), [(4, Go::Dial)]);
  // Nobody waits for it: its place is free.
  bench.gave_up(Want::new());
  assert_eq!(bench.told(), [(2, Go::Dial)]);

  // Another one like it is under way.
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), DIALS);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_DIAL);
  bench.gave_up(Want::new());
  assert!(bench.told().is_empty());
  assert_eq!(bench.counts(), [1, 0, 0, 0, 0, 1]);
}

#[test]
fn row_p9b() {
  let mut bench = Bench::new(places(9));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  for number in 2..5 {
    assert_eq!(bench.request(number, Want::new()), WAITS_FOR_A_DIAL);
  }
  // Request 1 goes, and its dial goes on. Request 2 dials beside it, and the others wait for that.
  assert!(bench.goes_on(Want::new()));
  assert_eq!(bench.told(), [(2, Go::Dial)]);
  assert_eq!(bench.counts(), [2, 0, 0, 0, 0, 2]);
  // The same once more, and then two are late. The third dial ends with its request, as in P9a.
  assert!(bench.goes_on(Want::new()));
  assert_eq!(bench.told(), [(3, Go::Dial)]);
  assert!(!bench.goes_on(Want::new()));
  assert!(bench.told().is_empty());
  assert_eq!(bench.counts(), [3, 0, 0, 0, 0, 1]);
  bench.gave_up(Want::new());
  assert_eq!(bench.told(), [(4, Go::Dial)]);

  // None of the late ones is under way: with the last request gone the next one dials, and does not
  // wait for them.
  bench.gave_up(Want::new());
  assert_eq!(bench.counts(), [2, 0, 0, 0, 0, 0]);
  assert_eq!(bench.request(5, Want::new()), DIALS);

  // Each kind has two of its own, and an urgent request makes no other kind.
  for version in [Version::H2, Version::Http11] {
    for goes_on in [true, true, false] {
      assert_eq!(bench.request(6, at_most(version)), DIALS);
      bench.pool.cancel(6);
      assert_eq!(bench.goes_on(at_most(version)), goes_on, "{version:?}");
    }
    bench.gave_up(at_most(version));
  }
  assert!(!bench.goes_on(urgent()));
}

#[test]
fn a_late_dial_leaves_room_for_another_one() {
  // One connection at a time. It is P9a, as if there were no late dials.
  let mut bench = Bench::new(places(1));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
  assert!(!bench.goes_on(Want::new()));
  assert!(bench.told().is_empty());
  assert_eq!(bench.counts(), [1, 0, 0, 0, 0, 1]);
  bench.gave_up(Want::new());
  assert_eq!(bench.told(), [(2, Go::Dial)]);

  // Places count, whoever has them: a late dial too, until it ends.
  let mut bench = Bench::exclusive(places(3));
  bench.busy(1);
  assert_eq!(bench.checkout(), DIALS);
  assert!(bench.goes_on(Want::new()));
  assert_eq!(bench.request(2, Want::new()), DIALS);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_PLACE);
  assert!(!bench.goes_on(Want::new()));
  bench.late_dialed(Want::new(), Dialed::Failed);
  assert_eq!(bench.told(), [(3, Go::Dial)]);

  // The last place is kept for the urgent ones, also if it is one of them that goes.
  let mut bench = Bench::exclusive(places(3).with_urgent_reserve(1));
  bench.busy(1);
  assert_eq!(bench.checkout(), DIALS);
  assert!(!bench.goes_on(Want::new()));
  bench.gave_up(Want::new());
  assert_eq!(bench.request(2, urgent()), DIALS);
  bench.pool.cancel(2);
  assert!(!bench.goes_on(urgent()));

  // No other dial is allowed while too many are draining.
  let mut bench = Bench::new(places(9).with_max_draining_per_origin(1));
  assert_eq!(bench.checkout(), DIALS);
  let line = bench.line(Version::H2, 1);
  bench.set_open(&line, false);
  assert!(!bench.goes_on(Want::new()));
}

#[test]
fn row_p10() {
  let mut bench = Bench::new(places(4));
  bench.busy(1);
  assert_eq!(bench.request(2, Want::new()), DIALS);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_DIAL);
  assert_eq!(bench.request(4, at_most(Version::H2)), DIALS);
  assert_eq!(bench.request(5, at_most(Version::Http11)), DIALS);
  assert_eq!(
    bench.request(6, at_most(Version::Http11)),
    WAITS_FOR_A_PLACE
  );
  assert_eq!(bench.request(7, urgent()), WAITS_FOR_A_DIAL);
  // It has one free stream. The others wait inside of it, and not here. The place of the dial is
  // free.
  let line = Line::new(Version::H3, 1);
  let made = Dialed::Shared(line.clone());
  let (next, surplus) = bench.dialed(Want::new(), Some(2), made);
  assert_eq!(next, Some(shares(&line)));
  assert!(surplus.is_none());
  let share = || Go::Share(line.clone());
  assert_eq!(bench.told(), [(7, share()), (3, share()), (6, Go::Dial)]);
  assert_eq!(bench.counts(), [3, 1, 0, 1, 0, 0]);

  // An offer is for everybody who waits, and one that is not open any more for nobody.
  let mut bench = Bench::new(places(1));
  bench.busy(1);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_PLACE);
  let line = Line::new(Version::H2, 1);
  line.0.is_open.set(false);
  assert!(bench.offer(&line).is_some());
  line.0.is_open.set(true);
  assert!(bench.offer(&line).is_none());
  assert_eq!(bench.told(), [(2, Go::Share(line))]);

  // Also for a request that dials itself.
  let mut bench = Bench::exclusive(places(5));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  let line = bench.line(Version::H2, 1);
  assert_eq!(bench.told(), [(1, Go::Share(line))]);
}

#[test]
fn row_p10a() {
  let mut bench = Bench::new(places(2));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  for number in 2..5 {
    assert_eq!(bench.request(number, Want::new()), WAITS_FOR_A_DIAL);
  }
  // The origin is known as exclusive now. There is one more place, and so request 2 dials itself.
  let (next, _) = bench.dialed(Want::new(), Some(1), Dialed::Exclusive(7));
  assert_eq!(next, Some(takes(7)));
  assert_eq!(bench.told(), [(2, Go::Dial)]);
  assert_eq!(bench.counts(), [1, 1, 0, 0, 0, 2]);
  assert!(bench.pool.is_exclusive(Want::new()));

  // Request 2 has given up, and its dial went on: what it brings is for the first who waits.
  let (next, _) = bench.dialed(Want::new(), None, Dialed::Exclusive(8));
  assert_eq!(next, None);
  assert_eq!(bench.told(), [(3, Go::Take(8))]);
  // The same once more, and nobody waits.
  bench.pool.cancel(4);
  bench.closed();
  assert_eq!(bench.checkout(), DIALS);
  let (next, _) = bench.dialed(Want::new(), None, Dialed::Exclusive(9));
  assert_eq!(next, None);
  assert_eq!(bench.counts(), [0, 1, 1, 0, 0, 0]);

  // The first who waits can be one that dials itself.
  let mut bench = Bench::exclusive(places(5));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), DIALS);
  bench.pool.cancel(1);
  bench.dialed(Want::new(), None, Dialed::Exclusive(7));
  assert_eq!(bench.told(), [(2, Go::Take(7))]);
}

#[test]
fn row_p10b() {
  let mut bench = Bench::new(places(2));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
  assert_eq!(bench.request(3, at_most(Version::H2)), DIALS);
  assert_eq!(bench.request(4, at_most(Version::H2)), WAITS_FOR_A_DIAL);
  assert_eq!(
    bench.request(5, at_most(Version::Http11)),
    WAITS_FOR_A_PLACE
  );
  // Those hear of it who waited for this one, and nobody dials for the same answer.
  let (next, _) = bench.dialed(Want::new(), Some(1), Dialed::Failed);
  assert_eq!(next, Some(Checkout::Go(Go::Fail)));
  assert_eq!(bench.told(), [(2, Go::Fail), (5, Go::Dial)]);

  // While another one like it is under way, those who wait have that one.
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), DIALS);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_DIAL);
  bench.dialed(Want::new(), Some(1), Dialed::Failed);
  assert!(bench.told().is_empty());
  bench.dialed(Want::new(), None, Dialed::Failed);
  assert_eq!(bench.told(), [(3, Go::Fail)]);
}

#[test]
fn row_p10c() {
  /// Request 1 has gone and left its dial behind. Request 2 dials, and 3 waits for that.
  fn left(limits: PoolLimits) -> Bench {
    let mut bench = Bench::new(limits);
    assert_eq!(bench.request(1, Want::new()), DIALS);
    assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
    assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_DIAL);
    assert!(bench.goes_on(Want::new()));
    assert_eq!(bench.told(), [(2, Go::Dial)]);
    bench
  }

  // It fails, and nobody hears of it or learns from it. If the dial of request 2 fails too, that is
  // P10b.
  let mut bench = left(places(9));
  assert!(bench.late_dialed(Want::new(), Dialed::Failed).is_none());
  assert!(bench.told().is_empty());
  assert!(!bench.pool.is_exclusive(Want::new()));
  assert_eq!(bench.counts(), [1, 0, 0, 0, 0, 1]);
  bench.dialed(Want::new(), Some(2), Dialed::Failed);
  assert_eq!(bench.told(), [(3, Go::Fail)]);

  // But its place is free. Request 5 waits for one, because it asks for something else.
  let mut bench = left(places(3));
  assert_eq!(bench.request(4, at_most(Version::H2)), DIALS);
  let http1 = at_most(Version::Http11);
  assert_eq!(bench.request(5, http1), WAITS_FOR_A_PLACE);
  assert!(bench.late_dialed(Want::new(), Dialed::Failed).is_none());
  assert_eq!(bench.told(), [(5, Go::Dial)]);

  // A shared connection is for everybody who waits.
  let mut bench = left(places(9));
  let line = Line::new(Version::H2, 9);
  let made = Dialed::Shared(line.clone());
  assert!(bench.late_dialed(Want::new(), made).is_none());
  assert_eq!(bench.told(), [(3, Go::Share(line.clone()))]);
  assert_eq!(bench.counts(), [1, 0, 0, 1, 0, 0]);
  // The one of request 2 is one too many then, and that is P14.
  let made = Dialed::Shared(Line::new(Version::H2, 9));
  let (next, surplus) = bench.dialed(Want::new(), Some(2), made);
  assert_eq!(next, Some(shares(&line)));
  assert!(surplus.is_some());

  // It can be the late one as well.
  let mut bench = left(places(9));
  let line = bench.line(Version::H2, 9);
  assert_eq!(bench.told(), [(3, Go::Share(line))]);
  let new = Line::new(Version::H2, 9);
  let surplus = bench.late_dialed(Want::new(), Dialed::Shared(new.clone()));
  assert!(surplus == Some(new));
  assert!(bench.told().is_empty());

  // An exclusive one is for the first who waits. The origin is known as exclusive now, and so
  // request 3 waits for no dial any more.
  let mut bench = left(places(9));
  assert_eq!(bench.request(4, Want::new()), WAITS_FOR_A_DIAL);
  let made = Dialed::Exclusive(7);
  assert!(bench.late_dialed(Want::new(), made).is_none());
  assert_eq!(bench.told(), [(3, Go::Take(7)), (4, Go::Dial)]);
  assert!(bench.pool.is_exclusive(Want::new()));
  assert_eq!(bench.counts(), [2, 1, 0, 0, 0, 0]);

  // And if nobody waits it is idle.
  let mut bench = Bench::new(places(9));
  assert_eq!(bench.checkout(), DIALS);
  assert!(bench.goes_on(Want::new()));
  assert!(!bench.pool.is_empty());
  let made = Dialed::Exclusive(7);
  assert!(bench.late_dialed(Want::new(), made).is_none());
  assert_eq!(bench.counts(), [0, 0, 1, 0, 0, 0]);
  assert_eq!(bench.checkout(), takes(7));
}

#[test]
fn row_p11() {
  let mut bench = Bench::exclusive(places(1));
  bench.busy(1);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_PLACE);
  assert_eq!(bench.request(3, Want::new()), WAITS_FOR_A_PLACE);
  bench.pool.cancel(2);
  bench.pool.cancel(2);
  assert_eq!(bench.park(1, None), None);
  assert_eq!(bench.told(), [(3, Go::Take(1))]);
}

#[test]
fn row_p12() {
  let mut bench = Bench::exclusive(places(3));
  bench.busy(3);
  for connection in [1, 2, 3] {
    assert_eq!(bench.park(connection, None), None);
    bench.pass(1);
  }
  // Each of the three ways to leave gives a place back.
  assert_eq!(bench.pool.idle(), 3);
  let spoiled = bench.call(|pool, now, tell| pool.look(now, |known| *known == 2, tell));
  assert_eq!(spoiled, Some(2));
  let oldest = bench.call(|pool, now, tell| pool.take_oldest_idle(now, tell));
  assert_eq!(oldest, Some(1));
  assert_eq!(bench.expire(), None);
  bench.pass(60);
  assert_eq!(bench.expire(), Some(3));
  assert_eq!(bench.expire(), None);
  let oldest = bench.call(|pool, now, tell| pool.take_oldest_idle(now, tell));
  assert_eq!(oldest, None);
  assert!(bench.pool.is_empty());

  // Those who wait ask again. Here a connection is open again, and nobody has said so yet.
  let mut bench = Bench::new(places(1).with_max_draining_per_origin(1));
  bench.busy(1);
  assert_eq!(bench.park(1, None), None);
  let line = bench.line(Version::H2, 1);
  bench.set_open(&line, false);
  assert_eq!(bench.request(2, fresh()), WAITS_FOR_A_PLACE);
  line.0.is_open.set(true);
  let oldest = bench.call(|pool, now, tell| pool.take_oldest_idle(now, tell));
  assert_eq!(oldest, Some(1));
  assert_eq!(bench.told(), [(2, Go::Share(line))]);
}

#[test]
fn row_p12a() {
  let mut bench = Bench::exclusive(places(1));
  bench.busy(1);
  assert_eq!(bench.request(2, urgent()), WAITS_FOR_A_PLACE);
  // The place is the one of the dead connection, and it is not for request 2.
  let next = bench.call(|pool, now, tell| pool.again(now, Want::new(), tell));
  assert_eq!(next, DIALS);
  assert!(bench.told().is_empty());
  assert_eq!(bench.counts(), [1, 0, 0, 0, 0, 1]);

  // It may not use the last place, and then that is for those who wait.
  let mut bench = Bench::exclusive(places(2).with_urgent_reserve(1));
  bench.busy(1);
  assert_eq!(bench.request(0, urgent()), DIALS);
  assert_eq!(bench.request(2, urgent()), WAITS_FOR_A_PLACE);
  let next = bench.call(|pool, now, tell| pool.again(now, Want::new(), tell));
  assert_eq!(next, WAITS_FOR_A_PLACE);
  assert_eq!(bench.told(), [(2, Go::Dial)]);
}

#[test]
fn row_p13() {
  let mut bench = Bench::new(places(5));
  let line = bench.line(Version::H2, 0);
  assert_eq!(bench.request(1, Want::new()), shares(&line));
  // It waits inside of the connection. The pool has nobody to tell when a stream is free.
  assert_eq!(bench.counts(), [0, 0, 0, 1, 0, 0]);
  line.0.free.set(1);
  bench.changed();
  assert!(bench.told().is_empty());
}

#[test]
fn row_p14() {
  // One is there already, from an offer. The new one is closed, and everybody goes into the old
  // one.
  let mut bench = Bench::new(places(5));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  let line = bench.line(Version::H2, 0);
  let new = Line::new(Version::H2, 9);
  let made = Dialed::Shared(new.clone());
  let (next, surplus) = bench.dialed(Want::new(), Some(1), made);
  assert_eq!(next, Some(shares(&line)));
  assert!(surplus == Some(new));
  assert_eq!(bench.counts(), [0, 0, 0, 1, 0, 0]);

  // A second one may be there, but all that a dial brings is of a version that is complete. A
  // request that dialled again would go on like that for ever.
  let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
  let versions = [Version::H3, Version::H2, Version::H2];
  let [three, ..] = versions.map(|version| bench.line(version, 0));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
  let made = Dialed::Shared(Line::new(Version::H2, 9));
  let (next, surplus) = bench.dialed(Want::new(), Some(1), made);
  assert_eq!(next, Some(shares(&three)));
  assert!(surplus.is_some());
  assert_eq!(bench.told(), [(2, Go::Share(three))]);
}

#[test]
fn a_failed_dial_beside_an_open_connection() {
  // With a free stream and without one. It is the same whether the dial has failed on the wire or
  // has got no permit: the machine hears `Failed`.
  for free in [1, 0] {
    let mut bench = Bench::new(places(5).with_max_shared_per_origin(2));
    let line = bench.line(Version::H2, 0);
    assert_eq!(bench.request(1, Want::new()), DIALS);
    assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
    line.0.free.set(free);
    let (next, _) = bench.dialed(Want::new(), Some(1), Dialed::Failed);
    assert_eq!(next, Some(shares(&line)));
    assert_eq!(bench.told(), [(2, Go::Share(line))]);
    assert_eq!(bench.counts(), [0, 0, 0, 1, 0, 0]);
  }
}

#[test]
fn nobody_waits_beside_an_open_connection() {
  let mut bench = Bench::new(places(1));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
  // It is full from the start, and the dial may bring a higher version. Nobody waits for that.
  let line = bench.line(Version::H2, 0);
  assert_eq!(bench.told(), [(2, Go::Share(line.clone()))]);
  for want in [Want::new(), at_most(Version::H2), urgent(), fresh()] {
    assert_eq!(bench.request(3, want), shares(&line));
  }
  assert_eq!(
    bench.request(4, at_most(Version::Http11)),
    WAITS_FOR_A_PLACE
  );
  assert_eq!(bench.counts(), [1, 0, 0, 1, 0, 1]);
}

#[test]
fn the_highest_version_is_taken() {
  let mut bench = Bench::new(places(5));
  let two = bench.line(Version::H2, 9);
  let three = bench.line(Version::H3, 0);
  // Also if it is full, and the other one is not.
  assert_eq!(bench.request(1, Want::new()), shares(&three));
  assert_eq!(bench.request(2, at_most(Version::H2)), shares(&two));
  assert_eq!(bench.request(3, at_most(Version::Http11)), DIALS);
  assert_eq!(bench.request(4, at_most(Version::Http10)), DIALS);
  bench.set_open(&three, false);
  assert_eq!(bench.request(5, Want::new()), shares(&two));
}

#[test]
fn urgent_first_then_the_oldest() {
  let mut bench = Bench::exclusive(places(1));
  bench.busy(1);
  let wants = [Want::new(), urgent(), Want::new(), urgent()];
  for (number, want) in (2..).zip(wants) {
    assert_eq!(bench.request(number, want), WAITS_FOR_A_PLACE);
  }
  for number in [3, 5, 2, 4] {
    assert_eq!(bench.park(1, None), None);
    assert_eq!(bench.told(), [(number, Go::Take(1))]);
  }
}

#[test]
fn a_waiter_keeps_its_turn() {
  // Request 2 waits for a dial, then for a place, and never goes behind request 3.
  let mut bench = Bench::new(places(1));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  assert_eq!(bench.request(2, Want::new()), WAITS_FOR_A_DIAL);
  assert_eq!(bench.request(3, at_most(Version::H2)), WAITS_FOR_A_PLACE);
  bench.dialed(Want::new(), Some(1), Dialed::Exclusive(1));
  assert!(bench.told().is_empty());
  let waiters = bench.pool.waiters.iter();
  let reasons: Vec<_> = waiters.map(|known| known.reason).collect();
  assert_eq!(reasons, [WaitsFor::Place, WaitsFor::Place]);
  assert_eq!(bench.park(1, None), None);
  assert_eq!(bench.told(), [(2, Go::Take(1))]);
}

#[test]
fn fresh_takes_no_idle_connection() {
  let mut bench = Bench::exclusive(places(2));
  bench.busy(2);
  assert_eq!(bench.park(1, None), None);
  assert_eq!(bench.request(3, fresh()), Checkout::Go(Go::Replace(1)));
  // One that somebody parks at this moment worked a moment ago.
  assert_eq!(bench.request(4, fresh()), WAITS_FOR_A_PLACE);
  for number in [3, 4] {
    assert_eq!(bench.park(2, None), None);
    assert_eq!(bench.told(), [(number, Go::Take(2))]);
  }
}

#[test]
fn a_hint_shortens_the_wait() {
  let seconds = Duration::from_secs;
  // One second less than the peer has said, and never longer than our own minute.
  for (hint, kept) in [
    (Some(0), None),
    (Some(1), None),
    (Some(2), Some(1)),
    (Some(31), Some(30)),
    (Some(100), Some(60)),
    (None, Some(60)),
  ] {
    let mut bench = Bench::exclusive(places(2));
    bench.busy(1);
    let back = bench.park(1, hint.map(seconds));
    assert_eq!(back.is_none(), kept.is_some(), "{hint:?}");
    let deadline = kept.map(|kept| bench.now + seconds(kept));
    assert_eq!(bench.pool.deadline(), deadline, "{hint:?}");
  }

  // The deadline is that of the first one to go, which need not be the one that is idle for
  // longest.
  let mut bench = Bench::exclusive(places(2));
  bench.busy(2);
  assert_eq!(bench.park(1, None), None);
  assert_eq!(bench.park(2, Some(seconds(11))), None);
  bench.pass(9);
  assert_eq!(bench.expire(), None);
  bench.pass(1);
  assert_eq!(bench.pool.deadline(), Some(bench.now));
  assert_eq!(bench.checkout(), takes(1));
  assert_eq!(bench.expire(), Some(2));
  assert_eq!(bench.pool.deadline(), None);
}

#[test]
fn an_idle_connection_without_a_limit_and_one_that_may_not_be_idle() {
  let now = Instant::now();
  let want = Want::new().with_fresh(true);

  // Without a limit of our own only the hint counts.
  let mut pool: Pool<u32, Line, u32> = Pool::new(places(2), None, true);
  let hint = Duration::from_secs(5);
  let deadline = now + Duration::from_secs(4);
  for (connection, hint, deadline) in [(1, None, None), (2, Some(hint), Some(deadline))] {
    assert_eq!(pool.checkout(now, want), DIALS);
    let made = Dialed::Exclusive(connection);
    let mut settled = pool.dialed(now, want, Some(0), made, |_, _| ());
    assert_eq!(settled.next(), Some(takes(connection)));
    assert_eq!(pool.park(now, connection, hint, |_, _| ()), None);
    assert_eq!(pool.deadline(), deadline);
  }

  // Nothing may be idle at all, and nobody wants what a dial has brought: `expire` gives it out.
  let mut pool: Pool<u32, Line, u32> = Pool::new(places(2), Some(Duration::ZERO), true);
  assert_eq!(pool.checkout(now, want), DIALS);
  let mut settled = pool.dialed(now, want, None, Dialed::Exclusive(1), |_, _| ());
  assert_eq!(settled.next(), None);
  assert_eq!(pool.deadline(), Some(now));
  assert_eq!(pool.expire(now, |_, _| ()), Some(1));
  assert!(pool.is_empty());
}

#[test]
fn a_path_comes_back_beside_a_second_connection() {
  for most in [1, 2] {
    let mut bench = Bench::new(places(9).with_max_shared_per_origin(most));
    // As many as may be, and the path of the first one is in doubt.
    let old: Vec<_> = (0..most).map(|_| bench.line(Version::H3, 7)).collect();
    bench.set_open(&old[0], false);
    let young = bench.line(Version::H3, 9);
    bench.set_open(&old[0], true);
    // All are open, and nothing was given back to be closed. The oldest one gets nothing new.
    assert_eq!(bench.pool.shared().len(), most + 1);
    assert!(bench.pool.shared().iter().all(|line| line.is_open()));
    assert_eq!(bench.counts(), [0, 0, 0, most, 1, 0]);
    assert_eq!(bench.checkout(), shares(&young));
    young.0.free.set(0);
    let next = if most == 1 { &young } else { &old[1] };
    assert_eq!(bench.checkout(), shares(next));

    // The young one ends. The oldest one counts again, and nobody dials.
    assert!(bench.ended(&young).is_some());
    assert_eq!(bench.counts(), [0, 0, 0, most, 0, 0]);
    old[0].0.free.set(8);
    assert_eq!(bench.checkout(), shares(&old[0]));
  }
}

#[test]
fn the_draining_ones_are_a_limit() {
  let mut bench = Bench::new(places(5).with_max_draining_per_origin(2));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  let draining = [1, 2].map(|free| {
    let line = bench.line(Version::H2, free);
    bench.set_open(&line, false);
    line
  });
  // Both came while request 1 dialled, and it goes on: nobody was waiting for them.
  assert_eq!(bench.counts(), [1, 0, 0, 0, 2, 0]);
  // The dial was allowed before. What it brings is one too many now, and so is an offer.
  assert!(bench.offer(&Line::new(Version::H3, 1)).is_some());
  let made = Dialed::Shared(Line::new(Version::H2, 1));
  let (next, surplus) = bench.dialed(Want::new(), Some(1), made);
  assert_eq!(next, Some(WAITS_FOR_A_PLACE));
  assert!(surplus.is_some());
  // Places are free, and still nobody dials, urgent or not. One of them ends, and one request does.
  assert_eq!(bench.request(2, urgent()), WAITS_FOR_A_PLACE);
  assert!(bench.told().is_empty());
  assert!(bench.ended(&draining[1]).is_some());
  assert_eq!(bench.told(), [(2, Go::Dial)]);
  assert_eq!(bench.counts(), [1, 0, 0, 0, 1, 1]);
}

#[test]
fn a_repeat_over_http_1_teaches_nothing() {
  let mut bench = Bench::new(places(100));
  let line = bench.line(Version::H2, 100);
  let repeat = at_most(Version::Http11).with_fresh(true);
  assert!(bench.pool.is_exclusive(repeat));
  assert_eq!(bench.request(0, repeat), DIALS);
  let (next, _) = bench.dialed(repeat, Some(0), Dialed::Exclusive(1));
  assert_eq!(next, Some(takes(1)));
  assert!(!bench.pool.is_exclusive(Want::new()));

  // The connection ends. Of 100 requests one dials, and the others wait for that.
  assert!(bench.ended(&line).is_some());
  assert_eq!(bench.request(1, Want::new()), DIALS);
  for number in 2..101 {
    assert_eq!(bench.request(number, Want::new()), WAITS_FOR_A_DIAL);
  }
  assert_eq!(bench.counts(), [1, 1, 0, 0, 0, 99]);

  // What a dial has taught holds until the next one that could bring both, and an offer is none.
  let mut bench = Bench::new(places(9));
  assert_eq!(bench.request(1, Want::new()), DIALS);
  bench.dialed(Want::new(), Some(1), Dialed::Exclusive(1));
  assert!(bench.pool.is_exclusive(Want::new()));
  let line = bench.line(Version::H2, 1);
  assert!(bench.pool.is_exclusive(Want::new()));
  assert!(bench.ended(&line).is_some());
  assert_eq!(bench.request(2, Want::new()), DIALS);
  let made = Dialed::Shared(Line::new(Version::H2, 1));
  bench.dialed(Want::new(), Some(2), made);
  assert!(!bench.pool.is_exclusive(Want::new()));
}

/// Without them nobody could ever go on, or a request would dial for ever.
#[test]
fn limits_of_0_count_as_1() {
  let nothing = places(0)
    .with_max_shared_per_origin(0)
    .with_max_draining_per_origin(0)
    .with_urgent_reserve(9);
  let mut bench = Bench::new(nothing);
  assert_eq!(bench.request(1, Want::new()), DIALS);
  let line = Line::new(Version::H2, 1);
  let made = Dialed::Shared(line.clone());
  let (next, surplus) = bench.dialed(Want::new(), Some(1), made);
  assert_eq!(next, Some(shares(&line)));
  assert!(surplus.is_none());
}

/// A debug build panics at the first of them.
#[cfg(not(debug_assertions))]
#[test]
fn wrong_calls_do_no_harm() {
  let mut bench = Bench::new(places(1));
  bench.closed();
  assert_eq!(bench.park(1, None), Some(1));
  bench.gave_up(Want::new());
  bench.pool.cancel(1);
  assert!(bench.ended(&Line::new(Version::H2, 1)).is_none());
  assert!(bench.offer(&Line::new(Version::Http11, 1)).is_some());
  assert!(bench.late_dialed(Want::new(), Dialed::Failed).is_none());
  assert!(bench.pool.is_empty());

  // It is a checkout like any other.
  let next = bench.call(|pool, now, tell| pool.again(now, Want::new(), tell));
  assert_eq!(next, DIALS);
  bench.gave_up(Want::new());

  // The end of a dial that nobody has begun: the request gets what it brings, and that counts.
  let (next, _) = bench.dialed(Want::new(), Some(1), Dialed::Exclusive(1));
  assert_eq!(next, Some(takes(1)));
  assert_eq!(bench.counts(), [0, 1, 0, 0, 0, 0]);
  bench.closed();
  let (next, _) = bench.dialed(Want::new(), Some(1), Dialed::Failed);
  assert_eq!(next, Some(Checkout::Go(Go::Fail)));

  // Somebody who waits twice leaves once and for all.
  bench.busy(1);
  for _ in 0..2 {
    let want = at_most(Version::Http11);
    bench.pool.wait(want, WaitsFor::Place, 2);
  }
  bench.pool.cancel(2);
  bench.closed();
  assert!(bench.pool.is_empty());
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "no connection is busy")]
fn a_wrong_call_shows_in_a_debug_build() {
  Bench::new(places(1)).closed();
}

#[test]
fn nothing_of_a_connection_is_printed() {
  let mut pool: Pool<&str, Line, u32> = Pool::new(places(2), None, true);
  let (now, want) = (Instant::now(), Want::new());
  let asked = pool.checkout(now, want);
  let made = Dialed::Exclusive("a secret");
  let mut printed = format!("{asked:?} {made:?}");
  let mut settled = pool.dialed(now, want, Some(1), made, |_, _| ());
  printed += &format!("{settled:?} {pool:?}");
  let next = settled.next();
  printed += &format!("{next:?}");
  assert!(!printed.contains("secret"), "{printed}");
  assert!(printed.contains("busy: 1"), "{printed}");
}
