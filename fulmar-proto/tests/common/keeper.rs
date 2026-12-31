//! Somebody who keeps a pool and makes no mistake. It calls the machine at random, and counts for
//! itself what every call and every answer changes. After its start it needs no memory.

use crate::random::Random;
use fulmar_proto::{
  Version,
  pool::{Checkout, Dialed, Go, Lane, Pool, PoolLimits, Shared, WaitsFor, Want},
};
use std::{
  cell::Cell,
  rc::Rc,
  time::{Duration, Instant},
};

/// A shared connection. The keeper uses one again when it is closed.
#[derive(Clone)]
struct Line(Rc<LineState>);

struct LineState {
  version: Cell<Version>,
  is_open: Cell<bool>,
  free: Cell<usize>,
  queued: Cell<usize>,
}

impl Shared for Line {
  fn version(&self) -> Version {
    self.0.version.get()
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

/// More than the limits below allow, and one that is on its way.
const LINES: usize = 8;

/// Requests and exclusive connections are numbers.
type Order = Go<u32, Line>;

struct Waiter {
  number: u32,
  want: Want,
  dials: bool,
}

struct Dial {
  want: Want,
  by: Option<u32>,
  /// Its request has gone, and it goes on.
  is_late: bool,
}

pub struct Keeper {
  machine: Pool<u32, Line, u32>,
  random: Random,
  limits: PoolLimits,
  now: Instant,
  last: u32,
  busy: Vec<u32>,
  idle: Vec<u32>,
  dials: Vec<Dial>,
  waiters: Vec<Waiter>,
  /// The shared connections that the machine does not have.
  spare: Vec<Line>,
  told: Vec<(u32, Order)>,
}

impl Keeper {
  /// `reserved`: the machine gets all of its memory at the start.
  pub fn new(seed: u64, reserved: bool) -> Self {
    let mut random = Random::new(seed);
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(1 + random.below(4))
      .with_max_shared_per_origin(1 + random.below(2))
      .with_max_draining_per_origin(1 + random.below(3))
      .with_max_waiters_per_origin(1 + random.below(6));
    let (idle, exclusive) = (Some(Duration::from_secs(60)), random.percent(25));
    let machine = if reserved {
      Pool::with_reserved(limits, idle, exclusive)
    } else {
      Pool::new(limits, idle, exclusive)
    };
    let spare = (0..LINES).map(|_| {
      Line(Rc::new(LineState {
        version: Cell::new(Version::H2),
        is_open: Cell::new(false),
        free: Cell::new(0),
        queued: Cell::new(0),
      }))
    });
    Self {
      machine,
      limits,
      now: Instant::now(),
      last: 0,
      busy: Vec::with_capacity(LINES),
      idle: Vec::with_capacity(LINES),
      dials: Vec::with_capacity(LINES),
      waiters: Vec::with_capacity(2 * LINES),
      spare: spare.collect(),
      told: Vec::with_capacity(2 * LINES),
      random,
    }
  }

  /// One call that fits, if there is one of the kind that comes up.
  pub fn step(&mut self) {
    match self.random.below(16) {
      0..=4 => self.a_request_asks(),
      5..=7 => self.a_dial_ends(),
      8 => self.a_dial_is_given_up(),
      9 | 10 => self.a_connection_is_parked(),
      11 => self.a_connection_is_dead(),
      12 => self.a_waiter_gives_up(),
      13 | 14 => self.something_shared_changes(),
      _ => self.an_idle_one_leaves(),
    }
  }

  /// Whether the machine counts as the keeper does.
  pub fn check(&self) {
    let stats = self.machine.stats();
    let waiting = self.waiters.iter().filter(|waiter| !waiter.dials).count();
    assert_eq!(stats.dialing(), self.dials.len());
    assert_eq!(stats.busy(), self.busy.len());
    assert_eq!(stats.idle(), self.idle.len());
    assert_eq!(self.machine.idle(), self.idle.len());
    assert_eq!(stats.waiting(), waiting);
    let shared = LINES - self.spare.len();
    assert_eq!(stats.shared() + stats.draining(), shared);
    assert_eq!(self.machine.shared().len(), shared);
    let places = self.dials.len() + self.busy.len() + self.idle.len();
    assert!(places <= self.limits.max_connections_per_origin());
    assert!(waiting <= self.limits.max_waiters_per_origin());
    let is_empty = places == 0 && shared == 0 && self.waiters.is_empty();
    assert_eq!(self.machine.is_empty(), is_empty);
  }

  /// A number that nobody has yet.
  fn number(&mut self) -> u32 {
    self.last += 1;
    self.last
  }

  fn a_want(&mut self) -> Want {
    let versions = [Version::Http11, Version::H2, Version::H3];
    let lanes = [Lane::Normal, Lane::Normal, Lane::Urgent];
    Want::new()
      .with_at_most(self.random.pick(&versions))
      .with_lane(self.random.pick(&lanes))
      .with_fresh(self.random.percent(20))
  }

  /// Which of so many, if there are any.
  fn one_of(&mut self, count: usize) -> Option<usize> {
    (count > 0).then(|| self.random.below(count))
  }

  fn a_request_asks(&mut self) {
    let (number, want) = (self.number(), self.a_want());
    let answer = self.machine.checkout(self.now, want);
    self.hears(number, want, answer);
  }

  fn hears(&mut self, number: u32, want: Want, answer: Checkout<u32, Line>) {
    match answer {
      Checkout::Go(go) => self.obeys(number, want, go),
      Checkout::Wait(reason) => self.waits(number, want, reason),
      Checkout::Full => {}
    }
  }

  fn waits(&mut self, number: u32, want: Want, reason: WaitsFor) {
    self.machine.wait(want, reason, number);
    self.waiters.push(Waiter {
      number,
      want,
      dials: reason == WaitsFor::Beside,
    });
  }

  fn obeys(&mut self, number: u32, want: Want, go: Order) {
    match go {
      Go::Take(connection) => {
        self.idle.retain(|&idle| idle != connection);
        self.busy.push(connection);
        return;
      }
      Go::Replace(connection) => {
        let before = self.idle.len();
        self.idle.retain(|&idle| idle != connection);
        assert_eq!(self.idle.len() + 1, before);
      }
      Go::Dial => {}
      Go::Share(_) | Go::Fail => return,
    }
    self.dials.push(Dial {
      want,
      by: Some(number),
      is_late: false,
    });
    if self.machine.is_exclusive(want) {
      self.waits(number, want, WaitsFor::Beside);
    }
  }

  /// Everybody who was told something does it.
  fn all_obey(&mut self) {
    while let Some((number, go)) = self.told.pop() {
      // Only who waits is told something, and only once.
      let is_it = |waiter: &Waiter| waiter.number == number;
      let at = self.waiters.iter().position(is_it).unwrap();
      let Waiter { want, .. } = self.waiters.swap_remove(at);
      self.leaves_its_dial(number);
      self.obeys(number, want, go);
    }
  }

  /// A request has something else, or has given up, and its dial goes on without it.
  fn leaves_its_dial(&mut self, number: u32) {
    for dial in &mut self.dials {
      if dial.by == Some(number) {
        dial.by = None;
      }
    }
  }

  /// A connection that a call has not given to anybody is idle.
  fn is_idle_if_nobody_has(&mut self, connection: u32) {
    if !self.busy.contains(&connection) {
      self.idle.push(connection);
    }
  }

  fn a_dial_ends(&mut self) {
    let Some(at) = self.one_of(self.dials.len()) else {
      return;
    };
    let Dial { want, by, is_late } = self.dials.swap_remove(at);
    self.waiters.retain(|waiter| by != Some(waiter.number));
    let versions = [Version::Http11, Version::H2, Version::H3];
    let version = self.random.pick(&versions).min(want.at_most());
    let mut connection = None;
    let outcome = if self.random.percent(20) {
      Dialed::Failed
    } else if version == Version::Http11 {
      let number = self.number();
      connection = Some(number);
      Dialed::Exclusive(number)
    } else {
      Dialed::Shared(self.a_new_line(version))
    };
    let Self { machine, told, .. } = self;
    let tell = |number, go| told.push((number, go));
    let next = if is_late {
      let surplus = machine.late_dialed(self.now, want, outcome, tell);
      self.spare.extend(surplus);
      None
    } else {
      let mut settled = machine.dialed(self.now, want, by, outcome, tell);
      self.spare.extend(settled.surplus());
      settled.next()
    };
    assert_eq!(next.is_some(), by.is_some());
    self.all_obey();
    if let (Some(by), Some(answer)) = (by, next) {
      self.hears(by, want, answer);
    }
    if let Some(connection) = connection {
      self.is_idle_if_nobody_has(connection);
    }
  }

  fn a_new_line(&mut self, version: Version) -> Line {
    let line = self.spare.pop().unwrap();
    line.0.version.set(version);
    line.0.is_open.set(true);
    line.0.free.set(self.random.below(3));
    line.0.queued.set(self.random.below(3));
    line
  }

  fn a_dial_is_given_up(&mut self) {
    let Some(at) = self.one_of(self.dials.len()) else {
      return;
    };
    let Dial { want, by, is_late } = self.dials.swap_remove(at);
    if let Some(by) = by {
      self.waiters.retain(|waiter| waiter.number != by);
      self.machine.cancel(by);
    }
    let may_go_on = !is_late && self.random.percent(70);
    let Self { machine, told, .. } = self;
    let mut tell = |number, go| told.push((number, go));
    if is_late {
      let none = machine.late_dialed(self.now, want, Dialed::Failed, tell);
      assert!(none.is_none());
    } else if may_go_on && machine.goes_on(self.now, want, &mut tell) {
      let (by, is_late) = (None, true);
      self.dials.push(Dial { want, by, is_late });
    } else {
      machine.gave_up(self.now, want, tell);
    }
    self.all_obey();
  }

  fn a_connection_is_parked(&mut self) {
    let Some(at) = self.one_of(self.busy.len()) else {
      return;
    };
    let connection = self.busy.swap_remove(at);
    let hints = [
      None,
      None,
      Some(Duration::ZERO),
      Some(Duration::from_secs(9)),
    ];
    let hint = self.random.pick(&hints);
    let Self { machine, told, .. } = self;
    let back = machine.park(self.now, connection, hint, |number, go| {
      told.push((number, go));
    });
    self.all_obey();
    if back.is_none() {
      self.is_idle_if_nobody_has(connection);
    }
  }

  /// Its request asks once more, or has nothing more to ask.
  fn a_connection_is_dead(&mut self) {
    let Some(at) = self.one_of(self.busy.len()) else {
      return;
    };
    self.busy.swap_remove(at);
    if self.random.percent(50) {
      let Self { machine, told, .. } = self;
      machine.closed(self.now, |number, go| told.push((number, go)));
      self.all_obey();
      return;
    }
    let (number, want) = (self.number(), self.a_want());
    let Self { machine, told, .. } = self;
    let answer = machine.again(self.now, want, |number, go| told.push((number, go)));
    self.all_obey();
    self.hears(number, want, answer);
  }

  fn a_waiter_gives_up(&mut self) {
    let Some(at) = self.one_of(self.waiters.len()) else {
      return;
    };
    let number = self.waiters.swap_remove(at).number;
    self.machine.cancel(number);
    self.leaves_its_dial(number);
  }

  fn something_shared_changes(&mut self) {
    let one = self.one_of(self.machine.shared().len());
    let line = one.and_then(|at| self.machine.shared().get(at).cloned());
    let kind = self.random.below(4);
    if let Some(line) = line
      && kind > 0
    {
      match kind {
        1 => line.0.free.set(self.random.below(3)),
        2 => line.0.is_open.set(!line.is_open()),
        _ => line.0.is_open.set(false),
      }
      let Self { machine, told, .. } = self;
      let tell = |number, go| told.push((number, go));
      if kind == 3 {
        let is_it = |known: &Line| Rc::ptr_eq(&known.0, &line.0);
        self.spare.extend(machine.ended(self.now, is_it, tell));
      } else {
        machine.changed(self.now, tell);
      }
    } else {
      let version = self.random.pick(&[Version::H2, Version::H3]);
      let line = self.a_new_line(version);
      let Self { machine, told, .. } = self;
      let back = machine.offer(self.now, line, |number, go| told.push((number, go)));
      self.spare.extend(back);
    }
    self.all_obey();
  }

  fn an_idle_one_leaves(&mut self) {
    self.now += Duration::from_secs(self.random.below(40) as u64);
    let one = self.one_of(self.idle.len());
    let one = one.map(|at| self.idle[at]);
    let kind = self.random.below(4);
    loop {
      let Self { machine, told, .. } = self;
      let tell = |number, go| told.push((number, go));
      let gone = match kind {
        0 => machine.look(self.now, |known| Some(*known) == one, tell),
        1 => machine.take_oldest_idle(self.now, tell),
        _ => machine.expire(self.now, tell),
      };
      let Some(gone) = gone else {
        return;
      };
      let before = self.idle.len();
      self.idle.retain(|&idle| idle != gone);
      assert_eq!(self.idle.len() + 1, before);
      self.all_obey();
      if kind == 1 {
        return;
      }
    }
  }
}
