//! The pool's machine in a small world: requests, dials, streams and sockets of two origins, which
//! share their permits.
//!
//! One step is one critical section, or one thing that happens outside of the locks. Between two
//! steps anything else may happen: another request comes, a dial ends, a future is dropped. After
//! every step the world counts for itself, and looks whether everybody who waits has a reason to.
//! At the end nobody may be left.
//!
//! `POOL_RUNS` says how many runs there are.

#[path = "common/keeper.rs"]
mod keeper;
#[path = "common/random.rs"]
mod random;

use fulmar_proto::{
  Version,
  pool::{Checkout, Dialed, Go, Lane, Pool, PoolLimits, Shared, WaitsFor, Want},
};
use keeper::Keeper;
use random::Random;
use std::{
  cell::{Cell, RefCell},
  collections::VecDeque,
  env,
  rc::Rc,
  time::{Duration, Instant},
};

/// A duty of whoever keeps the machine. The world can neglect one, and then a check has to find it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Neglects {
  Nothing,
  /// What a waiter is told lies ready for it only after the lock is free.
  FillsAfterwards,
  /// A waiter that gives up does not look whether it was given a connection.
  ForgetsConnections,
  /// A waiter that gives up does not look whether it was told to dial.
  ForgetsOrders,
  /// The answer "wait" and the place in the queue are two critical sections.
  WaitsLater,
  /// A machine that is thrown away is not marked, and a request has looked it up before.
  LeavesNoMark,
  /// A dial without a permit fails at once, although a connection is idle.
  ClosesNoIdle,
  /// Nobody says that a shared connection takes no more requests.
  SaysNoChange,
  /// A late dial fails, and nobody says so.
  ForgetsLateDials,
}

/// A shared connection.
#[derive(Clone)]
struct Line(Rc<LineState>);

struct LineState {
  version: Version,
  streams: usize,
  is_open: Cell<bool>,
  /// It is not open, and may be again.
  is_in_doubt: Cell<bool>,
  active: Cell<usize>,
  /// The requests that wait inside of it.
  queue: RefCell<VecDeque<usize>>,
}

impl Line {
  fn new(version: Version, streams: usize) -> Self {
    Self(Rc::new(LineState {
      version,
      streams,
      is_open: Cell::new(true),
      is_in_doubt: Cell::new(false),
      active: Cell::new(0),
      queue: RefCell::default(),
    }))
  }

  fn is(&self, other: &Self) -> bool {
    Rc::ptr_eq(&self.0, &other.0)
  }

  fn set(&self, is_open: bool, is_in_doubt: bool) {
    self.0.is_open.set(is_open);
    self.0.is_in_doubt.set(is_in_doubt);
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
    self.0.streams - self.0.active.get()
  }

  fn queued(&self) -> usize {
    self.0.queue.borrow().len()
  }
}

/// Requests and exclusive connections are numbers.
type Order = Go<usize, Line>;
type Machine = Pool<usize, Line, usize>;

/// The machine of an origin, behind its lock.
struct Slot {
  origin: usize,
  machine: Machine,
  /// It is out of the map, and whoever has looked it up before looks again.
  is_retired: bool,
}

struct Request {
  slot: usize,
  want: Want,
  state: State,
  /// What it was told and has not seen yet.
  cell: Option<Order>,
  is_woken: bool,
  dial: Option<usize>,
}

enum State {
  /// It has looked up its slot, and has no lock yet.
  Looks,
  /// It has heard that it has to wait, and is not in the queue.
  IsToWait(WaitsFor),
  Waits,
  Dials,
  Has(usize),
  On(Line),
  Inside(Line),
  Done,
  GaveUp,
}

struct Dial {
  slot: usize,
  want: Want,
  by: Option<usize>,
  has_permit: bool,
  /// Its request has gone, and it goes on.
  is_late: bool,
}

/// What still has to come after the lock is free.
enum Effect {
  Fill(usize, Order),
  Wake(usize),
}

/// `Err` says what is wrong.
type Checked<T> = Result<T, String>;

struct World {
  random: Random,
  neglects: Neglects,
  limits: PoolLimits,
  idle_time: Option<Duration>,
  only_http1: bool,
  most_permits: usize,
  permits: usize,
  now: Instant,
  /// The slot of each origin.
  map: [Option<usize>; 2],
  slots: Vec<Slot>,
  requests: Vec<Request>,
  /// Those that are over are gone.
  dials: Vec<Option<Dial>>,
  /// For each exclusive connection, whether its peer has closed it.
  is_dead: Vec<bool>,
  effects: Vec<Effect>,
  /// What has happened, if somebody wants to read it.
  trace: Option<Vec<String>>,
}

/// An event says whether there was something to do.
type Event = fn(&mut World) -> Checked<bool>;

const EVENTS: [(usize, Event); 16] = [
  (22, World::a_request_begins),
  (22, World::a_request_has_the_lock),
  (8, World::a_request_goes_into_the_queue),
  (14, World::an_effect_comes),
  (16, World::a_woken_request_looks),
  (16, World::a_dial_goes_on),
  (12, World::a_request_is_done),
  (10, World::a_stream_ends),
  (4, World::a_line_closes),
  (9, World::a_path_is_in_doubt),
  (2, World::an_offer_comes),
  (4, World::an_idle_one_is_spoiled),
  (3, World::time_passes),
  (3, World::an_empty_slot_leaves),
  (7, World::a_request_gives_up),
  (5, World::a_request_leaves_its_dial),
];

impl World {
  fn new(seed: u64, neglects: Neglects, traces: bool) -> Self {
    let mut random = Random::new(seed);
    let places = random.pick(&[1, 2, 3, 3, 5, 8]);
    let limits = PoolLimits::default()
      .with_max_connections_per_origin(places)
      .with_urgent_reserve(random.pick(&[0, 0, 1]).min(places - 1))
      .with_max_shared_per_origin(random.pick(&[1, 1, 1, 2, 3]))
      .with_max_draining_per_origin(3)
      .with_max_waiters_per_origin(random.pick(&[1, 9, 9, 9]));
    Self {
      neglects,
      limits,
      idle_time: random.pick(&[None, Some(Duration::from_secs(60))]),
      only_http1: random.percent(30),
      most_permits: random.pick(&[1, 2, 3, 5, 9]),
      permits: 0,
      now: Instant::now(),
      map: [None; 2],
      slots: Vec::new(),
      requests: Vec::new(),
      dials: Vec::new(),
      is_dead: Vec::new(),
      effects: Vec::new(),
      trace: traces.then(Vec::new),
      random,
    }
  }

  fn note(&mut self, text: impl FnOnce() -> String) {
    if let Some(trace) = &mut self.trace {
      trace.push(text());
    }
  }

  /// One critical section: a call of the machine. What it tells lies ready before the lock is free,
  /// and only the wake comes later.
  fn call<R>(
    &mut self,
    slot: usize,
    call: impl FnOnce(&mut Machine, Instant, &mut dyn FnMut(usize, Order)) -> R,
  ) -> Checked<R> {
    let mut told = Vec::new();
    let machine = &mut self.slots[slot].machine;
    let result = call(machine, self.now, &mut |waiter, go| {
      told.push((waiter, go));
    });
    for (waiter, go) in told {
      self.check_order(waiter, &go)?;
      self.note(|| format!("  request {waiter} is told: {go:?}"));
      if self.neglects == Neglects::FillsAfterwards {
        self.effects.push(Effect::Fill(waiter, go));
      } else {
        self.requests[waiter].cell = Some(go);
      }
      self.effects.push(Effect::Wake(waiter));
    }
    Ok(result)
  }

  /// What a request does with an answer, in the same critical section.
  fn follow(&mut self, who: usize, answer: Checkout<usize, Line>) -> Checked<()> {
    self.note(|| format!("  request {who} hears: {answer:?}"));
    match answer {
      Checkout::Go(go) => {
        self.check_order(who, &go)?;
        self.obey(who, go);
      }
      Checkout::Wait(reason) if self.neglects == Neglects::WaitsLater => {
        self.requests[who].state = State::IsToWait(reason);
      }
      Checkout::Wait(reason) => self.wait(who, reason),
      Checkout::Full => {
        let slot = self.requests[who].slot;
        let most = self.limits.max_waiters_per_origin();
        if self.slots[slot].machine.stats().waiting() < most {
          return Err(format!("full: request {who} may wait"));
        }
        self.requests[who].state = State::Done;
      }
    }
    Ok(())
  }

  fn wait(&mut self, who: usize, reason: WaitsFor) {
    let request = &mut self.requests[who];
    request.state = State::Waits;
    let machine = &mut self.slots[request.slot].machine;
    machine.wait(request.want, reason, who);
  }

  /// The same for an order.
  fn obey(&mut self, who: usize, go: Order) {
    let request = &mut self.requests[who];
    request.state = match go {
      Go::Take(connection) => State::Has(connection),
      // It hears from the connection that no request is taken any more.
      Go::Share(line) if !line.is_open() => State::Done,
      Go::Share(line) if line.free_streams() > 0 => {
        line.0.active.set(line.0.active.get() + 1);
        State::On(line)
      }
      Go::Share(line) => {
        line.0.queue.borrow_mut().push_back(who);
        State::Inside(line)
      }
      Go::Dial | Go::Replace(_) => {
        // The permit of the connection that is closed passes over.
        let has_permit = matches!(go, Go::Replace(_));
        let (slot, want) = (request.slot, request.want);
        request.dial = Some(self.dials.len());
        self.dials.push(Some(Dial {
          slot,
          want,
          by: Some(who),
          has_permit,
          is_late: false,
        }));
        let machine = &mut self.slots[slot].machine;
        if machine.is_exclusive(want) {
          machine.wait(want, WaitsFor::Beside, who);
        }
        State::Dials
      }
      Go::Fail => State::Done,
    };
  }

  fn one_of<T>(&mut self, some: Vec<T>) -> Option<T> {
    if some.is_empty() {
      return None;
    }
    let at = self.random.below(some.len());
    some.into_iter().nth(at)
  }

  /// One of the requests for which `is` says so.
  fn one_request(&mut self, is: impl Fn(&Request) -> bool) -> Option<usize> {
    let all = self.requests.iter().enumerate();
    let some: Vec<_> = all.filter(|(_, it)| is(it)).map(|(at, _)| at).collect();
    self.one_of(some)
  }

  /// One of the shared connections for which `is` says so, and its slot.
  fn one_line(&mut self, is: impl Fn(&Line) -> bool) -> Option<(usize, Line)> {
    let mut some = Vec::new();
    for (at, slot) in self.slots.iter().enumerate() {
      let lines = slot.machine.shared().iter().filter(|line| is(line));
      some.extend(lines.map(|line| (at, line.clone())));
    }
    self.one_of(some)
  }

  fn look_up(&mut self, origin: usize) -> usize {
    let slots = &mut self.slots;
    *self.map[origin].get_or_insert_with(|| {
      slots.push(Slot {
        origin,
        machine: Pool::new(self.limits, self.idle_time, self.only_http1),
        is_retired: false,
      });
      slots.len() - 1
    })
  }

  fn a_request_begins(&mut self) -> Checked<bool> {
    if self.requests.iter().filter(|it| it.is_active()).count() >= 7 {
      return Ok(false);
    }
    let origin = usize::from(self.random.percent(25));
    let versions = [
      Version::H3,
      Version::H3,
      Version::H3,
      Version::H2,
      Version::Http11,
    ];
    let mut want = Want::new()
      .with_at_most(self.random.pick(&versions))
      .with_fresh(self.random.percent(20));
    if self.random.percent(20) {
      want = want.with_lane(Lane::Urgent);
    }
    let who = self.requests.len();
    self.note(|| format!("request {who} looks up origin {origin}: {want:?}"));
    let slot = self.look_up(origin);
    self.requests.push(Request {
      slot,
      want,
      state: State::Looks,
      cell: None,
      is_woken: false,
      dial: None,
    });
    Ok(true)
  }

  fn a_request_has_the_lock(&mut self) -> Checked<bool> {
    let Some(who) = self.one_request(|it| matches!(it.state, State::Looks)) else {
      return Ok(false);
    };
    let (slot, want) = (self.requests[who].slot, self.requests[who].want);
    if self.slots[slot].is_retired {
      self.note(|| format!("request {who} finds a slot that is retired, and looks again"));
      self.requests[who].slot = self.look_up(self.slots[slot].origin);
      return Ok(true);
    }
    self.note(|| format!("request {who} asks"));
    let answer = self.call(slot, |machine, now, _| machine.checkout(now, want))?;
    self.follow(who, answer)?;
    Ok(true)
  }

  fn a_request_goes_into_the_queue(&mut self) -> Checked<bool> {
    let is_late = |it: &Request| matches!(it.state, State::IsToWait(_));
    let Some(who) = self.one_request(is_late) else {
      return Ok(false);
    };
    if let State::IsToWait(reason) = self.requests[who].state {
      self.note(|| format!("request {who} goes into the queue"));
      self.wait(who, reason);
    }
    Ok(true)
  }

  fn an_effect_comes(&mut self) -> Checked<bool> {
    if self.effects.is_empty() {
      return Ok(false);
    }
    // Wakes come in any order. What is filled in late comes before its wake.
    let at = if self.neglects == Neglects::FillsAfterwards {
      0
    } else {
      self.random.below(self.effects.len())
    };
    match self.effects.remove(at) {
      Effect::Wake(who) => self.requests[who].is_woken = true,
      // Nobody looks into the cell of a request that is gone.
      Effect::Fill(who, _) if matches!(self.requests[who].state, State::GaveUp) => {}
      Effect::Fill(who, go) => self.requests[who].cell = Some(go),
    }
    Ok(true)
  }

  fn a_woken_request_looks(&mut self) -> Checked<bool> {
    let is_polled = |it: &Request| it.is_woken && matches!(it.state, State::Waits | State::Dials);
    let Some(who) = self.one_request(is_polled) else {
      return Ok(false);
    };
    let request = &mut self.requests[who];
    request.is_woken = false;
    if let Some(go) = request.cell.take() {
      // It has got something before its own dial has ended, and that goes on without it.
      if let Some(dial) = request.dial.take()
        && let Some(dial) = &mut self.dials[dial]
      {
        dial.by = None;
      }
      self.note(|| format!("request {who} finds what it was told: {go:?}"));
      self.obey(who, go);
    }
    Ok(true)
  }

  fn a_dial_goes_on(&mut self) -> Checked<bool> {
    let mut some = Vec::new();
    for (at, dial) in self.dials.iter().enumerate() {
      let Some(dial) = dial else { continue };
      // One whose request was told something else is polled by that request first.
      if dial.by.is_none_or(|by| self.requests[by].cell.is_none()) {
        some.push((at, dial.slot, dial.want, dial.has_permit));
      }
    }
    let Some((at, slot, want, has_permit)) = self.one_of(some) else {
      return Ok(false);
    };
    if !has_permit {
      self.a_dial_asks_for_a_permit(at)?;
      return Ok(true);
    }
    let outcome = if self.random.percent(20) {
      Dialed::Failed
    } else {
      let brings = [Version::Http11, Version::H2, Version::H2, Version::H3];
      let may_be = |version: &Version| {
        *version <= want.at_most() && (!self.only_http1 || *version == Version::Http11)
      };
      let some: Vec<_> = brings.into_iter().filter(may_be).collect();
      match self.random.pick(&some) {
        Version::Http11 => Dialed::Exclusive(self.a_new_connection()),
        version => Dialed::Shared(Line::new(version, self.random.pick(&[1, 2, 4]))),
      }
    };
    self.a_dial_ends(at, slot, outcome)?;
    Ok(true)
  }

  fn a_new_connection(&mut self) -> usize {
    self.is_dead.push(false);
    self.is_dead.len() - 1
  }

  fn a_dial_asks_for_a_permit(&mut self, at: usize) -> Checked<()> {
    if self.permits < self.most_permits {
      self.permits += 1;
      self.note(|| format!("dial {at} has a permit"));
      self.permit(at);
      return Ok(());
    }
    // The connection that has been idle for longest gives its own, whatever its origin is.
    let slots = self.slots.iter().enumerate();
    let idle = slots.filter_map(|(at, slot)| Some((slot.machine.oldest_idle()?, at)));
    if let Some((_, slot)) = idle.min() {
      if self.neglects == Neglects::ClosesNoIdle {
        return Err(format!("permits: dial {at} gets none, and one is idle"));
      }
      let closed = self.call(slot, |machine, now, tell| {
        machine.take_oldest_idle(now, tell)
      })?;
      self.note(|| format!("dial {at} has the permit of connection {closed:?}, which closes"));
      self.permit(at);
      return Ok(());
    }
    let slot = self.dials[at].as_ref().map_or(0, |dial| dial.slot);
    self.note(|| format!("dial {at} gets no permit"));
    self.a_dial_ends(at, slot, Dialed::Failed)
  }

  fn permit(&mut self, dial: usize) {
    if let Some(dial) = &mut self.dials[dial] {
      dial.has_permit = true;
    }
  }

  fn a_dial_ends(&mut self, at: usize, slot: usize, outcome: Dialed<usize, Line>) -> Checked<()> {
    self.note(|| format!("dial {at} ends: {outcome:?}"));
    let Some(dial) = self.dials[at].take() else {
      return Ok(());
    };
    if dial.has_permit && matches!(outcome, Dialed::Failed) {
      self.permits -= 1;
    }
    if dial.is_late {
      return self.a_late_dial_ends(slot, dial.want, outcome);
    }
    if let Some(by) = dial.by {
      self.requests[by].dial = None;
    }
    let mut settled = self.call(slot, |machine, now, tell| {
      machine.dialed(now, dial.want, dial.by, outcome, tell)
    })?;
    if let Some(line) = settled.surplus() {
      self.give_back(&line)?;
    }
    match (dial.by, settled.next()) {
      (Some(by), Some(answer)) => self.follow(by, answer),
      (None, None) => Ok(()),
      (by, answer) => Err(format!("dialed: {by:?} hears {answer:?}")),
    }
  }

  fn a_late_dial_ends(
    &mut self,
    slot: usize,
    want: Want,
    outcome: Dialed<usize, Line>,
  ) -> Checked<()> {
    let fails = |world: &Self| {
      let orders = world.orders(slot);
      orders.filter(|go| matches!(go, Go::Fail)).count()
    };
    let has_failed = matches!(outcome, Dialed::Failed);
    if has_failed && self.neglects == Neglects::ForgetsLateDials {
      return Ok(());
    }
    let before = fails(self);
    let back = self.call(slot, |machine, now, tell| {
      machine.late_dialed(now, want, outcome, tell)
    })?;
    if fails(self) > before {
      return Err("late: somebody hears of a failure".into());
    }
    match back {
      Some(_) if has_failed => Err("late: a failure brings a connection".into()),
      Some(line) => self.give_back(&line),
      None => Ok(()),
    }
  }

  /// Closes a new connection that is one too many.
  fn give_back(&mut self, line: &Line) -> Checked<()> {
    self.permits -= 1;
    if line.0.active.get() > 0 || line.queued() > 0 {
      return Err("closed: a connection with requests in it".into());
    }
    Ok(())
  }

  fn a_request_is_done(&mut self) -> Checked<bool> {
    let has_one = |it: &Request| matches!(it.state, State::Has(_));
    let Some(who) = self.one_request(has_one) else {
      return Ok(false);
    };
    let (slot, want) = (self.requests[who].slot, self.requests[who].want);
    let State::Has(connection) = self.requests[who].state else {
      return Ok(false);
    };
    if self.is_dead[connection] {
      self.note(|| format!("request {who} finds connection {connection} dead"));
      self.permits -= 1;
      let answer = self.call(slot, |machine, now, tell| machine.again(now, want, tell))?;
      self.follow(who, answer)?;
      return Ok(true);
    }
    self.requests[who].state = State::Done;
    if self.random.percent(70) {
      let hint = self.random.pick(&[None, None, Some(1), Some(20)]);
      self.note(|| format!("request {who} parks connection {connection}, hint {hint:?}"));
      self.park(slot, connection, hint)?;
    } else {
      self.note(|| format!("request {who} closes connection {connection}"));
      self.permits -= 1;
      self.call(slot, |machine, now, tell| machine.closed(now, tell))?;
    }
    Ok(true)
  }

  fn park(&mut self, slot: usize, connection: usize, hint: Option<u64>) -> Checked<()> {
    let hint = hint.map(Duration::from_secs);
    let back = self.call(slot, |machine, now, tell| {
      machine.park(now, connection, hint, tell)
    })?;
    if back.is_some() {
      self.permits -= 1;
    }
    Ok(())
  }

  fn a_stream_ends(&mut self) -> Checked<bool> {
    let Some(who) = self.one_request(|it| matches!(it.state, State::On(_))) else {
      return Ok(false);
    };
    self.note(|| format!("the stream of request {who} ends"));
    self.leaves_its_line(who, State::Done);
    Ok(true)
  }

  /// A request leaves the shared connection that it is on or in.
  fn leaves_its_line(&mut self, who: usize, state: State) {
    match std::mem::replace(&mut self.requests[who].state, state) {
      State::On(line) => {
        line.0.active.set(line.0.active.get() - 1);
        self.next_streams(&line);
      }
      State::Inside(line) => line.0.queue.borrow_mut().retain(|&known| known != who),
      _ => {}
    }
  }

  /// The connection takes the next requests out of its own queue.
  fn next_streams(&mut self, line: &Line) {
    while line.is_open() && line.free_streams() > 0 {
      let Some(next) = line.0.queue.borrow_mut().pop_front() else {
        return;
      };
      line.0.active.set(line.0.active.get() + 1);
      self.requests[next].state = State::On(line.clone());
    }
  }

  fn a_line_closes(&mut self) -> Checked<bool> {
    let Some((slot, line)) = self.one_line(|_| true) else {
      return Ok(false);
    };
    if !line.is_open() {
      // After a GOAWAY it lives until its streams have ended. A path in doubt may come back.
      let is_in_doubt = line.0.is_in_doubt.get();
      let stays = is_in_doubt && self.random.percent(70);
      if stays || (!is_in_doubt && line.0.active.get() > 0) {
        return Ok(false);
      }
      self.a_socket_closes(slot, &line)?;
    } else if self.random.percent(30) {
      self.a_socket_closes(slot, &line)?;
    } else {
      self.note(|| "a shared connection takes no more requests".into());
      line.set(false, false);
      for who in line.0.queue.take() {
        self.requests[who].state = State::Done;
      }
      self.changed(slot)?;
    }
    Ok(true)
  }

  fn changed(&mut self, slot: usize) -> Checked<()> {
    if self.neglects == Neglects::SaysNoChange {
      return Ok(());
    }
    self.call(slot, |machine, now, tell| machine.changed(now, tell))
  }

  /// Whoever is still in it hears of it.
  fn a_socket_closes(&mut self, slot: usize, line: &Line) -> Checked<()> {
    self.note(|| "the socket of a shared connection is closed".into());
    for request in &mut self.requests {
      if let State::On(known) | State::Inside(known) = &request.state
        && known.is(line)
      {
        request.state = State::Done;
      }
    }
    line.set(false, false);
    line.0.active.set(0);
    line.0.queue.take();
    self.permits -= 1;
    let ended = self.call(slot, |machine, now, tell| {
      machine.ended(now, |known| known.is(line), tell)
    })?;
    ended.map(|_| ()).ok_or("ended: it was there".into())
  }

  fn a_path_is_in_doubt(&mut self) -> Checked<bool> {
    let may_change = |line: &Line| line.is_open() || line.0.is_in_doubt.get();
    let Some((slot, line)) = self.one_line(may_change) else {
      return Ok(false);
    };
    if line.is_open() {
      if self.random.percent(50) {
        return Ok(false);
      }
      self.note(|| "the path of a shared connection is in doubt".into());
      line.set(false, true);
      self.changed(slot)?;
    } else {
      self.note(|| "a path is good again".into());
      line.set(true, false);
      self.call(slot, |machine, now, tell| machine.changed(now, tell))?;
      self.next_streams(&line);
    }
    Ok(true)
  }

  fn an_offer_comes(&mut self) -> Checked<bool> {
    let Some(slot) = self.map[0] else {
      return Ok(false);
    };
    if self.only_http1 || self.permits >= self.most_permits {
      return Ok(false);
    }
    let line = Line::new(self.random.pick(&[Version::H2, Version::H3]), 2);
    self.note(|| format!("an offer of {}", line.version()));
    self.permits += 1;
    let back = self.call(slot, |machine, now, tell| machine.offer(now, line, tell))?;
    if let Some(line) = back {
      self.give_back(&line)?;
    }
    Ok(true)
  }

  /// The idle connections of a slot, as the machine shows them.
  fn idle(&mut self, slot: usize) -> Vec<usize> {
    let mut idle = Vec::new();
    let shows = |connection: &mut usize| {
      idle.push(*connection);
      false
    };
    let none = self.slots[slot].machine.look(self.now, shows, |_, _| ());
    assert!(none.is_none());
    idle
  }

  fn an_idle_one_is_spoiled(&mut self) -> Checked<bool> {
    let mut some = Vec::new();
    for slot in 0..self.slots.len() {
      let idle = self.idle(slot);
      some.extend(idle.into_iter().map(|connection| (slot, connection)));
    }
    let Some((slot, connection)) = self.one_of(some) else {
      return Ok(false);
    };
    self.note(|| format!("the peer closes connection {connection}, which is idle"));
    // Somebody notices at once, or the next request does.
    if self.random.percent(50) {
      self.is_dead[connection] = true;
      return Ok(true);
    }
    self.permits -= 1;
    let is_it = |known: &mut usize| *known == connection;
    let spoiled = self.call(slot, |machine, now, tell| machine.look(now, is_it, tell))?;
    let is_right = spoiled == Some(connection);
    is_right.then_some(true).ok_or("look: another one".into())
  }

  fn time_passes(&mut self) -> Checked<bool> {
    let seconds = self.random.below(40) as u64;
    self.note(|| format!("{seconds} seconds pass"));
    self.now += Duration::from_secs(seconds);
    // Whoever looks after the deadlines may be late.
    if self.random.percent(50) {
      self.expire()?;
    }
    Ok(true)
  }

  fn expire(&mut self) -> Checked<()> {
    for slot in 0..self.slots.len() {
      while self
        .call(slot, |machine, now, tell| machine.expire(now, tell))?
        .is_some()
      {
        self.permits -= 1;
      }
    }
    Ok(())
  }

  fn an_empty_slot_leaves(&mut self) -> Checked<bool> {
    let mut some = Vec::new();
    for (origin, slot) in self.map.iter().enumerate() {
      if let Some(slot) = *slot
        && self.slots[slot].machine.is_empty()
      {
        some.push((origin, slot));
      }
    }
    let Some((origin, slot)) = self.one_of(some) else {
      return Ok(false);
    };
    self.note(|| format!("the slot of origin {origin} leaves the map"));
    self.map[origin] = None;
    self.slots[slot].is_retired = self.neglects != Neglects::LeavesNoMark;
    Ok(true)
  }

  fn a_request_gives_up(&mut self) -> Checked<bool> {
    let Some(who) = self.one_request(Request::is_active) else {
      return Ok(false);
    };
    self.gives_up(who)
  }

  /// The same, but for one that dials: by chance alone that is rare.
  fn a_request_leaves_its_dial(&mut self) -> Checked<bool> {
    let dials = |it: &Request| matches!(it.state, State::Dials);
    let Some(who) = self.one_request(dials) else {
      return Ok(false);
    };
    self.gives_up(who)
  }

  fn gives_up(&mut self, who: usize) -> Checked<bool> {
    self.note(|| format!("request {who} gives up"));
    let request = &mut self.requests[who];
    let (slot, want) = (request.slot, request.want);
    let (told, dial) = (request.cell.take(), request.dial.take());
    self.slots[slot].machine.cancel(who);
    if let State::Has(_) = self.requests[who].state {
      self.requests[who].state = State::GaveUp;
      self.permits -= 1;
      self.call(slot, |machine, now, tell| machine.closed(now, tell))?;
    } else {
      self.leaves_its_line(who, State::GaveUp);
    }
    if let Some(at) = dial
      && let Some(mut dial) = self.dials[at].take()
    {
      // It goes on only if there is a permit for another one.
      let may_go_on = dial.has_permit && self.permits < self.most_permits;
      if may_go_on && self.call(slot, |machine, now, tell| machine.goes_on(now, want, tell))? {
        self.note(|| format!("dial {at} goes on without it"));
        (dial.by, dial.is_late) = (None, true);
        self.dials[at] = Some(dial);
      } else {
        self.permits -= usize::from(dial.has_permit);
        self.call(slot, |machine, now, tell| machine.gave_up(now, want, tell))?;
      }
    }
    match told {
      Some(Go::Take(connection)) if self.neglects != Neglects::ForgetsConnections => {
        self.park(slot, connection, None)?;
      }
      Some(go @ (Go::Dial | Go::Replace(_))) if self.neglects != Neglects::ForgetsOrders => {
        self.permits -= usize::from(matches!(go, Go::Replace(_)));
        self.call(slot, |machine, now, tell| machine.gave_up(now, want, tell))?;
      }
      _ => {}
    }
    Ok(true)
  }

  /// The shared connections of a version that count: by the words, and not by asking the machine.
  fn counting(&self, slot: usize, version: Version) -> Vec<&Line> {
    let lines = self.slots[slot].machine.shared().iter().rev();
    lines
      .filter(|line| line.is_open() && line.version() == version)
      .take(self.limits.max_shared_per_origin())
      .collect()
  }

  /// Those that count for a request.
  fn usable(&self, slot: usize, want: Want) -> Vec<&Line> {
    [Version::H3, Version::H2]
      .into_iter()
      .filter(|version| *version <= want.at_most())
      .map(|version| self.counting(slot, version))
      .find(|lines| !lines.is_empty())
      .unwrap_or_default()
  }

  fn check_order(&self, who: usize, go: &Order) -> Checked<()> {
    let (slot, want) = (self.requests[who].slot, self.requests[who].want);
    match go {
      Go::Fail if !self.usable(slot, want).is_empty() => {
        Err(format!("fail: request {who} beside an open connection"))
      }
      Go::Share(line) => {
        let counting = self.counting(slot, line.version());
        let counts = counting.iter().any(|known| known.is(line));
        if counts && line.version() <= want.at_most() {
          Ok(())
        } else {
          Err(format!("share: request {who} gets one that does not count"))
        }
      }
      _ => Ok(()),
    }
  }

  /// The orders of a slot that are not followed yet.
  fn orders(&self, slot: usize) -> impl Iterator<Item = &Order> {
    let cells = self.requests.iter().filter(move |it| it.slot == slot);
    let late = self.effects.iter().filter_map(move |effect| match effect {
      Effect::Fill(who, go) => (self.requests[*who].slot == slot).then_some(go),
      Effect::Wake(_) => None,
    });
    cells.filter_map(|it| it.cell.as_ref()).chain(late)
  }

  fn check(&self) -> Checked<()> {
    let mut used = 0;
    for (at, slot) in self.slots.iter().enumerate() {
      let stats = slot.machine.stats();
      let lines = slot.machine.shared().len();

      // Every busy place and every dial has somebody who holds it.
      let holds = |it: &&Request| it.slot == at && matches!(it.state, State::Has(_));
      let taken = |go: &&Order| matches!(go, Go::Take(_));
      let holders =
        self.requests.iter().filter(holds).count() + self.orders(at).filter(taken).count();
      if stats.busy() != holders {
        return Err(format!("busy: {} places, {holders} holders", stats.busy()));
      }
      let is_order = |go: &&Order| matches!(go, Go::Dial | Go::Replace(_));
      let dials = self.dials.iter().flatten().filter(|dial| dial.slot == at);
      let dials = dials.count() + self.orders(at).filter(is_order).count();
      if stats.dialing() != dials {
        return Err(format!(
          "dials: {} are counted, {dials} are there",
          stats.dialing()
        ));
      }

      // Two late dials of a kind are the most.
      for version in [Version::Http11, Version::H2, Version::H3] {
        let is_one = |dial: &&Dial| dial.is_late && dial.want.at_most() == version;
        let late = self.dials.iter().flatten().filter(|dial| dial.slot == at);
        let late = late.filter(is_one).count();
        if late > 2 {
          return Err(format!("late: {late} dials of a kind"));
        }
      }

      // Every limit holds.
      let counting = self.counting(at, Version::H2).len() + self.counting(at, Version::H3).len();
      let is_right = stats.shared() == counting && stats.draining() == lines - counting;
      let places = stats.busy() + stats.dialing() + stats.idle();
      let most =
        self.limits.max_draining_per_origin() - 1 + 2 * self.limits.max_shared_per_origin();
      if !is_right || places > self.limits.max_connections_per_origin() || lines > most {
        return Err(format!(
          "limits: {stats:?}, {lines} shared, {counting} count"
        ));
      }

      // An origin has one slot in use.
      if self.map[slot.origin] != Some(at) && !slot.machine.is_empty() {
        return Err(format!("map: slot {at} is in use and not in the map"));
      }

      let replaces = |go: &&Order| matches!(go, Go::Replace(_));
      used += stats.busy() + stats.idle() + lines + self.orders(at).filter(replaces).count();
    }
    used += self
      .dials
      .iter()
      .flatten()
      .filter(|dial| dial.has_permit)
      .count();
    if used != self.permits || used > self.most_permits {
      return Err(format!(
        "permits: {} are out, {used} are in use",
        self.permits
      ));
    }
    self.check_waiters()
  }

  /// Nobody waits in the pool beside an open connection, or for a dial that nobody makes, or for a
  /// place while a dial is allowed.
  fn check_waiters(&self) -> Checked<()> {
    let mut waiting = vec![0; self.slots.len()];
    for (who, request) in self.requests.iter().enumerate() {
      let is_told = |effect: &Effect| matches!(effect, Effect::Fill(told, _) if *told == who);
      if !matches!(request.state, State::Waits)
        || request.cell.is_some()
        || self.effects.iter().any(is_told)
      {
        continue;
      }
      let (at, want) = (request.slot, request.want);
      waiting[at] += 1;
      let stats = self.slots[at].machine.stats();
      let kept_free = match want.lane() {
        Lane::Urgent => 0,
        _ => self.limits.urgent_reserve(),
      };
      let places = stats.busy() + stats.dialing() + stats.idle();
      let may_dial = places < self.limits.max_connections_per_origin() - kept_free
        && stats.draining() < self.limits.max_draining_per_origin();
      let alike = |other: Want| other.at_most() == want.at_most();
      let ordered = |other: &Request| {
        other.slot == at
          && alike(other.want)
          && matches!(other.cell, Some(Go::Dial | Go::Replace(_)))
      };
      let is_dialled = self.requests.iter().any(ordered)
        || self
          .dials
          .iter()
          .flatten()
          .any(|dial| dial.slot == at && alike(dial.want) && !dial.is_late);
      let usable = self.usable(at, want).len();
      if usable > 0 && !(is_dialled && usable < self.limits.max_shared_per_origin()) {
        return Err(format!("waits: request {who}, beside an open connection"));
      }
      if usable == 0 && !is_dialled && may_dial {
        return Err(format!("waits: request {who}, and a dial is allowed"));
      }
    }
    for (slot, waiting) in self.slots.iter().zip(waiting) {
      let known = slot.machine.stats().waiting();
      if known != waiting {
        return Err(format!("queue: {known} are counted, {waiting} wait"));
      }
    }
    Ok(())
  }

  /// One event, whatever has something to do.
  fn step(&mut self) -> Checked<()> {
    let all: usize = EVENTS.iter().map(|(weight, _)| weight).sum();
    for _ in 0..20 {
      let mut at = self.random.below(all);
      for (weight, event) in EVENTS {
        if at < weight {
          if event(self)? {
            return self.check();
          }
          break;
        }
        at -= weight;
      }
    }
    Ok(())
  }

  /// Nothing new begins, and everything comes to its end.
  fn come_to_an_end(&mut self) -> Checked<()> {
    self.note(|| "-- everything comes to its end --".into());
    let ends: [Event; 7] = [
      World::an_effect_comes,
      World::a_woken_request_looks,
      World::a_request_has_the_lock,
      World::a_request_goes_into_the_queue,
      World::a_request_is_done,
      World::a_stream_ends,
      World::a_dial_goes_on,
    ];
    'next: for _ in 0..10_000 {
      for event in ends {
        if event(self)? {
          self.check()?;
          continue 'next;
        }
      }
      // Only a connection that takes no more requests can hold somebody up now.
      let Some((slot, line)) = self.one_line(|line| !line.is_open()) else {
        break;
      };
      self.a_socket_closes(slot, &line)?;
      self.check()?;
    }
    match self.requests.iter().position(Request::is_active) {
      Some(who) => Err(format!("left: request {who} waits for ever")),
      None => Ok(()),
    }
  }
}

impl Request {
  fn is_active(&self) -> bool {
    !matches!(self.state, State::Done | State::GaveUp)
  }
}

/// One run. If it breaks a check: which one, and the steps that led there.
fn run(seed: u64, neglects: Neglects) -> Result<(), (String, Vec<String>)> {
  let play = |traces| {
    let mut world = World::new(seed, neglects, traces);
    let steps = (0..70).try_for_each(|_| world.step());
    let result = steps.and_then(|()| world.come_to_an_end());
    result.map_err(|broken| (broken, world.trace.unwrap_or_default()))
  };
  // The steps are written down only when somebody wants to read them.
  play(false).or_else(|_| play(true))
}

fn runs() -> u64 {
  // Without optimisation a run takes many times as long.
  let usual = if cfg!(debug_assertions) { 500 } else { 20_000 };
  env::var("POOL_RUNS").map_or(usual, |runs| runs.parse().unwrap())
}

#[test]
fn the_model_finds_nothing() {
  for seed in 0..runs() {
    if let Err((broken, trace)) = run(seed, Neglects::Nothing) {
      let from = trace.len().saturating_sub(40);
      panic!("seed {seed}: {broken}\n{}", trace[from..].join("\n"));
    }
  }
}

/// A check that finds nothing has to be able to find something.
#[test]
fn what_is_left_out_is_found() {
  for (neglects, first) in [
    (Neglects::FillsAfterwards, 0),
    (Neglects::ForgetsConnections, 0),
    (Neglects::ForgetsOrders, 0),
    (Neglects::WaitsLater, 0),
    (Neglects::LeavesNoMark, 0),
    (Neglects::ClosesNoIdle, 0),
    (Neglects::ForgetsLateDials, 0),
    // This one is rare, and begins with a seed that shows it.
    (Neglects::SaysNoChange, 84_775),
  ] {
    let is_found = |seed: &u64| run(*seed, neglects).is_err();
    let found = (first..first + 6_000).find(is_found);
    assert!(found.is_some(), "{neglects:?} breaks nothing");
  }
}

/// Every call and every answer changes the counts as it should.
#[test]
fn the_counts_are_right() {
  for seed in 0..200 {
    let mut keeper = Keeper::new(seed, false);
    for _ in 0..200 {
      keeper.step();
      keeper.check();
    }
  }
}
