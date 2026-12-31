//! The machine behind the rules of the module above. P0 to P14 are the rows of its two tables.

use super::{Lane, PoolLimits, PoolStats, Shared, Want};
use crate::Version;
use std::{
  collections::VecDeque,
  fmt,
  time::{Duration, Instant},
};

/// How much earlier than the peer we give up an idle connection: a request may be on its way
/// already when the peer closes it.
const MARGIN: Duration = Duration::from_secs(1);

/// How many dials of a kind may go on without a request. Two, so that one that hangs does not keep
/// the next one from it.
const MOST_LATE: usize = 2;

/// What a request does next.
///
/// `Debug` does not print the connection, here and in the types around it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Go<X, S> {
  /// It has this connection for itself. In the end it calls [`Pool::park`] or [`Pool::closed`], or
  /// [`Pool::again`] if the connection turns out to be dead before anything was sent.
  Take(X),
  /// It uses this connection together with others, and does not tell the pool when it is done. If
  /// no stream is free it waits inside of the connection.
  Share(S),
  /// It makes a connection, and calls [`Pool::dialed`] or [`Pool::gave_up`] in the end, or
  /// [`Pool::goes_on`] if it leaves the dial behind.
  Dial,
  /// It closes this idle connection, as soon as the lock is free, and makes one in its place, as
  /// with [`Dial`](Self::Dial).
  Replace(X),
  /// The dial that it waited for has failed. It fails with the same error.
  Fail,
}

/// What a request hears that asks for a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Checkout<X, S> {
  /// It goes on.
  Go(Go<X, S>),
  /// It has to wait, and [`Pool::wait`] puts it into the queue **in the same critical section.**
  Wait(WaitsFor),
  /// It would have to wait, and too many do already.
  Full,
}

/// What a request waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitsFor {
  /// The end of a dial like its own would be, which another request has begun.
  Dial,
  /// A place, or whatever comes first.
  Place,
  /// It dials itself, and takes what comes first.
  Beside,
}

/// How a dial has ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dialed<X, S> {
  /// It has brought a connection for one request at a time.
  Exclusive(X),
  /// It has brought a connection that many requests share.
  Shared(S),
  /// It has brought none, or there was no room for one among the connections to all origins.
  Failed,
}

/// What the end of a dial comes to, for the one that has called [`Pool::dialed`].
#[must_use]
pub struct Settled<X, S> {
  next: Option<Checkout<X, S>>,
  surplus: Option<S>,
}

impl<X, S> Settled<X, S> {
  /// Takes out what the request that dialled does now. `None` if there was none any more.
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Option<Checkout<X, S>> {
    self.next.take()
  }

  /// Takes out the new connection if it is one too many. It is to be closed, as soon as the lock is
  /// free.
  pub fn surplus(&mut self) -> Option<S> {
    self.surplus.take()
  }
}

/// The connections to one origin and the requests that wait for one, as a machine.
///
/// The [module](super) says which rules it follows, and what the one who keeps it has to do.
///
/// `X` is an exclusive connection, `S` a shared one, and `W` a waiter: whatever tells the requests
/// apart. Many calls have a `tell`. It is called for each waiter that can go on, and says how.
/// There can be several in one call, and each has left the queue before.
///
/// `Debug` prints counts.
pub struct Pool<X, S, W> {
  limits: PoolLimits,
  /// How long a connection may be idle. `None`: for any time.
  idle_time: Option<Duration>,
  /// Whether nothing but an exclusive connection can come from this origin.
  only_exclusive: bool,
  /// What the origin is known as, for a request that may use a shared connection.
  known_exclusive: bool,
  /// How many exclusive connections have a request.
  busy: usize,
  /// The dials that are under way.
  dials: Dials,
  /// Those that go on although their requests have gone.
  late: Dials,
  /// The one that has been idle for longest comes first.
  idle: VecDeque<Idle<X>>,
  /// In the order in which they came.
  shared: Vec<S>,
  /// In the order in which they are served: the urgent ones, and then the others.
  waiters: VecDeque<Waiter<W>>,
}

/// How many dials there are, for each highest version.
#[derive(Clone, Copy, Default)]
struct Dials {
  http1: usize,
  h2: usize,
  h3: usize,
}

struct Idle<X> {
  connection: X,
  since: Instant,
  until: Option<Instant>,
}

#[derive(Clone, Copy)]
struct Waiter<W> {
  want: Want,
  reason: WaitsFor,
  waiter: W,
}

/// What the shared connections that count for a request have to offer.
#[derive(Default)]
struct Open {
  count: usize,
  /// The one with the most free streams, if it has any: how many, and its place in the list.
  roomy: Option<(usize, usize)>,
  /// The one with the shortest queue: how long it is, and its place in the list.
  shortest: Option<(usize, usize)>,
}

/// Is called with a waiter that has left the queue, and with what it does next.
type Tell<'a, X, S, W> = &'a mut dyn FnMut(W, Go<X, S>);

impl<X, S: Shared, W: Copy + Eq> Pool<X, S, W> {
  /// A pool without connections.
  ///
  /// - `idle`: how long a connection may be idle. `None`: for any time.
  /// - `exclusive`: only HTTP/1.1 is spoken here. Then nobody ever waits for somebody else's dial.
  ///
  /// The limits on connections count as at least 1, because nobody could go on otherwise, and
  /// [`urgent_reserve`](PoolLimits::urgent_reserve) leaves one place to the requests that are not
  /// urgent.
  pub fn new(limits: PoolLimits, idle: Option<Duration>, exclusive: bool) -> Self {
    let places = limits.max_connections_per_origin().max(1);
    Self {
      limits: limits
        .with_max_connections_per_origin(places)
        .with_max_shared_per_origin(limits.max_shared_per_origin().max(1))
        .with_max_draining_per_origin(limits.max_draining_per_origin().max(1))
        .with_urgent_reserve(limits.urgent_reserve().min(places.saturating_sub(1))),
      idle_time: idle,
      only_exclusive: exclusive,
      known_exclusive: exclusive,
      busy: 0,
      dials: Dials::default(),
      late: Dials::default(),
      idle: VecDeque::new(),
      shared: Vec::new(),
      waiters: VecDeque::new(),
    }
  }

  /// [`new`](Self::new), with room for everything that the limits allow. No later call needs
  /// memory, unless there was none for so much.
  pub fn with_reserved(limits: PoolLimits, idle: Option<Duration>, exclusive: bool) -> Self {
    let mut this = Self::new(limits, idle, exclusive);
    let places = this.limits.max_connections_per_origin();
    let shared = this.limits.max_shared_per_origin().saturating_mul(2);
    let draining = this.limits.max_draining_per_origin();
    // A request that dials can wait too, and the limit does not count it.
    let waiters = this.limits.max_waiters_per_origin().saturating_add(places);
    let _ = this.idle.try_reserve_exact(places);
    let _ = this
      .shared
      .try_reserve_exact(shared.saturating_add(draining));
    let _ = this.waiters.try_reserve_exact(waiters);
    this
  }

  /// A request asks for a connection.
  pub fn checkout(&mut self, now: Instant, want: Want) -> Checkout<X, S> {
    let asked = self.ask(now, want);
    self.answer(asked)
  }

  /// The connection that a request was just given is dead, and nothing was sent over it. It does
  /// not count any more, and the same request asks once more, before everybody else.
  pub fn again(
    &mut self,
    now: Instant,
    want: Want,
    mut tell: impl FnMut(W, Go<X, S>),
  ) -> Checkout<X, S> {
    debug_assert!(self.busy > 0, "no connection is busy");
    self.busy = self.busy.saturating_sub(1);
    let asked = self.ask(now, want);
    self.next_place(now, &mut tell);
    self.answer(asked)
  }

  /// Puts a request into the queue, behind the others of its lane.
  ///
  /// It is called **in the same critical section** in which the request has heard
  /// [`Checkout::Wait`], with that reason. A request that dials waits as well if the origin [is
  /// known as exclusive](Self::is_exclusive) for it: for [`WaitsFor::Beside`], and in the critical
  /// section in which it has taken the order to dial.
  pub fn wait(&mut self, want: Want, reason: WaitsFor, waiter: W) {
    debug_assert!(
      self.waiters.iter().all(|known| known.waiter != waiter),
      "it waits already"
    );
    let is_urgent = |known: &Waiter<W>| known.want.lane() == Lane::Urgent;
    let at = match want.lane() {
      Lane::Urgent => self.waiters.partition_point(is_urgent),
      Lane::Normal => self.waiters.len(),
    };
    let waiter = Waiter {
      want,
      reason,
      waiter,
    };
    self.waiters.insert(at, waiter);
  }

  /// A waiter gives up. It need not be in the queue any more, and then it was told something that
  /// has to be given back.
  pub fn cancel(&mut self, waiter: W) {
    self.waiters.retain(|known| known.waiter != waiter);
  }

  /// A dial has ended that was begun for `want`.
  ///
  /// `by` is the request that has begun it, if it still wants the connection. It leaves the queue,
  /// and [`Settled::next`] says what it does now. `None` if it has given up, or was told something
  /// else meanwhile.
  ///
  /// A shared connection is given out even if it is not open any more. Whoever gets it hears from
  /// it why, and nobody makes another one for the same answer.
  pub fn dialed(
    &mut self,
    now: Instant,
    want: Want,
    by: Option<W>,
    outcome: Dialed<X, S>,
    mut tell: impl FnMut(W, Go<X, S>),
  ) -> Settled<X, S> {
    self.dial_is_over(want);
    if let Some(by) = by {
      self.cancel(by);
    }
    self.settle(now, want, by.is_some(), outcome, &mut tell)
  }

  /// What a dial comes to that does not count any more. `is_there`: its request is.
  fn settle(
    &mut self,
    now: Instant,
    want: Want,
    is_there: bool,
    outcome: Dialed<X, S>,
    tell: Tell<'_, X, S, W>,
  ) -> Settled<X, S> {
    let waited = |other: Want, reason: WaitsFor| reason == WaitsFor::Dial && are_alike(want, other);
    let mut asked = None;
    let mut surplus = None;
    match outcome {
      // P10a
      Dialed::Exclusive(connection) => {
        self.learn(want, true);
        if is_there {
          self.busy = self.busy.saturating_add(1);
          asked = Some(Ok(Go::Take(connection)));
        } else if let Some(connection) = self.hand_over(connection, tell) {
          // If it may not be idle at all, its deadline has come already, and `expire` gives it out.
          let until = self.idle_until(now, None);
          self.keep(now, connection, until);
        }
        self.turns(tell, |pool, other, reason| {
          if waited(other, reason) {
            pool.ask(now, other)
          } else {
            Err(reason)
          }
        });
      }
      // P14
      Dialed::Shared(shared) if self.is_too_many(shared.version()) => {
        self.learn(want, false);
        if is_there {
          asked = Some(self.go_inside_or_ask(now, want));
        }
        self.turns(tell, |pool, other, reason| {
          if waited(other, reason) {
            pool.go_inside_or_ask(now, other)
          } else {
            Err(reason)
          }
        });
        surplus = Some(shared);
      }
      // P10
      Dialed::Shared(shared) => {
        self.learn(want, false);
        if is_there {
          asked = Some(Ok(Go::Share(shared.clone())));
        }
        self.welcome(shared, tell);
      }
      // P10b
      Dialed::Failed => {
        if is_there {
          asked = Some(Ok(self.go_inside_or_fail(want)));
        }
        if self.dials_like(want) == 0 {
          self.turns(tell, |pool, other, reason| {
            if waited(other, reason) {
              Ok(pool.go_inside_or_fail(other))
            } else {
              Err(reason)
            }
          });
        }
      }
    }
    self.next_place(now, tell);
    Settled {
      next: asked.map(|asked| self.answer(asked)),
      surplus,
    }
  }

  /// The request of a dial has gone, and the dial can do without it.
  ///
  /// `true`: it goes on as a late one, and [`late_dialed`](Self::late_dialed) is called in the end.
  /// `false`: it may not. Nothing has changed, and it is to be [given up](Self::gave_up).
  ///
  /// There has to be room for another dial beside it. The machine looks for a place, and whoever
  /// counts the connections to all origins looks before whether one more is allowed.
  #[must_use = "a dial that may not go on is to be given up"]
  pub fn goes_on(&mut self, now: Instant, want: Want, tell: impl FnMut(W, Go<X, S>)) -> bool {
    // P9b. The dial beside it can be for anybody, so it does not count with a place that is kept for
    // the urgent ones.
    let is_room = self.may_dial(Want::new());
    let late = self.late.like(want);
    if !is_room || *late >= MOST_LATE {
      return false;
    }
    *late = late.saturating_add(1);
    self.gave_up(now, want, tell);
    true
  }

  /// A late dial that was begun for `want` has ended, or somebody has ended it.
  ///
  /// If a connection comes back it is one too many, and is to be closed.
  #[must_use = "a connection that comes back is to be closed"]
  pub fn late_dialed(
    &mut self,
    now: Instant,
    want: Want,
    outcome: Dialed<X, S>,
    mut tell: impl FnMut(W, Go<X, S>),
  ) -> Option<S> {
    let late = self.late.like(want);
    debug_assert!(*late > 0, "no dial like this one is late");
    *late = late.saturating_sub(1);
    // P10c
    if matches!(outcome, Dialed::Failed) {
      self.next_place(now, &mut tell);
      return None;
    }
    self.settle(now, want, false, outcome, &mut tell).surplus()
  }

  /// A dial that was begun for `want` was given up, or an order to dial was not followed.
  pub fn gave_up(&mut self, now: Instant, want: Want, mut tell: impl FnMut(W, Go<X, S>)) {
    self.dial_is_over(want);
    // P9a
    if self.dials_like(want) == 0 {
      let mut is_given = false;
      self.turns(&mut tell, |pool, other, reason| {
        if is_given || reason != WaitsFor::Dial || !are_alike(want, other) {
          return Err(reason);
        }
        is_given = true;
        Ok(pool.dial(other))
      });
    }
    self.next_place(now, &mut tell);
  }

  /// A request is done with its exclusive connection, and another one can use it.
  ///
  /// `hint` is how long the peer keeps an idle connection, if it has said so. We give up a second
  /// earlier.
  ///
  /// If the connection comes back it may not be idle at all, and is to be closed. It does not count
  /// any more.
  #[must_use = "a connection that comes back is to be closed"]
  pub fn park(
    &mut self,
    now: Instant,
    connection: X,
    hint: Option<Duration>,
    mut tell: impl FnMut(W, Go<X, S>),
  ) -> Option<X> {
    debug_assert!(self.busy > 0, "no connection is busy");
    if self.busy == 0 {
      return Some(connection);
    }
    self.busy = self.busy.saturating_sub(1);
    // P7
    let connection = self.hand_over(connection, &mut tell)?;
    // P8
    let until = self.idle_until(now, hint);
    if until.is_some_and(|until| until <= now) {
      return Some(connection);
    }
    self.keep(now, connection, until);
    None
  }

  /// A request is done with its exclusive connection, which nobody can use any more.
  ///
  /// The connection is closed before this is called: its place is free then, and somebody else
  /// makes one in it.
  pub fn closed(&mut self, now: Instant, mut tell: impl FnMut(W, Go<X, S>)) {
    debug_assert!(self.busy > 0, "no connection is busy");
    if self.busy > 0 {
      self.busy = self.busy.saturating_sub(1);
      self.next_place(now, &mut tell);
    }
  }

  /// A shared connection for which nobody has asked: a dial for another purpose has brought it.
  ///
  /// If it comes back it is one too many, or not open any more, and is to be closed.
  #[must_use = "a connection that comes back is to be closed"]
  pub fn offer(&mut self, now: Instant, shared: S, mut tell: impl FnMut(W, Go<X, S>)) -> Option<S> {
    if !shared.is_open() || self.is_too_many(shared.version()) {
      return Some(shared);
    }
    self.welcome(shared, &mut tell);
    self.next_place(now, &mut tell);
    None
  }

  /// A shared connection is open again, or takes no new requests any more.
  pub fn changed(&mut self, now: Instant, mut tell: impl FnMut(W, Go<X, S>)) {
    // P0a
    self.turns(&mut tell, |pool, want, reason| match reason {
      WaitsFor::Beside => pool.inside(want).map(Go::Share).ok_or(reason),
      WaitsFor::Dial | WaitsFor::Place => pool.ask(now, want),
    });
  }

  /// The socket of a shared connection is closed: of the first one for which `is_it` says so. It
  /// does not count any more, and comes back.
  ///
  /// Nobody has to call [`changed`](Self::changed) for it before.
  pub fn ended(
    &mut self,
    now: Instant,
    is_it: impl Fn(&S) -> bool,
    tell: impl FnMut(W, Go<X, S>),
  ) -> Option<S> {
    let at = self.shared.iter().position(is_it)?;
    let ended = self.shared.remove(at);
    self.changed(now, tell);
    Some(ended)
  }

  /// Asks `spoiled` about one idle connection after the other, and takes out the first for which it
  /// says yes. It is to be closed. There can be more of them, so this is called until `None`.
  #[must_use = "the connection is to be closed"]
  pub fn look(
    &mut self,
    now: Instant,
    mut spoiled: impl FnMut(&mut X) -> bool,
    mut tell: impl FnMut(W, Go<X, S>),
  ) -> Option<X> {
    let mut idle = self.idle.iter_mut();
    let at = idle.position(|idle| spoiled(&mut idle.connection))?;
    self.take_idle(at, now, &mut tell)
  }

  /// Takes out a connection that has been idle for too long. It is to be closed. There can be more
  /// of them, so this is called until `None`.
  #[must_use = "the connection is to be closed"]
  pub fn expire(&mut self, now: Instant, mut tell: impl FnMut(W, Go<X, S>)) -> Option<X> {
    let at = self.idle.iter().position(|idle| idle.is_over(now))?;
    self.take_idle(at, now, &mut tell)
  }

  /// Since when the connection is idle that has been idle for longest.
  pub fn oldest_idle(&self) -> Option<Instant> {
    self.idle.front().map(|idle| idle.since)
  }

  /// Takes out the connection that has been idle for longest. It is to be closed. That makes room
  /// for a connection to another origin.
  #[must_use = "the connection is to be closed"]
  pub fn take_oldest_idle(&mut self, now: Instant, mut tell: impl FnMut(W, Go<X, S>)) -> Option<X> {
    self.take_idle(0, now, &mut tell)
  }

  /// When [`expire`](Self::expire) has something to do. `None`: not as things are.
  pub fn deadline(&self) -> Option<Instant> {
    self.idle.iter().filter_map(|idle| idle.until).min()
  }

  /// How many connections are idle.
  pub fn idle(&self) -> usize {
    self.idle.len()
  }

  /// The shared connections that are not closed yet, in the order in which they came. Those that
  /// are draining are among them.
  pub fn shared(&self) -> &[S] {
    &self.shared
  }

  /// Whether the origin is known as exclusive, for this request.
  pub fn is_exclusive(&self, want: Want) -> bool {
    want.at_most() <= Version::Http11 || self.known_exclusive
  }

  /// Whether there is nothing in it: no connection, no dial and no waiter.
  pub fn is_empty(&self) -> bool {
    self.places() == 0 && self.shared.is_empty() && self.waiters.is_empty()
  }

  /// What is in it.
  pub fn stats(&self) -> PoolStats {
    let draining = self.draining();
    PoolStats::default()
      .with_dialing(self.dials.all().saturating_add(self.late.all()))
      .with_busy(self.busy)
      .with_idle(self.idle.len())
      .with_shared(self.shared.len().saturating_sub(draining))
      .with_draining(draining)
      .with_waiting(self.waiting())
  }

  /// P1 to P5: what a request does next, or what it has to wait for.
  fn ask(&mut self, now: Instant, want: Want) -> Result<Go<X, S>, WaitsFor> {
    let open = self.open_for(want);
    let most = self.limits.max_shared_per_origin();
    let under_way = self.dials_like(want);
    // P1
    if let Some(shared) = self.shared_at(open.roomy) {
      return Ok(Go::Share(shared));
    }
    if !self.is_exclusive(want) && open.count < most {
      // P1a
      if open.count.saturating_add(under_way) < most && self.may_dial(want) {
        return Ok(self.dial(want));
      }
      // P1c
      if under_way > 0 {
        return Err(WaitsFor::Dial);
      }
    }
    // P1b
    if let Some(shared) = self.shared_at(open.shortest) {
      return Ok(Go::Share(shared));
    }
    // P2
    let is_young = |idle: &Idle<X>| !idle.is_over(now);
    if !want.is_fresh()
      && let Some(at) = self.idle.iter().rposition(is_young)
      && let Some(idle) = self.idle.remove(at)
    {
      self.busy = self.busy.saturating_add(1);
      return Ok(Go::Take(idle.connection));
    }
    // P3
    if self.may_dial(want) {
      return Ok(self.dial(want));
    }
    // P4. If the request is not fresh, all that are idle are too old, or P2 would have fitted.
    if !self.is_draining_too_many()
      && let Some(idle) = self.idle.pop_front()
    {
      self.dial(want);
      return Ok(Go::Replace(idle.connection));
    }
    // P5
    Err(WaitsFor::Place)
  }

  /// P6: the answer to a request that is not in the queue yet.
  fn answer(&self, asked: Result<Go<X, S>, WaitsFor>) -> Checkout<X, S> {
    match asked {
      Ok(go) => Checkout::Go(go),
      Err(_) if self.waiting() >= self.limits.max_waiters_per_origin() => Checkout::Full,
      Err(reason) => Checkout::Wait(reason),
    }
  }

  /// Goes once through the queue. `turn` says for each waiter what it does next, or what it waits
  /// for from now on, and then it keeps its place.
  fn turns(
    &mut self,
    tell: Tell<'_, X, S, W>,
    mut turn: impl FnMut(&mut Self, Want, WaitsFor) -> Result<Go<X, S>, WaitsFor>,
  ) {
    let mut at = 0usize;
    while let Some(&Waiter {
      want,
      reason,
      waiter,
    }) = self.waiters.get(at)
    {
      match turn(self, want, reason) {
        Ok(go) => {
          self.waiters.remove(at);
          tell(waiter, go);
        }
        Err(reason) => {
          if let Some(known) = self.waiters.get_mut(at) {
            known.reason = reason;
          }
          at = at.saturating_add(1);
        }
      }
    }
  }

  /// P9: those who wait for a place check out again, until one has to wait for a place once more.
  fn next_place(&mut self, now: Instant, tell: Tell<'_, X, S, W>) {
    let mut is_over = false;
    self.turns(tell, |pool, want, reason| {
      if is_over || reason != WaitsFor::Place {
        return Err(reason);
      }
      let asked = pool.ask(now, want);
      is_over = matches!(asked, Err(WaitsFor::Place));
      asked
    });
  }

  /// P7: gives a connection to the first who waits. It comes back if there is nobody.
  fn hand_over(&mut self, connection: X, tell: Tell<'_, X, S, W>) -> Option<X> {
    let Some(first) = self.waiters.pop_front() else {
      return Some(connection);
    };
    self.busy = self.busy.saturating_add(1);
    tell(first.waiter, Go::Take(connection));
    None
  }

  /// P8.
  fn keep(&mut self, now: Instant, connection: X, until: Option<Instant>) {
    self.idle.push_back(Idle {
      connection,
      since: now,
      until,
    });
  }

  /// P10, for a connection that is not one too many: everybody who may use it gets it.
  fn welcome(&mut self, shared: S, tell: Tell<'_, X, S, W>) {
    let version = shared.version();
    self.shared.push(shared.clone());
    self.turns(tell, |_, want, reason| {
      if version <= want.at_most() {
        Ok(Go::Share(shared.clone()))
      } else {
        Err(reason)
      }
    });
  }

  /// P12.
  fn take_idle(&mut self, at: usize, now: Instant, tell: Tell<'_, X, S, W>) -> Option<X> {
    let idle = self.idle.remove(at)?;
    self.next_place(now, tell);
    Some(idle.connection)
  }

  /// P1 and P1b alone: an open shared connection for a request, with a free stream or without.
  fn inside(&self, want: Want) -> Option<S> {
    let open = self.open_for(want);
    self.shared_at(open.roomy.or(open.shortest))
  }

  /// For P10b.
  fn go_inside_or_fail(&self, want: Want) -> Go<X, S> {
    self.inside(want).map_or(Go::Fail, Go::Share)
  }

  /// For P14. A dial has just shown what it brings. So nobody dials beside an open connection: the
  /// next dial would bring the same, and the one after it too.
  fn go_inside_or_ask(&mut self, now: Instant, want: Want) -> Result<Go<X, S>, WaitsFor> {
    match self.inside(want) {
      Some(shared) => Ok(Go::Share(shared)),
      None => self.ask(now, want),
    }
  }

  /// Counts a dial.
  fn dial(&mut self, want: Want) -> Go<X, S> {
    let count = self.dials.like(want);
    *count = count.saturating_add(1);
    Go::Dial
  }

  fn dial_is_over(&mut self, want: Want) {
    let count = self.dials.like(want);
    debug_assert!(*count > 0, "no dial like this one is under way");
    *count = count.saturating_sub(1);
  }

  /// How many dials like the one for this request are under way. A late one is not.
  fn dials_like(&self, want: Want) -> usize {
    let mut dials = self.dials;
    *dials.like(want)
  }

  /// What the origin is known as, after a dial for `want` has brought a connection. One that was
  /// limited to HTTP/1.1 teaches nothing.
  fn learn(&mut self, want: Want, exclusive: bool) {
    if want.at_most() > Version::Http11 {
      self.known_exclusive = exclusive || self.only_exclusive;
    }
  }

  /// The shared connections of this version that count, with their places in the list. The one that
  /// came last comes first.
  fn counting(&self, version: Version) -> impl Iterator<Item = (usize, &S)> {
    self
      .shared
      .iter()
      .enumerate()
      .rev()
      .filter(move |(_, shared)| shared.version() == version && shared.is_open())
      .take(self.limits.max_shared_per_origin())
  }

  /// What the shared connections that count for this request have to offer. They are asked once: a
  /// moment later they may answer something else.
  fn open_for(&self, want: Want) -> Open {
    let mut open = Open::default();
    for version in [Version::H3, Version::H2] {
      if version > want.at_most() || open.count > 0 {
        continue;
      }
      for (at, shared) in self.counting(version) {
        open.count = open.count.saturating_add(1);
        let free = shared.free_streams();
        if free > open.roomy.map_or(0, |(most, _)| most) {
          open.roomy = Some((free, at));
        }
        let queued = shared.queued();
        if open.shortest.is_none_or(|(least, _)| queued < least) {
          open.shortest = Some((queued, at));
        }
      }
    }
    open
  }

  fn shared_at(&self, place: Option<(usize, usize)>) -> Option<S> {
    let (_, at) = place?;
    self.shared.get(at).cloned()
  }

  /// How many shared connections do not count.
  fn draining(&self) -> usize {
    let counting = [Version::H2, Version::H3].map(|version| self.counting(version).count());
    let [h2, h3] = counting;
    self.shared.len().saturating_sub(h2.saturating_add(h3))
  }

  fn is_draining_too_many(&self) -> bool {
    self.draining() >= self.limits.max_draining_per_origin()
  }

  /// P14: whether one more connection of this version is one too many.
  fn is_too_many(&self, version: Version) -> bool {
    let is_open = |shared: &&S| shared.version() == version && shared.is_open();
    version < Version::H2
      || self.shared.iter().filter(is_open).count() >= self.limits.max_shared_per_origin()
      || self.is_draining_too_many()
  }

  fn places(&self) -> usize {
    self
      .busy
      .saturating_add(self.idle.len())
      .saturating_add(self.dials.all())
      .saturating_add(self.late.all())
  }

  fn may_dial(&self, want: Want) -> bool {
    let kept_free = match want.lane() {
      Lane::Urgent => 0,
      Lane::Normal => self.limits.urgent_reserve(),
    };
    let places = self.limits.max_connections_per_origin();
    self.places() < places.saturating_sub(kept_free) && !self.is_draining_too_many()
  }

  /// How many wait and do not dial themselves.
  fn waiting(&self) -> usize {
    let waits = |known: &&Waiter<W>| known.reason != WaitsFor::Beside;
    self.waiters.iter().filter(waits).count()
  }

  /// How long a connection may be idle from now on. `None`: for any time.
  fn idle_until(&self, now: Instant, hint: Option<Duration>) -> Option<Instant> {
    let hint = hint.map(|hint| hint.saturating_sub(MARGIN));
    let most = match (self.idle_time, hint) {
      (Some(most), Some(hint)) => Some(most.min(hint)),
      (most, hint) => most.or(hint),
    };
    now.checked_add(most?)
  }
}

/// Whether dials for these two requests are alike: they may bring the same versions.
fn are_alike(one: Want, other: Want) -> bool {
  one.at_most().max(Version::Http11) == other.at_most().max(Version::Http11)
}

impl Dials {
  /// The count of the dials that are like the one for this request.
  const fn like(&mut self, want: Want) -> &mut usize {
    match want.at_most() {
      Version::Http10 | Version::Http11 => &mut self.http1,
      Version::H2 => &mut self.h2,
      Version::H3 => &mut self.h3,
    }
  }

  const fn all(&self) -> usize {
    self.http1.saturating_add(self.h2).saturating_add(self.h3)
  }
}

impl<X> Idle<X> {
  fn is_over(&self, now: Instant) -> bool {
    self.until.is_some_and(|until| until <= now)
  }
}

impl<X, S, W> fmt::Debug for Pool<X, S, W> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Pool")
      .field("dialing", &self.dials.all())
      .field("late", &self.late.all())
      .field("busy", &self.busy)
      .field("idle", &self.idle.len())
      .field("shared", &self.shared.len())
      .field("queue", &self.waiters.len())
      .finish()
  }
}

impl<X, S> fmt::Debug for Go<X, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Take(_) => "Take(..)",
      Self::Share(_) => "Share(..)",
      Self::Dial => "Dial",
      Self::Replace(_) => "Replace(..)",
      Self::Fail => "Fail",
    })
  }
}

impl<X, S> fmt::Debug for Checkout<X, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Go(go) => f.debug_tuple("Go").field(go).finish(),
      Self::Wait(reason) => f.debug_tuple("Wait").field(reason).finish(),
      Self::Full => f.write_str("Full"),
    }
  }
}

impl<X, S> fmt::Debug for Dialed<X, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Exclusive(_) => "Exclusive(..)",
      Self::Shared(_) => "Shared(..)",
      Self::Failed => "Failed",
    })
  }
}

impl<X, S> fmt::Debug for Settled<X, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Settled")
      .field("next", &self.next)
      .field("has_surplus", &self.surplus.is_some())
      .finish()
  }
}

#[cfg(test)]
mod tests;
