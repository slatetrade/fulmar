//! Which connection a request gets: the rules of a client's pool.
//!
//! [`Pool`] is a machine for one origin. It knows the connections to it and the requests that wait
//! for one. It is asked, and says who goes on, and with what. It has no lock, no clock, no task and
//! no socket: whoever keeps it has those.
//!
//! ```
//! use fulmar_proto::pool::{Checkout, Dialed, Go, Pool, PoolLimits, Want};
//! use std::time::{Duration, Instant};
//! # use fulmar_proto::{Version, pool::Shared};
//! # #[derive(Clone)]
//! # struct Http2;
//! # impl Shared for Http2 {
//! #   fn version(&self) -> Version { Version::H2 }
//! #   fn is_open(&self) -> bool { true }
//! #   fn free_streams(&self) -> usize { 100 }
//! #   fn queued(&self) -> usize { 0 }
//! # }
//!
//! // One connection at a time, and a minute for one that is idle. The requests have numbers.
//! let limits = PoolLimits::default().with_max_connections_per_origin(1);
//! let mut pool: Pool<&str, Http2, u32> = Pool::new(limits, Some(Duration::from_secs(60)), true);
//! let (now, want) = (Instant::now(), Want::new());
//! let mut told = Vec::new();
//!
//! // Request 1 has to make a connection. Request 2 finds no place for another one, and waits.
//! assert!(matches!(pool.checkout(now, want), Checkout::Go(Go::Dial)));
//! let Checkout::Wait(reason) = pool.checkout(now, want) else {
//!   panic!("there is one place");
//! };
//! pool.wait(want, reason, 2);
//!
//! // The connection is there, and request 1 gets it. As soon as it is done, request 2 is told.
//! let made = Dialed::Exclusive("socket");
//! let mut settled = pool.dialed(now, want, Some(1), made, |waiter, go| told.push((waiter, go)));
//! let Some(Checkout::Go(Go::Take(socket))) = settled.next() else {
//!   panic!("it has made this connection");
//! };
//! let too_old = pool.park(now, socket, None, |waiter, go| told.push((waiter, go)));
//! assert!(too_old.is_none());
//! assert!(matches!(told.pop(), Some((2, Go::Take("socket")))));
//! ```
//!
//! # The words
//!
//! - **An exclusive connection** carries one request at a time: HTTP/1.1. **A shared one** carries
//!   many: HTTP/2 and HTTP/3.
//! - **A dial** makes a connection. Two of them are alike if the requests that they are for have
//!   the same [`at_most`](Want::at_most), where HTTP/1.0 counts as HTTP/1.1.
//! - **A late dial** goes on for the pool, because its request has gone. It takes a place until it
//!   ends, and that is all it counts for: it is not under way, and nobody waits for it.
//! - **A place** is taken by a dial and by an exclusive connection, busy or idle. A shared
//!   connection takes none. There are
//!   [`max_connections_per_origin`](PoolLimits::max_connections_per_origin), and a request that is
//!   not urgent may not dial into the last [`urgent_reserve`](PoolLimits::urgent_reserve) of them.
//! - **The shared connections that count** are the open ones that came last,
//!   [`max_shared_per_origin`](PoolLimits::max_shared_per_origin) for each version. Only they get
//!   requests, and for one request only those of the highest version that it may use. All others
//!   are **draining,** open or not, until they are closed.
//! - **A dial is allowed** if a place is free and fewer connections are draining than
//!   [`max_draining_per_origin`](PoolLimits::max_draining_per_origin).
//! - **An origin is known as exclusive** if the last dial that could have brought a shared
//!   connection brought an exclusive one, or if it was made that way ([`Pool::new`]). For a request
//!   of at most HTTP/1.1 every origin is.
//!
//! # What a request gets
//!
//! The first of these that fits:
//!
//! | | When | Answer |
//! |---|---|---|
//! | P1 | a shared connection has a free stream | [`Go::Share`]: the one with the most |
//! | P1a | the origin is not known as exclusive, there are fewer shared connections and dials like this one than `max_shared_per_origin`, and a dial is allowed | [`Go::Dial`] |
//! | P1c | it is not known as exclusive, a dial like this one is under way, and there are fewer shared connections than `max_shared_per_origin`, so that its connection would be kept | [`WaitsFor::Dial`] |
//! | P1b | there is a shared connection | [`Go::Share`]: the one with the shortest queue. The request waits inside of it |
//! | P2 | a connection is idle and not too old, and the request takes such a one | [`Go::Take`]: the one that was used last |
//! | P3 | a dial is allowed | [`Go::Dial`] |
//! | P4 | a dial would be allowed if there were a place, and a connection is idle | [`Go::Replace`]: the one that has been idle for longest |
//! | P5 | otherwise | [`WaitsFor::Place`] |
//! | P6 | it would have to wait, and [`max_waiters_per_origin`](PoolLimits::max_waiters_per_origin) requests do | [`Checkout::Full`] |
//!
//! # What becomes of those who wait
//!
//! They are served by their lane, and within a lane in the order in which they came. One that
//! checks out again and has to wait once more keeps its turn.
//!
//! | | When | Then |
//! |---|---|---|
//! | P0 | a shared connection is not open any more, for good or for a while | it gets no request. It is draining until it is open again, or closed |
//! | P0a | [`changed`](Pool::changed) says so, or [`ended`](Pool::ended) that one is closed | all who wait check out again. One that dials itself does not dial a second time: it goes into a shared connection if there is one |
//! | P0b | a shared connection is open again, and others were made meanwhile | all stay open, because each may have requests in it, and those that came last count |
//! | P7 | [`park`](Pool::park), and somebody waits, for whatever it is | the first one gets the connection |
//! | P8 | [`park`](Pool::park), and nobody waits | the connection is idle, for as long as it may be |
//! | P9 | [`closed`](Pool::closed), and after most of the other calls | those who wait for a place check out again, until one of them has to wait for a place once more |
//! | P9a | [`gave_up`](Pool::gave_up), while others wait for that dial and no other one like it is under way | the first of them dials, and the others go on waiting. If there is nobody: P9 |
//! | P9b | [`goes_on`](Pool::goes_on), fewer than two dials like it are late, and a dial for a request that is not urgent is allowed beside it | the dial is late from now on. The first of those who wait for it dials as well: P9a. A dial that hangs keeps nobody |
//! | P10 | [`dialed`](Pool::dialed) or [`offer`](Pool::offer) with a shared connection | the request that dialled gets it, and so does everybody who waits and may use it. Then P9 |
//! | P10a | [`dialed`](Pool::dialed) with an exclusive connection | the request that dialled gets it. If that is gone: P7 or P8. Those who waited for this dial check out again |
//! | P10b | [`dialed`](Pool::dialed) with a failure | it is that of the request that dialled, and of those who waited for this dial unless another one like it is under way. Whoever may use an open shared connection goes into it, and the others get [`Go::Fail`]. Then P9 |
//! | P10c | [`late_dialed`](Pool::late_dialed) | a connection goes where one goes whose request has gone: P10, P10a or P14. A failure is told to nobody. Its place is free: P9 |
//! | P11 | [`cancel`](Pool::cancel) | the waiter leaves the queue |
//! | P12 | [`expire`](Pool::expire), [`look`](Pool::look) or [`take_oldest_idle`](Pool::take_oldest_idle) takes an idle connection out | its place is free: P9 |
//! | P12a | [`again`](Pool::again) | the request checks out again, before those who wait. Then P9 |
//! | P13 | a stream of a full shared connection is free again | the connection takes the next request out of its own queue. The pool is not asked |
//! | P14 | as P10, but there are `max_shared_per_origin` open ones of this version already, or no dial would be allowed because too many are draining | the new connection is one too many, and is to be closed. The request that dialled, and those who waited for this dial, go into an open shared connection if there is one, and check out again otherwise. Then P9 |
//!
//! **So nobody waits in the pool beside an open shared connection that it may use,** unless a dial
//! is under way whose connection would be kept.
//!
//! # What the one who keeps it has to do
//!
//! - **An answer that says "wait" and the call of [`wait`](Pool::wait) are one critical section.**
//!   What happens between the two would be told to nobody.
//! - **A request that dials waits as well,** for [`WaitsFor::Beside`], if the origin
//!   [is known as exclusive](Pool::is_exclusive) for it. So it takes a connection that comes free
//!   before its own is made. Then the dial goes on without it, and what it brings is for others.
//! - **What a waiter is told lies ready for it before the lock is free.** Only then its task is
//!   woken.
//! - **A waiter that gives up looks, under the lock, whether it was told something.** After
//!   [`cancel`](Pool::cancel) it gives that back: a connection with [`park`](Pool::park), and an
//!   order to dial with [`gave_up`](Pool::gave_up). With [`Go::Replace`] it closes the old
//!   connection too.
//! - **Each order to dial is ended once,** by [`dialed`](Pool::dialed) or
//!   [`gave_up`](Pool::gave_up), or by [`late_dialed`](Pool::late_dialed) if
//!   [`goes_on`](Pool::goes_on) has said yes, and **each connection that was taken once,** by
//!   [`park`](Pool::park), [`closed`](Pool::closed) or [`again`](Pool::again). Until then it takes
//!   its place.
//! - **A late dial needs a clock,** because nobody waits for it, and somebody who runs it. If there is
//!   nobody any more, it has failed.
//! - **A connection is closed after the lock is free.** The machine gives back what is to be
//!   closed, and drops none itself.
//! - **A pool that [is empty](Pool::is_empty) can be thrown away,** but a request may have looked
//!   it up a moment ago. So it is marked, under its lock, and who finds the mark looks again.
//! - Somebody calls [`expire`](Pool::expire) when the [`deadline`](Pool::deadline) has come,
//!   [`look`](Pool::look) when an idle connection has shown a sign of life, and
//!   [`changed`](Pool::changed) or [`ended`](Pool::ended) when a shared one has.
//! - [`max_connections`](PoolLimits::max_connections) and [`max_idle`](PoolLimits::max_idle) count
//!   over all origins, so the machine does not know them. A dial for which there is no room has
//!   failed, and [`take_oldest_idle`](Pool::take_oldest_idle) makes room.
//!
//! A call that does not fit to what went before, as [`closed`](Pool::closed) while no connection is
//! busy, is a mistake of the caller. A debug build panics then. A release build does nothing, or as
//! much as does no harm.

mod machine;

pub use machine::{Checkout, Dialed, Go, Pool, Settled, WaitsFor};

use crate::Version;

/// Which requests go first when they wait for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Lane {
  /// In the order in which they came.
  Normal,
  /// Before every normal request, and with the places that
  /// [`PoolLimits::urgent_reserve`] keeps free.
  Urgent,
}

/// What a request asks of the pool.
///
/// By default it is not urgent, takes a connection that has been idle, and takes every version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Want {
  lane: Lane,
  fresh: bool,
  at_most: Version,
}

impl Want {
  /// The default.
  pub const fn new() -> Self {
    Self {
      lane: Lane::Normal,
      fresh: false,
      at_most: Version::H3,
    }
  }

  /// Sets [`lane`](Self::lane).
  #[must_use]
  pub const fn with_lane(mut self, lane: Lane) -> Self {
    self.lane = lane;
    self
  }

  /// Sets [`is_fresh`](Self::is_fresh).
  #[must_use]
  pub const fn with_fresh(mut self, yes: bool) -> Self {
    self.fresh = yes;
    self
  }

  /// Sets [`at_most`](Self::at_most).
  #[must_use]
  pub const fn with_at_most(mut self, version: Version) -> Self {
    self.at_most = version;
    self
  }

  /// Which requests go before it.
  pub const fn lane(&self) -> Lane {
    self.lane
  }

  /// Whether it refuses a connection that has been idle. A repeat does, after such a connection
  /// has turned out to be dead.
  pub const fn is_fresh(&self) -> bool {
    self.fresh
  }

  /// The highest version that it may go over. A repeat over TCP or over HTTP/1.1 lowers it.
  pub const fn at_most(&self) -> Version {
    self.at_most
  }
}

impl Default for Want {
  fn default() -> Self {
    Self::new()
  }
}

/// A connection that many requests share: HTTP/2 or HTTP/3.
///
/// A request that finds no free stream waits in the queue of the connection, and not in the pool.
///
/// [`Pool`] asks these questions again and again, under the lock of whoever keeps it. So they
/// answer from what is known at the moment, and wait for nobody. What they say may have changed a
/// moment later: the pool only chooses, and the connection counts.
///
/// A method that is added to this trait later has a default, so that what implements it today still
/// compiles.
pub trait Shared: Clone {
  /// The version that it speaks.
  fn version(&self) -> Version;

  /// Whether it takes new requests. It does not after a GOAWAY, once it has failed, and while its
  /// path is in doubt.
  fn is_open(&self) -> bool;

  /// How many more requests could begin at once.
  fn free_streams(&self) -> usize;

  /// How many requests wait in it for a stream.
  fn queued(&self) -> usize;
}

/// How many connections a pool may hold, and how many requests may wait for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLimits {
  max_connections_per_origin: usize,
  max_shared_per_origin: usize,
  max_draining_per_origin: usize,
  urgent_reserve: usize,
  max_waiters_per_origin: usize,
  max_connections: usize,
  max_idle: usize,
}

impl Default for PoolLimits {
  /// The number that each getter names.
  fn default() -> Self {
    Self {
      max_connections_per_origin: 100,
      max_shared_per_origin: 1,
      max_draining_per_origin: 16,
      urgent_reserve: 0,
      max_waiters_per_origin: 1_024,
      max_connections: 1_024,
      max_idle: 256,
    }
  }
}

impl PoolLimits {
  settings! {
    /// The connections to one origin that carry one request at a time, with those that are being
    /// made: 100. A request that finds no place waits.
    ///
    /// A dial goes on without its request only if a place is left for another one. So over
    /// HTTP/1.1, where every caller dials, it ends with its request if there are fewer places than
    /// callers at once.
    max_connections_per_origin, with_max_connections_per_origin: usize;

    /// The connections to one origin that many requests share, for each version: 1. A request that
    /// finds no free stream waits inside of the connection.
    ///
    /// RFC 9113 §9.1 says "Clients SHOULD NOT open more than one HTTP/2 connection to a given host
    /// and port pair".
    max_shared_per_origin, with_max_shared_per_origin: usize;

    /// The shared connections to one origin that take no new request and still carry old ones: 16.
    /// Beyond that nobody makes a connection until one of them has ended.
    max_draining_per_origin, with_max_draining_per_origin: usize;

    /// How many of the places for an origin only [`Lane::Urgent`] may take for a new connection: 0.
    urgent_reserve, with_urgent_reserve: usize;

    /// The requests that may wait for one origin: 1,024. The next one fails with
    /// [`ErrorKind::PoolFull`](crate::ErrorKind::PoolFull).
    max_waiters_per_origin, with_max_waiters_per_origin: usize;

    /// The connections to all origins together, with those that are being made: 1,024. The
    /// exclusive connection that has been idle for longest makes room; idle shared connections
    /// (such as HTTP/2) do not currently evict under this limit, and
    /// [`ErrorKind::PoolFull`](crate::ErrorKind::PoolFull) follows if no exclusive connection is
    /// idle.
    ///
    /// A dial that goes on without its request counts for up to 10 s more. A small limit feels
    /// that: a request to another origin can get `PoolFull` meanwhile.
    max_connections, with_max_connections: usize;

    /// The idle connections to all origins together: 256. One more closes the one that has been
    /// idle for longest.
    max_idle, with_max_idle: usize;
  }
}

/// What a pool holds at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
  dialing: usize,
  busy: usize,
  idle: usize,
  shared: usize,
  draining: usize,
  waiting: usize,
}

impl PoolStats {
  settings! {
    /// The connections that are being made.
    dialing, with_dialing: usize;

    /// The connections that carry their one request.
    busy, with_busy: usize;

    /// The connections that wait for a request.
    idle, with_idle: usize;

    /// The connections that requests share, and that take new ones.
    shared, with_shared: usize;

    /// The shared connections that take no new request, and are not closed yet.
    draining, with_draining: usize;

    /// The requests that wait, without those that make a connection themselves meanwhile.
    waiting, with_waiting: usize;
  }
}

#[cfg(test)]
mod tests;
