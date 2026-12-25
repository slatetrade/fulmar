//! The words between a request and the pool that finds it a connection.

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
    max_connections_per_origin, with_max_connections_per_origin: usize;

    /// The connections to one origin that many requests share, for each version: 1. A request that
    /// finds no free stream waits inside of the connection.
    max_shared_per_origin, with_max_shared_per_origin: usize;

    /// The shared connections to one origin that take no new request and still carry old ones: 16.
    /// Beyond that nobody makes a connection until one of them has ended.
    max_draining_per_origin, with_max_draining_per_origin: usize;

    /// How many of the places for an origin only [`Lane::Urgent`] may take for a new connection: 0.
    urgent_reserve, with_urgent_reserve: usize;

    /// The requests that may wait for one origin: 1,024. The next one fails with
    /// [`ErrorKind::PoolFull`](crate::ErrorKind::PoolFull).
    max_waiters_per_origin, with_max_waiters_per_origin: usize;

    /// The connections to all origins together, with those that are being made: 1,024. The one
    /// that has been idle for longest makes room, and
    /// [`ErrorKind::PoolFull`](crate::ErrorKind::PoolFull) follows if none is idle.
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

    /// The requests that wait.
    waiting, with_waiting: usize;
  }
}

#[cfg(test)]
mod tests;
