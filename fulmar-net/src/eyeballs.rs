//! Happy Eyeballs (RFC 8305 §4 and §5) address ordering and attempt schedule.

use std::{
  collections::VecDeque,
  fmt,
  net::SocketAddr,
  time::{Duration, Instant},
};

/// Minimum delay between two consecutive connection attempts (RFC 8305 §5).
pub(crate) const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

/// Maximum number of distinct candidate addresses tried for one dial.
const MAX_ADDRESSES: usize = 8;

/// What the caller of [`Eyeballs::poll`] should do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
  /// Start a connection attempt to this address immediately.
  Start(SocketAddr),
  /// Wait until the given instant to poll again, or `None` when no more addresses remain and at
  /// least one attempt is still running.
  Wait(Option<Instant>),
  /// Every attempt has failed, or there were no addresses to try.
  Failed,
}

/// Which address to try, and when (RFC 8305 §4 and §5).
///
/// Pure state machine with no I/O and nothing TCP-specific in it, so HTTP/3 can race on top of
/// the same schedule.
pub struct Eyeballs {
  pending: VecDeque<SocketAddr>,
  in_flight: Vec<SocketAddr>,
  delay: Duration,
  last_start: Option<Instant>,
  next_start: Option<Instant>,
}

impl Eyeballs {
  /// Builds an attempt schedule from `addresses` with attempt delay `delay` starting at `now`.
  ///
  /// Keeps at most 8 distinct addresses, alternating IPv4 and IPv6 while beginning with the
  /// address family of the first address (RFC 8305 §4). A `delay` below 10 ms is clamped up to
  /// RFC 8305 §5's 10 ms floor.
  pub fn new(
    addresses: impl IntoIterator<Item = SocketAddr>,
    delay: Duration,
    now: Instant,
  ) -> Self {
    let mut first_is_v6: Option<bool> = None;
    let mut v6: VecDeque<SocketAddr> = VecDeque::new();
    let mut v4: VecDeque<SocketAddr> = VecDeque::new();

    for addr in addresses {
      let is_v6 = addr.is_ipv6();
      if first_is_v6.is_none() {
        first_is_v6 = Some(is_v6);
      }
      let bucket = if is_v6 { &mut v6 } else { &mut v4 };
      if bucket.len() < MAX_ADDRESSES && !bucket.contains(&addr) {
        bucket.push_back(addr);
      }
    }

    let (mut primary, mut secondary) = if first_is_v6 == Some(true) {
      (v6, v4)
    } else {
      (v4, v6)
    };

    let mut pending = VecDeque::with_capacity(MAX_ADDRESSES);
    while pending.len() < MAX_ADDRESSES {
      let pushed_primary = if let Some(addr) = primary.pop_front() {
        pending.push_back(addr);
        true
      } else {
        false
      };
      if pending.len() >= MAX_ADDRESSES {
        break;
      }
      let pushed_secondary = if let Some(addr) = secondary.pop_front() {
        pending.push_back(addr);
        true
      } else {
        false
      };
      if !pushed_primary && !pushed_secondary {
        break;
      }
    }

    let next_start = (!pending.is_empty()).then_some(now);
    Self {
      pending,
      in_flight: Vec::with_capacity(MAX_ADDRESSES),
      delay: delay.max(MIN_ATTEMPT_DELAY),
      last_start: None,
      next_start,
    }
  }

  /// Advances the schedule to `now` and says whether to start the next attempt, wait, or fail.
  pub fn poll(&mut self, now: Instant) -> Next {
    if let Some(when) = self.next_start {
      if now < when {
        return Next::Wait(Some(when));
      }
      if let Some(address) = self.pending.pop_front() {
        self.in_flight.push(address);
        self.last_start = Some(now);
        self.next_start = if self.pending.is_empty() {
          None
        } else {
          now.checked_add(self.delay)
        };
        return Next::Start(address);
      }
      self.next_start = None;
    }

    if self.in_flight.is_empty() {
      Next::Failed
    } else {
      Next::Wait(None)
    }
  }

  /// Notes that the attempt to `address` has failed at `now`.
  ///
  /// Brings the next attempt forward to `now`, subject to RFC 8305 §5's 10 ms minimum spacing
  /// after the previous attempt started.
  pub fn failed(&mut self, now: Instant, address: SocketAddr) {
    let Some(pos) = self.in_flight.iter().position(|&addr| addr == address) else {
      return;
    };
    let _ = self.in_flight.swap_remove(pos);

    if self.pending.is_empty() {
      return;
    }

    let floor = self
      .last_start
      .and_then(|last| last.checked_add(MIN_ATTEMPT_DELAY))
      .unwrap_or(now);
    let earliest = now.max(floor);
    self.next_start = Some(match self.next_start {
      Some(current) => current.min(earliest),
      None => earliest,
    });
  }
}

impl fmt::Debug for Eyeballs {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Eyeballs")
      .field("pending", &self.pending.len())
      .field("in_flight", &self.in_flight.len())
      .field("delay", &self.delay)
      .field("has_next_start", &self.next_start.is_some())
      .finish()
  }
}

#[cfg(test)]
mod tests;
