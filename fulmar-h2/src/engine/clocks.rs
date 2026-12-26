//! Single-instant deadline tracker and lightweight per-wait clocks.

use std::time::{Duration, Instant};

/// Tracks one deadline that is never later than the expiry of any running [`Clock`].
///
/// Stopping a clock does not notify `Clocks`, so [`deadline`](Self::deadline) may fire early and
/// must never fire late. When it fires, the caller calls [`begin_walk`](Self::begin_walk) and
/// notes every clock that is still running.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Clocks {
  next: Option<Instant>,
}

impl Clocks {
  /// Creates a tracker with no deadline set.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self { next: None }
  }

  /// Notes a clock's expiry, keeping the earlier of the current deadline and `end`.
  ///
  /// Passing `None` (a stopped or unlimited clock) leaves the deadline unchanged.
  #[inline]
  pub(crate) fn note(&mut self, end: Option<Instant>) {
    if let Some(end) = end {
      self.next = Some(match self.next {
        Some(cur) => cur.min(end),
        None => end,
      });
    }
  }

  /// Next instant at which the caller should inspect its clocks, if any.
  #[inline]
  pub(crate) fn deadline(&self) -> Option<Instant> {
    self.next
  }

  /// Whether [`deadline`](Self::deadline) has been reached (`now >= deadline`).
  #[inline]
  pub(crate) fn is_due(&self, now: Instant) -> bool {
    self.next.is_some_and(|end| now >= end)
  }

  /// Clears the tracked deadline before walking all running clocks to compute the exact next one.
  #[inline]
  pub(crate) fn begin_walk(&mut self) {
    self.next = None;
  }
}

/// One start/stop wait timer with an optional duration limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Clock {
  limit: Option<Duration>,
  started: Option<Instant>,
}

impl Clock {
  /// Creates a stopped clock with `limit`.
  #[inline]
  pub(crate) const fn new(limit: Option<Duration>) -> Self {
    Self {
      limit,
      started: None,
    }
  }

  /// Starts or restarts the clock at `now`.
  #[inline]
  pub(crate) fn start(&mut self, now: Instant) {
    self.started = Some(now);
  }

  /// Stops the clock.
  #[inline]
  pub(crate) fn stop(&mut self) {
    self.started = None;
  }

  /// Whether the clock is currently running.
  #[inline]
  pub(crate) fn runs(&self) -> bool {
    self.started.is_some()
  }

  /// Instant at which the clock was last started, if running.
  #[allow(dead_code)] // the server's engine uses it
  #[inline]
  pub(crate) fn since(&self) -> Option<Instant> {
    self.started
  }

  /// Whether this clock has a duration limit configured.
  #[inline]
  pub(crate) const fn has_limit(&self) -> bool {
    self.limit.is_some()
  }

  /// Replaces the duration limit while preserving the start instant if the clock is running.
  #[inline]
  pub(crate) fn set_limit(&mut self, limit: Option<Duration>) {
    self.limit = limit;
  }

  /// Expiry instant of the clock, or `None` if stopped, unlimited, or beyond [`Instant`]'s range.
  #[inline]
  pub(crate) fn end(&self) -> Option<Instant> {
    self.started?.checked_add(self.limit?)
  }

  /// Whether the clock is running with a representable expiry at or before `now`.
  #[inline]
  pub(crate) fn has_ended(&self, now: Instant) -> bool {
    self.end().is_some_and(|end| now >= end)
  }
}

#[cfg(test)]
mod tests;
