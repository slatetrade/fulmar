//! Monotonic deadline tracking for connection waits.
//!
//! Each clock remembers when its wait began even when the active limit is
//! `None`, so changing a limit mid-wait moves the deadline from that original
//! start rather than restarting the clock.

use fulmar_proto::Phase;
use std::time::{Duration, Instant};

/// Computes the deadline for a clock that began at `started` with `limit`.
///
/// Returns `None` if the clock is stopped, if `limit` is `None`, or if adding
/// `limit` overflows `Instant`.
#[inline]
pub(crate) fn deadline_of(started: Option<Instant>, limit: Option<Duration>) -> Option<Instant> {
  started?.checked_add(limit?)
}

/// Returns the earlier of two `(Phase, Instant)` deadlines.
///
/// When both deadlines fall on the same instant, `first` wins.
#[inline]
pub(crate) fn earlier(
  first: Option<(Phase, Instant)>,
  second: Option<(Phase, Instant)>,
) -> Option<(Phase, Instant)> {
  match (first, second) {
    (Some(a), Some(b)) => {
      if a.1 <= b.1 {
        Some(a)
      } else {
        Some(b)
      }
    }
    (Some(a), None) => Some(a),
    (None, Some(b)) => Some(b),
    (None, None) => None,
  }
}
