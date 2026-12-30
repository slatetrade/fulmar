//! Monotonic driver-provided timestamps for QUIC recovery and timers.

use core::time::Duration;

/// Nanoseconds since an arbitrary monotonic origin chosen by the driver.
///
/// The core never reads a system clock; callers pass `Time` values into every
/// time-sensitive entry point.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct Time(u64);

impl Time {
  /// Constructs a timestamp from whole nanoseconds since the driver's origin.
  #[inline]
  pub const fn from_nanos(nanos: u64) -> Self {
    Self(nanos)
  }

  /// Returns the timestamp in nanoseconds since the driver's origin.
  #[inline]
  pub const fn as_nanos(self) -> u64 {
    self.0
  }

  /// Advances this timestamp by `duration`, saturating at `u64::MAX` ns.
  #[inline]
  pub const fn saturating_add(self, duration: Duration) -> Self {
    let add = duration.as_nanos();
    if add > u64::MAX as u128 {
      Self(u64::MAX)
    } else {
      Self(self.0.saturating_add(add as u64))
    }
  }

  /// Returns the elapsed duration since `earlier`, or [`Duration::ZERO`] if
  /// `earlier` is later than `self`.
  #[inline]
  pub const fn since(self, earlier: Self) -> Duration {
    Duration::from_nanos(self.0.saturating_sub(earlier.0))
  }
}

#[cfg(test)]
mod tests;
