//! Token-bucket packet pacer (RFC 9002 §7.7).
//!
//! Bounds bursts to `clamp(window * 10 ms / smoothed, 10 * d, 256 * d)` and
//! refills at `5/4 * window / smoothed`. Below a 2 ms RTT, pacing falls back to
//! burst limiting with a 1 ms wakeup interval.

use core::time::Duration;

use crate::time::Time;

/// Burst horizon (10 ms in nanoseconds).
const BURST_HORIZON_NS: u128 = 10_000_000;

/// Minimum RTT below which the driver clock is too coarse for inter-burst
/// scheduling (2 ms).
const MIN_PACE_RTT: Duration = Duration::from_millis(2);

/// Wakeup interval used when RTT is below 2 ms (1 ms).
const COARSE_WAKE: Duration = Duration::from_millis(1);

/// Minimum bucket capacity in datagrams.
const MIN_BURST_DATAGRAMS: u64 = 10;

/// Maximum bucket capacity in datagrams.
const MAX_BURST_DATAGRAMS: u64 = 256;

/// Token-bucket pacer in whole octets and nanoseconds.
#[derive(Debug, Copy, Clone)]
pub(crate) struct Pacer {
  tokens: u64,
  prev: Option<Time>,
}

impl Pacer {
  /// Creates a pacer starting with a 10-datagram burst bucket.
  #[inline]
  pub(crate) const fn new(datagram: u64) -> Self {
    Self {
      tokens: datagram.saturating_mul(MIN_BURST_DATAGRAMS),
      prev: None,
    }
  }

  /// Resets the bucket for a new path or after Retry.
  #[inline]
  pub(crate) const fn reset(&mut self, datagram: u64) {
    self.tokens = datagram.saturating_mul(MIN_BURST_DATAGRAMS);
    self.prev = None;
  }

  /// Computes the bucket capacity in octets for `window`, `smoothed`, and `datagram`.
  #[inline]
  pub(crate) fn cap(window: u64, smoothed: Duration, datagram: u64) -> u64 {
    let min_cap = datagram.saturating_mul(MIN_BURST_DATAGRAMS);
    let max_cap = datagram.saturating_mul(MAX_BURST_DATAGRAMS);
    let smoothed_ns = smoothed.as_nanos();
    let raw = if smoothed_ns == 0 {
      max_cap
    } else {
      let scaled = u128::from(window)
        .saturating_mul(BURST_HORIZON_NS)
        .checked_div(smoothed_ns)
        .unwrap_or(u128::from(max_cap));
      u64::try_from(scaled).unwrap_or(max_cap)
    };
    raw.clamp(min_cap, max_cap)
  }

  /// Refills tokens up to the current capacity based on elapsed time since
  /// `prev`. Leaves `prev` unchanged when elapsed time yields zero whole octets
  /// so sub-octet credit accumulates across rapid calls.
  fn refill(&mut self, now: Time, window: u64, smoothed: Duration, datagram: u64) -> u64 {
    let cap = Self::cap(window, smoothed, datagram);
    let Some(prev) = self.prev else {
      self.prev = Some(now);
      self.tokens = cap;
      return cap;
    };
    if self.tokens >= cap {
      self.tokens = cap;
      self.prev = Some(now);
      return cap;
    }
    let dt_ns = now.since(prev).as_nanos();
    if dt_ns == 0 {
      return cap;
    }
    let smoothed_ns = smoothed.as_nanos();
    let added = if smoothed_ns == 0 {
      cap
    } else {
      let denom = smoothed_ns.saturating_mul(4);
      match dt_ns
        .checked_mul(u128::from(window))
        .and_then(|v| v.checked_mul(5))
      {
        Some(num) => {
          let q = num.checked_div(denom).unwrap_or(u128::from(cap));
          u64::try_from(q).unwrap_or(cap)
        }
        None => cap,
      }
    };
    if added > 0 {
      self.tokens = self.tokens.saturating_add(added).min(cap);
      self.prev = Some(now);
    }
    cap
  }

  /// Checks whether at least one datagram can be sent at `now`.
  ///
  /// Returns `None` when tokens suffice, or `Some(until)` giving the next send
  /// time when the bucket is below one datagram.
  pub(crate) fn check(
    &mut self,
    now: Time,
    window: u64,
    smoothed: Duration,
    datagram: u64,
  ) -> Option<Time> {
    let cap = self.refill(now, window, smoothed, datagram);
    if self.tokens >= datagram {
      return None;
    }
    if smoothed < MIN_PACE_RTT {
      return Some(now.saturating_add(COARSE_WAKE));
    }
    let need = cap.saturating_sub(self.tokens);
    let denom = u128::from(window).saturating_mul(5);
    let wait_ns = if denom == 0 {
      COARSE_WAKE.as_nanos()
    } else {
      let num = u128::from(need)
        .saturating_mul(4)
        .saturating_mul(smoothed.as_nanos());
      // Round up so refilling at `until` reaches `cap`.
      num
        .saturating_add(denom.saturating_sub(1))
        .checked_div(denom)
        .unwrap_or(1)
        .max(1)
    };
    let wait = duration_from_ns(wait_ns);
    Some(now.saturating_add(wait))
  }

  /// Debits `size` octets for a packet counted toward the congestion window
  /// (including PTO probes).
  pub(crate) fn on_sent(
    &mut self,
    now: Time,
    size: u64,
    window: u64,
    smoothed: Duration,
    datagram: u64,
  ) {
    let _ = self.refill(now, window, smoothed, datagram);
    self.tokens = self.tokens.saturating_sub(size);
  }
}

/// Converts a nanosecond count in `u128` into a [`Duration`] without panic or
/// integer-division lints.
#[inline]
pub(crate) fn duration_from_ns(ns: u128) -> Duration {
  let secs_u128 = ns.checked_div(1_000_000_000).unwrap_or(0);
  let sub_u128 = ns.checked_rem(1_000_000_000).unwrap_or(0);
  match (u64::try_from(secs_u128), u64::try_from(sub_u128)) {
    (Ok(secs), Ok(sub)) => Duration::from_secs(secs).saturating_add(Duration::from_nanos(sub)),
    _ => Duration::MAX,
  }
}
