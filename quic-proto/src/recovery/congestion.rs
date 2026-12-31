//! Integer congestion control: CUBIC (RFC 9438) and NewReno (RFC 9002 App. B).
//!
//! All state transitions use integer arithmetic without floating point.

use core::time::Duration;

use crate::{limits::CongestionAlgorithm, time::Time};

/// Millisecond scaling factor for the CUBIC inflection time (`1000^3 / (2/5)`).
const CUBIC_K_SCALE: u128 = 2_500_000_000;

/// Divisor converting scaled millisecond cubic increments (`4 * d * dt^3`) back
/// to whole octets (`10 * 1000^3`).
const CUBIC_TARGET_DIV: i128 = 10_000_000_000;

/// Initial congestion window per RFC 9002 §7.2:
/// `min(10 * d, max(14_720, 2 * d))`.
#[inline]
pub(crate) const fn initial_window(datagram: u64) -> u64 {
  let ten = datagram.saturating_mul(10);
  let two = datagram.saturating_mul(2);
  let floor = if two > 14_720 { two } else { 14_720 };
  if ten < floor { ten } else { floor }
}

/// Minimum congestion window per RFC 9002 §7.2 (`2 * d`).
#[inline]
pub(crate) const fn min_window(datagram: u64) -> u64 {
  datagram.saturating_mul(2)
}

/// Exact floor integer cube root of any `u128` (`root^3 <= n < (root + 1)^3`).
///
/// Since `cbrt(u128::MAX) < 2^43`, a fixed 43-step bit search is exact,
/// branch-predictable, and free of division.
#[inline]
pub(crate) fn icbrt_u128(n: u128) -> u64 {
  let mut root: u128 = 0;
  let mut bit: u32 = 43;
  while bit > 0 {
    bit = bit.saturating_sub(1);
    let cand = root | (1u128 << bit);
    if let Some(c3) = cand.checked_mul(cand).and_then(|c2| c2.checked_mul(cand))
      && c3 <= n
    {
      root = cand;
    }
  }
  u64::try_from(root).unwrap_or(u64::MAX)
}

/// Active congestion controller selected by [`CongestionAlgorithm`].
#[derive(Debug, Copy, Clone)]
pub(crate) enum Congestion {
  /// CUBIC (RFC 9438).
  Cubic(Cubic),
  /// NewReno (RFC 9002 Appendix B).
  NewReno(NewReno),
}

impl Congestion {
  /// Creates a congestion controller for `algorithm` and `datagram`.
  #[inline]
  pub(crate) const fn new(algorithm: CongestionAlgorithm, datagram: u64) -> Self {
    match algorithm {
      CongestionAlgorithm::Cubic => Self::Cubic(Cubic::new(datagram)),
      CongestionAlgorithm::NewReno => Self::NewReno(NewReno::new(datagram)),
    }
  }

  /// Resets the controller to its initial state for `datagram`.
  #[inline]
  pub(crate) const fn reset(&mut self, datagram: u64) {
    match self {
      Self::Cubic(c) => *c = Cubic::new(datagram),
      Self::NewReno(r) => *r = NewReno::new(datagram),
    }
  }

  /// Updates `datagram`. When `before_traffic` is `true`, re-initializes the
  /// starting window for the new datagram size; otherwise only enforces the
  /// `2 * d` minimum floor.
  #[inline]
  pub(crate) const fn set_datagram(&mut self, datagram: u64, before_traffic: bool) {
    if before_traffic {
      self.reset(datagram);
      return;
    }
    let floor = min_window(datagram);
    match self {
      Self::Cubic(c) => {
        c.datagram = datagram;
        if c.window < floor {
          c.window = floor;
        }
      }
      Self::NewReno(r) => {
        r.datagram = datagram;
        if r.window < floor {
          r.window = floor;
        }
      }
    }
  }

  /// Returns the current congestion window in octets.
  #[inline]
  pub(crate) const fn window(&self) -> u64 {
    match self {
      Self::Cubic(c) => c.window,
      Self::NewReno(r) => r.window,
    }
  }

  /// Returns the current slow-start threshold in octets.
  #[cfg(test)]
  #[inline]
  pub(crate) const fn ssthresh(&self) -> u64 {
    match self {
      Self::Cubic(c) => c.ssthresh,
      Self::NewReno(r) => r.ssthresh,
    }
  }

  /// Marks the sender as having nothing to send (application- or ring-limited).
  #[inline]
  pub(crate) fn set_idle(&mut self, now: Option<Time>) {
    match self {
      Self::Cubic(c) => c.set_idle(now),
      Self::NewReno(r) => r.app_limited = true,
    }
  }

  /// Clears the application-limited flag and shifts CUBIC's epoch by any idle
  /// duration (RFC 9438 §5.8).
  #[inline]
  pub(crate) fn clear_idle(&mut self, now: Time) {
    match self {
      Self::Cubic(c) => c.clear_idle(now),
      Self::NewReno(r) => r.app_limited = false,
    }
  }

  /// Processes newly acknowledged `bytes` from a packet sent at `sent_at`.
  #[inline]
  pub(crate) fn on_ack(&mut self, bytes: u64, sent_at: Time, now: Time, smoothed: Duration) {
    match self {
      Self::Cubic(c) => c.on_ack(bytes, sent_at, now, smoothed),
      Self::NewReno(r) => r.on_ack(bytes, sent_at),
    }
  }

  /// Processes a congestion event caused by a packet sent at `sent_at`.
  #[inline]
  pub(crate) fn on_congestion_event(&mut self, sent_at: Time, now: Time) {
    match self {
      Self::Cubic(c) => c.on_congestion_event(sent_at, now),
      Self::NewReno(r) => r.on_congestion_event(sent_at, now),
    }
  }

  /// Collapses the congestion window on persistent congestion (RFC 9002 §7.6).
  #[inline]
  pub(crate) fn on_persistent_congestion(&mut self) {
    match self {
      Self::Cubic(c) => c.on_persistent_congestion(),
      Self::NewReno(r) => r.on_persistent_congestion(),
    }
  }
}

/// NewReno congestion controller (RFC 9002 Appendix B with byte counting).
#[derive(Debug, Copy, Clone)]
pub(crate) struct NewReno {
  datagram: u64,
  window: u64,
  ssthresh: u64,
  recovery_start: Option<Time>,
  acked_bytes: u64,
  app_limited: bool,
}

impl NewReno {
  #[inline]
  pub(crate) const fn new(datagram: u64) -> Self {
    Self {
      datagram,
      window: initial_window(datagram),
      ssthresh: u64::MAX,
      recovery_start: None,
      acked_bytes: 0,
      app_limited: false,
    }
  }

  #[inline]
  fn in_recovery(&self, sent_at: Time) -> bool {
    self.recovery_start.is_some_and(|start| sent_at <= start)
  }

  pub(crate) fn on_ack(&mut self, bytes: u64, sent_at: Time) {
    if self.app_limited || self.in_recovery(sent_at) {
      return;
    }
    if self.window < self.ssthresh {
      self.window = self.window.saturating_add(bytes);
      return;
    }
    self.acked_bytes = self.acked_bytes.saturating_add(bytes);
    while self.acked_bytes >= self.window && self.window > 0 {
      self.acked_bytes = self.acked_bytes.saturating_sub(self.window);
      self.window = self.window.saturating_add(self.datagram);
    }
  }

  pub(crate) fn on_congestion_event(&mut self, sent_at: Time, now: Time) {
    if self.in_recovery(sent_at) {
      return;
    }
    self.recovery_start = Some(now);
    self.ssthresh = (self.window >> 1).max(min_window(self.datagram));
    self.window = self.ssthresh;
    self.acked_bytes = 0;
  }

  pub(crate) fn on_persistent_congestion(&mut self) {
    self.window = min_window(self.datagram);
    self.recovery_start = None;
    self.acked_bytes = 0;
  }
}

/// CUBIC congestion controller in integer arithmetic (RFC 9438).
#[derive(Debug, Copy, Clone)]
pub(crate) struct Cubic {
  datagram: u64,
  window: u64,
  ssthresh: u64,
  recovery_start: Option<Time>,
  w_max: u64,
  w_prior: u64,
  w_est: u64,
  epoch_start: Option<Time>,
  k_ms: u64,
  cubic_rem: u128,
  est_rem: u128,
  after_persistent: bool,
  app_limited: bool,
  idle_since: Option<Time>,
}

impl Cubic {
  #[inline]
  pub(crate) const fn new(datagram: u64) -> Self {
    Self {
      datagram,
      window: initial_window(datagram),
      ssthresh: u64::MAX,
      recovery_start: None,
      w_max: 0,
      w_prior: 0,
      w_est: 0,
      epoch_start: None,
      k_ms: 0,
      cubic_rem: 0,
      est_rem: 0,
      after_persistent: false,
      app_limited: false,
      idle_since: None,
    }
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn window(&self) -> u64 {
    self.window
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn ssthresh(&self) -> u64 {
    self.ssthresh
  }

  #[inline]
  fn in_recovery(&self, sent_at: Time) -> bool {
    self.recovery_start.is_some_and(|start| sent_at <= start)
  }

  #[inline]
  pub(crate) fn set_idle(&mut self, now: Option<Time>) {
    self.app_limited = true;
    if self.idle_since.is_none() {
      self.idle_since = now;
    }
  }

  #[inline]
  pub(crate) fn clear_idle(&mut self, now: Time) {
    self.app_limited = false;
    if let Some(since) = self.idle_since.take()
      && let Some(ep) = self.epoch_start
    {
      self.epoch_start = Some(ep.saturating_add(now.since(since)));
    }
  }

  pub(crate) fn on_ack(&mut self, bytes: u64, sent_at: Time, now: Time, smoothed: Duration) {
    if self.app_limited {
      if self.idle_since.is_none() {
        self.idle_since = Some(now);
      }
      return;
    }
    if self.in_recovery(sent_at) {
      return;
    }
    if self.window < self.ssthresh {
      self.window = self.window.saturating_add(bytes);
      return;
    }

    let d = self.datagram.max(1);
    let epoch = match self.epoch_start {
      Some(ep) => ep,
      None => {
        if self.after_persistent {
          self.w_max = self.window;
          self.k_ms = 0;
          self.after_persistent = false;
        } else if self.window < self.w_max {
          let scaled = u128::from(self.w_max.saturating_sub(self.window))
            .saturating_mul(CUBIC_K_SCALE)
            .checked_div(u128::from(d))
            .unwrap_or(0);
          self.k_ms = icbrt_u128(scaled);
        } else {
          self.w_max = self.window;
          self.k_ms = 0;
        }
        self.w_est = self.window;
        self.cubic_rem = 0;
        self.est_rem = 0;
        self.epoch_start = Some(now);
        now
      }
    };

    let t_plus_rtt_ms = now
      .since(epoch)
      .saturating_add(smoothed)
      .as_nanos()
      .checked_div(1_000_000)
      .unwrap_or(0);
    let t_i128 = i128::try_from(t_plus_rtt_ms).unwrap_or(i128::MAX);
    let dt = t_i128.saturating_sub(i128::from(self.k_ms));

    let min_target = i128::from(self.window);
    let max_target = i128::from(self.window.saturating_add(self.window >> 1));
    let cube_term = dt
      .checked_mul(dt)
      .and_then(|d2| d2.checked_mul(dt))
      .and_then(|d3| d3.checked_mul(4))
      .and_then(|v| v.checked_mul(i128::from(d)));
    let target_i128 = match cube_term {
      Some(v) => {
        let delta = v.checked_div_euclid(CUBIC_TARGET_DIV).unwrap_or(0);
        i128::from(self.w_max)
          .saturating_add(delta)
          .clamp(min_target, max_target)
      }
      None => {
        if dt < 0 {
          min_target
        } else {
          max_target
        }
      }
    };
    let target = u64::try_from(target_i128).unwrap_or(self.window);

    let w = u128::from(self.window.max(1));
    let diff = target.saturating_sub(self.window);
    let cubic_num = u128::from(diff)
      .saturating_mul(u128::from(bytes))
      .saturating_add(self.cubic_rem);
    let cubic_gain = u64::try_from(cubic_num.checked_div(w).unwrap_or(0)).unwrap_or(u64::MAX);
    self.cubic_rem = cubic_num.checked_rem(w).unwrap_or(0);

    // Common denominator `17 * w` keeps carried remainder exact across the
    // `w_est >= w_prior` transition from `alpha = 9/17` to `alpha = 17/17`.
    let alpha_num: u128 = if self.w_est < self.w_prior { 9 } else { 17 };
    let est_denom = w.saturating_mul(17);
    let est_num = alpha_num
      .saturating_mul(u128::from(d))
      .saturating_mul(u128::from(bytes))
      .saturating_add(self.est_rem);
    let est_gain = u64::try_from(est_num.checked_div(est_denom).unwrap_or(0)).unwrap_or(u64::MAX);
    self.est_rem = est_num.checked_rem(est_denom).unwrap_or(0);
    self.w_est = self.w_est.saturating_add(est_gain);

    self.window = self.window.saturating_add(cubic_gain).max(self.w_est);
  }

  pub(crate) fn on_congestion_event(&mut self, sent_at: Time, now: Time) {
    if self.in_recovery(sent_at) {
      return;
    }
    self.recovery_start = Some(now);
    self.w_prior = self.window;
    self.w_max = if self.window < self.w_max {
      let scaled = u128::from(self.window)
        .saturating_mul(17)
        .checked_div(20)
        .unwrap_or(0);
      u64::try_from(scaled).unwrap_or(self.window)
    } else {
      self.window
    };
    let reduced = u128::from(self.window)
      .saturating_mul(7)
      .checked_div(10)
      .unwrap_or(0);
    self.ssthresh = u64::try_from(reduced)
      .unwrap_or(self.window)
      .max(min_window(self.datagram));
    self.window = self.ssthresh;
    self.epoch_start = None;
    self.after_persistent = false;
  }

  pub(crate) fn on_persistent_congestion(&mut self) {
    self.window = min_window(self.datagram);
    self.recovery_start = None;
    self.epoch_start = None;
    self.after_persistent = true;
  }
}
