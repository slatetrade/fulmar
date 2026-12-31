//! Independent `f64` reference model of RFC 9438 CUBIC compared against our
//! integer implementation over 10,000 random histories of ACKs, losses, fast
//! convergence, persistent congestion, and idle pauses.

use core::time::Duration;

use crate::time::Time;

use super::{
  super::congestion::{Cubic, icbrt_u128, initial_window, min_window},
  MS, Rng,
};

const BETA: f64 = 0.7;
const C: f64 = 0.4;
const FAST_CONV: f64 = (1.0 + BETA) / 2.0;
const ALPHA_CUBIC: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);

struct FloatCubic {
  d: f64,
  cwnd: f64,
  ssthresh: f64,
  recovery_start: Option<u64>,
  w_max: f64,
  w_prior: f64,
  w_est: f64,
  epoch_start: Option<u64>,
  k_s: f64,
  after_persistent: bool,
  app_limited: bool,
  idle_since: Option<u64>,
}

impl FloatCubic {
  fn new(datagram: u64) -> Self {
    Self {
      d: datagram as f64,
      cwnd: initial_window(datagram) as f64,
      ssthresh: f64::INFINITY,
      recovery_start: None,
      w_max: 0.0,
      w_prior: 0.0,
      w_est: 0.0,
      epoch_start: None,
      k_s: 0.0,
      after_persistent: false,
      app_limited: false,
      idle_since: None,
    }
  }

  fn set_idle(&mut self, now_ns: u64) {
    self.app_limited = true;
    if self.idle_since.is_none() {
      self.idle_since = Some(now_ns);
    }
  }

  fn clear_idle(&mut self, now_ns: u64) {
    self.app_limited = false;
    if let Some(since) = self.idle_since.take()
      && let Some(ep) = self.epoch_start
    {
      self.epoch_start = Some(ep.saturating_add(now_ns.saturating_sub(since)));
    }
  }

  fn on_ack(&mut self, bytes: u64, sent_ns: u64, now_ns: u64, rtt_ns: u64) {
    if self.app_limited {
      if self.idle_since.is_none() {
        self.idle_since = Some(now_ns);
      }
      return;
    }
    if self.recovery_start.is_some_and(|s| sent_ns <= s) {
      return;
    }
    let b = bytes as f64;
    if self.cwnd < self.ssthresh {
      self.cwnd += b;
      return;
    }
    let ep = match self.epoch_start {
      Some(ep) => ep,
      None => {
        if self.after_persistent {
          self.w_max = self.cwnd;
          self.k_s = 0.0;
          self.after_persistent = false;
        } else if self.cwnd < self.w_max {
          self.k_s = ((self.w_max - self.cwnd) / (C * self.d)).cbrt();
        } else {
          self.w_max = self.cwnd;
          self.k_s = 0.0;
        }
        self.w_est = self.cwnd;
        self.epoch_start = Some(now_ns);
        now_ns
      }
    };
    let t_s = (now_ns.saturating_sub(ep) + rtt_ns) as f64 / 1e9;
    let dt = t_s - self.k_s;
    let w_cubic = self.w_max + C * self.d * dt * dt * dt;
    let target = w_cubic.clamp(self.cwnd, 1.5 * self.cwnd);
    let cubic_gain = (target - self.cwnd) * b / self.cwnd;
    let alpha = if self.w_est < self.w_prior {
      ALPHA_CUBIC
    } else {
      1.0
    };
    self.w_est += alpha * self.d * b / self.cwnd;
    self.cwnd = (self.cwnd + cubic_gain).max(self.w_est);
  }

  fn on_congestion_event(&mut self, sent_ns: u64, now_ns: u64) {
    if self.recovery_start.is_some_and(|s| sent_ns <= s) {
      return;
    }
    self.recovery_start = Some(now_ns);
    self.w_prior = self.cwnd;
    self.w_max = if self.cwnd < self.w_max {
      self.cwnd * FAST_CONV
    } else {
      self.cwnd
    };
    self.ssthresh = (self.cwnd * BETA).max(min_window(self.d as u64) as f64);
    self.cwnd = self.ssthresh;
    self.epoch_start = None;
    self.after_persistent = false;
  }

  fn on_persistent_congestion(&mut self) {
    self.cwnd = min_window(self.d as u64) as f64;
    self.recovery_start = None;
    self.epoch_start = None;
    self.after_persistent = true;
  }
}

#[test]
fn icbrt_u128_exact_floor_at_boundaries() {
  for &n in &[
    0u128,
    1,
    2,
    7,
    8,
    9,
    26,
    27,
    28,
    999_999_999,
    1_000_000_000,
    1_000_000_001,
    u128::from(u64::MAX),
    u128::MAX,
  ] {
    let r = u128::from(icbrt_u128(n));
    assert!(r * r * r <= n);
    if let Some(next) = r
      .checked_add(1)
      .and_then(|x| x.checked_mul(x).and_then(|x2| x2.checked_mul(x)))
    {
      assert!(next > n);
    }
  }
}

#[test]
fn cubic_matches_rfc9438_float_model_over_10_000_histories() {
  let histories = if cfg!(miri) { 16 } else { 10_000 };
  let mut flip_histories = 0u64;

  for seed in 0..histories {
    let mut rng = Rng::new(seed ^ 0x51a7_e000_c0b1_c001);
    let datagram = match rng.range(3) {
      0 => 1_200,
      1 => 1_452,
      _ => 1_500,
    };
    let rtt_ms = 5 + rng.range(196);
    let rtt_ns = rtt_ms * MS;
    let rtt = Duration::from_millis(rtt_ms);

    let mut int_cc = Cubic::new(datagram);
    let mut flt_cc = FloatCubic::new(datagram);
    let mut now_ns = 1_000 * MS;
    let mut after_pc_ss = false;
    let mut ss_flip = false;
    let mut had_flip = false;

    let steps = if cfg!(miri) { 40 } else { 160 };
    for _ in 0..steps {
      now_ns += (1 + rng.range(40)) * MS;
      let sent_ns = now_ns.saturating_sub(rtt_ns);
      let roll = rng.range(100);
      if roll < 76 {
        let pkts = 1 + rng.range(3);
        for _ in 0..pkts {
          if !flt_cc.recovery_start.is_some_and(|s| sent_ns <= s) {
            let int_ss = int_cc.window() < int_cc.ssthresh();
            let flt_ss = flt_cc.cwnd < flt_cc.ssthresh;
            if after_pc_ss
              && int_ss != flt_ss
              && int_cc.window().abs_diff(int_cc.ssthresh()) <= 10
              && (flt_cc.cwnd - flt_cc.ssthresh).abs() <= 10.0
            {
              ss_flip = true;
              had_flip = true;
            }
            if !int_ss && !flt_ss {
              after_pc_ss = false;
            }
          }
          int_cc.on_ack(
            datagram,
            Time::from_nanos(sent_ns),
            Time::from_nanos(now_ns),
            rtt,
          );
          flt_cc.on_ack(datagram, sent_ns, now_ns, rtt_ns);
        }
      } else if roll < 86 {
        int_cc.on_congestion_event(Time::from_nanos(sent_ns), Time::from_nanos(now_ns));
        flt_cc.on_congestion_event(sent_ns, now_ns);
        after_pc_ss = false;
      } else if roll < 90 {
        int_cc.on_congestion_event(Time::from_nanos(sent_ns), Time::from_nanos(now_ns));
        flt_cc.on_congestion_event(sent_ns, now_ns);
        int_cc.on_persistent_congestion();
        flt_cc.on_persistent_congestion();
        after_pc_ss = true;
        ss_flip = false;
      } else if roll < 95 {
        int_cc.set_idle(Some(Time::from_nanos(now_ns)));
        flt_cc.set_idle(now_ns);
        // Advance through an idle pause (100 ms .. 3 s) before resuming.
        now_ns += (100 + rng.range(2_900)) * MS;
        int_cc.clear_idle(Time::from_nanos(now_ns));
        flt_cc.clear_idle(now_ns);
      } else {
        // Explicit app-limited ACK followed by resume.
        int_cc.set_idle(Some(Time::from_nanos(now_ns)));
        flt_cc.set_idle(now_ns);
        now_ns += 50 * MS;
        int_cc.on_ack(
          datagram,
          Time::from_nanos(now_ns.saturating_sub(rtt_ns)),
          Time::from_nanos(now_ns),
          rtt,
        );
        flt_cc.on_ack(datagram, now_ns.saturating_sub(rtt_ns), now_ns, rtt_ns);
        now_ns += 250 * MS;
        int_cc.clear_idle(Time::from_nanos(now_ns));
        flt_cc.clear_idle(now_ns);
      }

      let int_w = int_cc.window() as f64;
      let diff = (int_w - flt_cc.cwnd).abs();
      let limit = if ss_flip {
        1.5 * (datagram as f64)
      } else {
        datagram as f64
      };
      assert!(
        diff <= limit,
        "seed={seed} ss_flip={ss_flip} int={int_w} flt={:.2} diff={diff:.2} limit={limit:.2} d={datagram}",
        flt_cc.cwnd
      );
    }
    if had_flip {
      flip_histories += 1;
    }
  }
  // At most 0.5% of histories may enter the post-persistent-congestion
  // slow-start boundary tolerance.
  assert!(
    flip_histories * 200 <= histories,
    "too many SS-exit boundary flips: {flip_histories} / {histories} (> 0.5%)"
  );
}
