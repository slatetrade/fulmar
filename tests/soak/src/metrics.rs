//! Process telemetry (RSS, open FDs), atomic outcome counters, and minute-floor RSS trend check.

use fulmar_http::PoolStats;
use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters for all soak traffic outcomes and integrity checks.
#[derive(Default)]
pub(crate) struct Counters {
  pub(crate) h1_ok: AtomicU64,
  pub(crate) h2_ok: AtomicU64,
  pub(crate) ws_ok: AtomicU64,
  pub(crate) upgrade_h1_ok: AtomicU64,
  pub(crate) upgrade_h2_ok: AtomicU64,
  pub(crate) client_drop: AtomicU64,
  pub(crate) server_abort: AtomicU64,
  pub(crate) restart_err: AtomicU64,
  pub(crate) unexpected_err: AtomicU64,
  pub(crate) hash_mismatch: AtomicU64,
  pub(crate) hung_ops: AtomicU64,
  pub(crate) server_restarts: AtomicU64,
  pub(crate) server_drain_leftovers: AtomicU64,
  pub(crate) bytes_up: AtomicU64,
  pub(crate) bytes_down: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CounterSnapshot {
  pub(crate) h1_ok: u64,
  pub(crate) h2_ok: u64,
  pub(crate) ws_ok: u64,
  pub(crate) upgrade_h1_ok: u64,
  pub(crate) upgrade_h2_ok: u64,
  pub(crate) client_drop: u64,
  pub(crate) server_abort: u64,
  pub(crate) restart_err: u64,
  pub(crate) unexpected_err: u64,
  pub(crate) hash_mismatch: u64,
  pub(crate) hung_ops: u64,
  pub(crate) server_restarts: u64,
  pub(crate) server_drain_leftovers: u64,
  pub(crate) bytes_up: u64,
  pub(crate) bytes_down: u64,
}

impl Counters {
  pub(crate) fn snapshot(&self) -> CounterSnapshot {
    CounterSnapshot {
      h1_ok: self.h1_ok.load(Ordering::Relaxed),
      h2_ok: self.h2_ok.load(Ordering::Relaxed),
      ws_ok: self.ws_ok.load(Ordering::Relaxed),
      upgrade_h1_ok: self.upgrade_h1_ok.load(Ordering::Relaxed),
      upgrade_h2_ok: self.upgrade_h2_ok.load(Ordering::Relaxed),
      client_drop: self.client_drop.load(Ordering::Relaxed),
      server_abort: self.server_abort.load(Ordering::Relaxed),
      restart_err: self.restart_err.load(Ordering::Relaxed),
      unexpected_err: self.unexpected_err.load(Ordering::Relaxed),
      hash_mismatch: self.hash_mismatch.load(Ordering::Relaxed),
      hung_ops: self.hung_ops.load(Ordering::Relaxed),
      server_restarts: self.server_restarts.load(Ordering::Relaxed),
      server_drain_leftovers: self.server_drain_leftovers.load(Ordering::Relaxed),
      bytes_up: self.bytes_up.load(Ordering::Relaxed),
      bytes_down: self.bytes_down.load(Ordering::Relaxed),
    }
  }
}

/// One 10-second telemetry snapshot.
#[derive(Clone, Debug)]
pub(crate) struct Sample {
  pub(crate) elapsed_secs: u64,
  pub(crate) rss_kib: u64,
  pub(crate) open_fds: usize,
  pub(crate) pool_dialing: usize,
  pub(crate) pool_busy: usize,
  pub(crate) pool_idle: usize,
  pub(crate) pool_shared: usize,
  pub(crate) pool_draining: usize,
  pub(crate) pool_waiting: usize,
  pub(crate) counters: CounterSnapshot,
}

impl Sample {
  pub(crate) fn capture(elapsed_secs: u64, stats: PoolStats, counters: CounterSnapshot) -> Self {
    Self {
      elapsed_secs,
      rss_kib: read_rss_kib().unwrap_or(0),
      open_fds: count_open_fds().unwrap_or(0),
      pool_dialing: stats.dialing(),
      pool_busy: stats.busy(),
      pool_idle: stats.idle(),
      pool_shared: stats.shared(),
      pool_draining: stats.draining(),
      pool_waiting: stats.waiting(),
      counters,
    }
  }

  pub(crate) fn format_line(&self) -> String {
    let c = &self.counters;
    format!(
      "t={:>4}s rss_kib={:>7} fds={:>3} pool=(d:{} b:{} i:{} s:{} dr:{} w:{}) \
       ok=(h1:{} h2:{} ws:{} up1:{} up2:{}) drop={} srv_abort={} rst_err={} unexp={} \
       hash_err={} hung={} restarts={} drain_left={} up_mib={:.1} down_mib={:.1}",
      self.elapsed_secs,
      self.rss_kib,
      self.open_fds,
      self.pool_dialing,
      self.pool_busy,
      self.pool_idle,
      self.pool_shared,
      self.pool_draining,
      self.pool_waiting,
      c.h1_ok,
      c.h2_ok,
      c.ws_ok,
      c.upgrade_h1_ok,
      c.upgrade_h2_ok,
      c.client_drop,
      c.server_abort,
      c.restart_err,
      c.unexpected_err,
      c.hash_mismatch,
      c.hung_ops,
      c.server_restarts,
      c.server_drain_leftovers,
      (c.bytes_up as f64) / (1024.0 * 1024.0),
      (c.bytes_down as f64) / (1024.0 * 1024.0),
    )
  }
}

/// Reads the process resident set size (VmRSS) in KiB without `unsafe`.
pub(crate) fn read_rss_kib() -> Option<u64> {
  #[cfg(target_os = "linux")]
  {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
      if let Some(rest) = line.strip_prefix("VmRSS:") {
        let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        return Some(kib);
      }
    }
    None
  }
  #[cfg(not(target_os = "linux"))]
  {
    let pid = std::process::id().to_string();
    let output = std::process::Command::new("ps")
      .args(["-o", "rss=", "-p", &pid])
      .output()
      .ok()?;
    if !output.status.success() {
      return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    text.trim().parse::<u64>().ok()
  }
}

/// Counts open file descriptors owned by this process without `unsafe`, subtracting the temporary
/// directory descriptor opened by `read_dir`.
pub(crate) fn count_open_fds() -> Option<usize> {
  #[cfg(target_os = "linux")]
  let dir = "/proc/self/fd";
  #[cfg(not(target_os = "linux"))]
  let dir = "/dev/fd";

  let entries = std::fs::read_dir(dir).ok()?;
  let count = entries.count();
  Some(count.saturating_sub(1))
}

/// Summary of per-minute minimum RSS behind the warmup period.
#[derive(Clone, Debug)]
pub(crate) struct RssAnalysis {
  /// Lowest observed RSS (KiB) during each minute `0..total_minutes`.
  pub(crate) minute_mins_kib: Vec<u64>,
  /// Warmup minutes excluded from trend analysis.
  pub(crate) warmup_mins: usize,
  /// Ordinary least-squares slope (KiB/minute) across post-warmup minute minima.
  pub(crate) slope_kib_per_min: f64,
  /// Net rise (KiB) from the first post-warmup quarter minimum to the last post-warmup quarter minimum.
  pub(crate) quarter_floor_rise_kib: i64,
  /// Net rise (KiB) from first post-warmup minute minimum to last post-warmup minute minimum.
  pub(crate) end_to_end_rise_kib: i64,
  /// Peak RSS (KiB) observed across all samples.
  pub(crate) peak_rss_kib: u64,
  /// Whether enough post-warmup minutes exist (`>= 3`) to evaluate the leak bar.
  pub(crate) evaluated: bool,
  /// Whether the trend breached the configured leak thresholds.
  pub(crate) leak_detected: bool,
}

/// Computes per-minute minimum RSS from 10-second samples and evaluates whether the minute-floor
/// RSS kept rising after `warmup_mins`.
pub(crate) fn analyze_rss(
  samples: &[Sample],
  warmup_mins: usize,
  max_slope_kib_per_min: f64,
  max_rise_kib: i64,
) -> RssAnalysis {
  let mut minute_mins: Vec<u64> = Vec::new();
  let mut peak_rss_kib: u64 = 0;

  for sample in samples {
    if sample.rss_kib == 0 {
      continue;
    }
    peak_rss_kib = peak_rss_kib.max(sample.rss_kib);
    let minute = (sample.elapsed_secs / 60) as usize;
    if minute >= minute_mins.len() {
      minute_mins.resize(minute + 1, u64::MAX);
    }
    if let Some(slot) = minute_mins.get_mut(minute) {
      *slot = (*slot).min(sample.rss_kib);
    }
  }
  minute_mins.retain(|&v| v != u64::MAX);

  let post: &[u64] = minute_mins.get(warmup_mins..).unwrap_or(&[]);
  if post.len() < 3 {
    return RssAnalysis {
      minute_mins_kib: minute_mins,
      warmup_mins,
      slope_kib_per_min: 0.0,
      quarter_floor_rise_kib: 0,
      end_to_end_rise_kib: 0,
      peak_rss_kib,
      evaluated: false,
      leak_detected: false,
    };
  }

  let n = post.len() as f64;
  let mean_x = (n - 1.0) / 2.0;
  let mean_y = post.iter().map(|&v| v as f64).sum::<f64>() / n;
  let mut num = 0.0;
  let mut den = 0.0;
  for (idx, &y) in post.iter().enumerate() {
    let dx = (idx as f64) - mean_x;
    num += dx * ((y as f64) - mean_y);
    den += dx * dx;
  }
  let slope_kib_per_min = if den > 0.0 { num / den } else { 0.0 };

  let first = post.first().copied().unwrap_or(0) as i64;
  let last = post.last().copied().unwrap_or(0) as i64;
  let end_to_end_rise_kib = last - first;

  let q = (post.len() / 4).max(1);
  let head_floor = post
    .get(..q)
    .and_then(|s| s.iter().copied().min())
    .unwrap_or(0) as i64;
  let tail_floor = post
    .get(post.len().saturating_sub(q)..)
    .and_then(|s| s.iter().copied().min())
    .unwrap_or(0) as i64;
  let quarter_floor_rise_kib = tail_floor - head_floor;

  let leak_detected =
    slope_kib_per_min > max_slope_kib_per_min && quarter_floor_rise_kib > max_rise_kib;

  RssAnalysis {
    minute_mins_kib: minute_mins,
    warmup_mins,
    slope_kib_per_min,
    quarter_floor_rise_kib,
    end_to_end_rise_kib,
    peak_rss_kib,
    evaluated: true,
    leak_detected,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn fake_samples(per_minute_rss: &[u64]) -> Vec<Sample> {
    let mut out = Vec::new();
    for (min, &base) in per_minute_rss.iter().enumerate() {
      for step in 0..6u64 {
        out.push(Sample {
          elapsed_secs: (min as u64) * 60 + step * 10,
          rss_kib: base + (step % 3) * 128,
          open_fds: 12,
          pool_dialing: 0,
          pool_busy: 0,
          pool_idle: 0,
          pool_shared: 0,
          pool_draining: 0,
          pool_waiting: 0,
          counters: CounterSnapshot::default(),
        });
      }
    }
    out
  }

  #[test]
  fn rss_analysis_accepts_flat_noisy_baseline_and_rejects_steady_leak() {
    let mut flat = vec![40_000u64; 60];
    for (i, v) in flat.iter_mut().enumerate() {
      if i >= 10 {
        *v += ((i % 5) as u64) * 256;
      }
    }
    let flat_res = analyze_rss(&fake_samples(&flat), 10, 256.0, 16_384);
    assert!(flat_res.evaluated);
    assert!(!flat_res.leak_detected, "flat baseline: {flat_res:?}");

    let mut leaking = vec![40_000u64; 60];
    for (i, v) in leaking.iter_mut().enumerate() {
      *v += (i as u64) * 1024;
    }
    let leak_res = analyze_rss(&fake_samples(&leaking), 10, 256.0, 16_384);
    assert!(leak_res.evaluated);
    assert!(leak_res.leak_detected, "leaking run: {leak_res:?}");
  }
}
