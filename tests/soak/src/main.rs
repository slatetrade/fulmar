//! Long-running loopback soak program for `fulmar-http` (HTTP/1.1, HTTP/2, WebSocket, and
//! upgrades) on `tokio` (default) or `smol` (`--runtime smol` / `--smol`).

#![forbid(unsafe_code)]

mod client;
mod hash;
mod metrics;
mod runtime;
mod server;

use client::{WorkerContext, run_worker};
use fulmar_http::{
  ClientHandle, ClientOptions, DialOptions, Limits, PoolLimits, Timeouts, Version,
};
use futures_util::future::select;
use hash::MAX_BODY_BYTES;
use metrics::{Counters, Sample, analyze_rss, count_open_fds, read_rss_kib};
use runtime::{SmolRt, SoakRuntime, StopSignal, TokioRt, build_tls_pair, prime_runtime_reactor};
use server::{ServerEndpoints, run_server_supervisor};
use std::{
  env,
  fs::File,
  io::Write as _,
  path::PathBuf,
  pin::pin,
  process::ExitCode,
  sync::{Arc, Mutex, atomic::Ordering},
  time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimeKind {
  Tokio,
  Smol,
}

#[derive(Clone, Debug)]
struct Config {
  duration_secs: u64,
  seed: u64,
  runtime: RuntimeKind,
  workers: usize,
  restart_secs: u64,
  sample_secs: u64,
  warmup_mins: usize,
  max_rss_slope_kib_per_min: f64,
  max_rss_rise_kib: i64,
  report_json: Option<PathBuf>,
}

impl Default for Config {
  fn default() -> Self {
    Self {
      duration_secs: 60 * 60,
      seed: 1,
      runtime: RuntimeKind::Tokio,
      workers: 16,
      restart_secs: 300,
      sample_secs: 10,
      warmup_mins: 10,
      // Conservative defaults prior to 3x 60-minute baseline calibration.
      max_rss_slope_kib_per_min: 256.0,
      max_rss_rise_kib: 16 * 1024,
      report_json: None,
    }
  }
}

fn parse_cli(args: &[String]) -> Result<Config, String> {
  let mut cfg = Config::default();
  let mut i = 1usize;
  while i < args.len() {
    let arg = args[i].as_str();
    let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
      *idx += 1;
      args
        .get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {name}"))
    };
    match arg {
      "--minutes" => {
        let v = next_val(&mut i, "--minutes")?
          .parse::<u64>()
          .map_err(|e| format!("invalid --minutes: {e}"))?;
        cfg.duration_secs = v.max(1).saturating_mul(60);
      }
      "--seconds" => {
        let v = next_val(&mut i, "--seconds")?
          .parse::<u64>()
          .map_err(|e| format!("invalid --seconds: {e}"))?;
        cfg.duration_secs = v.max(1);
      }
      "--seed" => {
        cfg.seed = next_val(&mut i, "--seed")?
          .parse::<u64>()
          .map_err(|e| format!("invalid --seed: {e}"))?;
      }
      "--runtime" => {
        let val = next_val(&mut i, "--runtime")?;
        cfg.runtime = match val.as_str() {
          "tokio" => RuntimeKind::Tokio,
          "smol" => RuntimeKind::Smol,
          other => {
            return Err(format!(
              "unknown --runtime {other:?} (expected tokio or smol)"
            ));
          }
        };
      }
      "--smol" => cfg.runtime = RuntimeKind::Smol,
      "--tokio" => cfg.runtime = RuntimeKind::Tokio,
      "--workers" => {
        let v = next_val(&mut i, "--workers")?
          .parse::<usize>()
          .map_err(|e| format!("invalid --workers: {e}"))?;
        cfg.workers = v.clamp(1, 128);
      }
      "--restart-secs" => {
        cfg.restart_secs = next_val(&mut i, "--restart-secs")?
          .parse::<u64>()
          .map_err(|e| format!("invalid --restart-secs: {e}"))?
          .max(5);
      }
      "--sample-secs" => {
        cfg.sample_secs = next_val(&mut i, "--sample-secs")?
          .parse::<u64>()
          .map_err(|e| format!("invalid --sample-secs: {e}"))?
          .max(1);
      }
      "--warmup-mins" => {
        cfg.warmup_mins = next_val(&mut i, "--warmup-mins")?
          .parse::<usize>()
          .map_err(|e| format!("invalid --warmup-mins: {e}"))?;
      }
      "--max-rss-slope-kib-per-min" => {
        cfg.max_rss_slope_kib_per_min = next_val(&mut i, "--max-rss-slope-kib-per-min")?
          .parse::<f64>()
          .map_err(|e| format!("invalid --max-rss-slope-kib-per-min: {e}"))?;
      }
      "--max-rss-rise-kib" => {
        cfg.max_rss_rise_kib = next_val(&mut i, "--max-rss-rise-kib")?
          .parse::<i64>()
          .map_err(|e| format!("invalid --max-rss-rise-kib: {e}"))?;
      }
      "--report-json" => {
        cfg.report_json = Some(PathBuf::from(next_val(&mut i, "--report-json")?));
      }
      "--help" | "-h" => {
        println!(
          "Usage: soak [--minutes N | --seconds N] [--seed N] [--runtime tokio|smol | --smol] \
           [--workers N] [--restart-secs N] [--sample-secs N] [--warmup-mins N] \
           [--max-rss-slope-kib-per-min F] [--max-rss-rise-kib N] [--report-json PATH]"
        );
        std::process::exit(0);
      }
      other => return Err(format!("unknown argument: {other}")),
    }
    i += 1;
  }
  Ok(cfg)
}

#[allow(clippy::too_many_arguments)]
fn write_report_json(
  path: &PathBuf,
  cfg: &Config,
  runtime_name: &str,
  baseline_fds: usize,
  final_fds: usize,
  baseline_rss_kib: u64,
  final_rss_kib: u64,
  final_pool: fulmar_http::PoolStats,
  final_counters: metrics::CounterSnapshot,
  rss: &metrics::RssAnalysis,
  samples: &[Sample],
  failures: &[String],
) -> Result<(), String> {
  let mut file = File::create(path).map_err(|e| format!("create report json: {e}"))?;
  let minute_mins: Vec<String> = rss
    .minute_mins_kib
    .iter()
    .map(ToString::to_string)
    .collect();
  let fail_items: Vec<String> = failures.iter().map(|f| format!("{:?}", f)).collect();

  writeln!(file, "{{")
    .and_then(|()| writeln!(file, "  \"runtime\": \"{runtime_name}\","))
    .and_then(|()| writeln!(file, "  \"duration_secs\": {},", cfg.duration_secs))
    .and_then(|()| writeln!(file, "  \"seed\": {},", cfg.seed))
    .and_then(|()| writeln!(file, "  \"workers\": {},", cfg.workers))
    .and_then(|()| writeln!(file, "  \"baseline_fds\": {baseline_fds},"))
    .and_then(|()| writeln!(file, "  \"final_fds\": {final_fds},"))
    .and_then(|()| writeln!(file, "  \"baseline_rss_kib\": {baseline_rss_kib},"))
    .and_then(|()| writeln!(file, "  \"final_rss_kib\": {final_rss_kib},"))
    .and_then(|()| writeln!(file, "  \"peak_rss_kib\": {},", rss.peak_rss_kib))
    .and_then(|()| writeln!(file, "  \"warmup_mins\": {},", rss.warmup_mins))
    .and_then(|()| writeln!(file, "  \"rss_evaluated\": {},", rss.evaluated))
    .and_then(|()| writeln!(file, "  \"rss_slope_kib_per_min\": {:.3},", rss.slope_kib_per_min))
    .and_then(|()| writeln!(file, "  \"rss_quarter_floor_rise_kib\": {},", rss.quarter_floor_rise_kib))
    .and_then(|()| writeln!(file, "  \"rss_end_to_end_rise_kib\": {},", rss.end_to_end_rise_kib))
    .and_then(|()| writeln!(file, "  \"rss_leak_detected\": {},", rss.leak_detected))
    .and_then(|()| writeln!(file, "  \"minute_min_rss_kib\": [{}],", minute_mins.join(", ")))
    .and_then(|()| writeln!(file, "  \"samples_count\": {},", samples.len()))
    .and_then(|()| {
      writeln!(
        file,
        "  \"final_pool\": {{\"dialing\": {}, \"busy\": {}, \"idle\": {}, \"shared\": {}, \"draining\": {}, \"waiting\": {}}},",
        final_pool.dialing(),
        final_pool.busy(),
        final_pool.idle(),
        final_pool.shared(),
        final_pool.draining(),
        final_pool.waiting()
      )
    })
    .and_then(|()| {
      writeln!(
        file,
        "  \"counters\": {{\"h1_ok\": {}, \"h2_ok\": {}, \"ws_ok\": {}, \"upgrade_h1_ok\": {}, \"upgrade_h2_ok\": {}, \"client_drop\": {}, \"server_abort\": {}, \"restart_err\": {}, \"unexpected_err\": {}, \"hash_mismatch\": {}, \"hung_ops\": {}, \"server_restarts\": {}, \"server_drain_leftovers\": {}, \"bytes_up\": {}, \"bytes_down\": {}}},",
        final_counters.h1_ok,
        final_counters.h2_ok,
        final_counters.ws_ok,
        final_counters.upgrade_h1_ok,
        final_counters.upgrade_h2_ok,
        final_counters.client_drop,
        final_counters.server_abort,
        final_counters.restart_err,
        final_counters.unexpected_err,
        final_counters.hash_mismatch,
        final_counters.hung_ops,
        final_counters.server_restarts,
        final_counters.server_drain_leftovers,
        final_counters.bytes_up,
        final_counters.bytes_down
      )
    })
    .and_then(|()| writeln!(file, "  \"passed\": {},", failures.is_empty()))
    .and_then(|()| writeln!(file, "  \"failures\": [{}]", fail_items.join(", ")))
    .and_then(|()| writeln!(file, "}}"))
    .map_err(|e| format!("write report json: {e}"))
}

async fn run_soak<R: SoakRuntime>(cfg: Config) -> Result<(), String> {
  prime_runtime_reactor::<R>().await?;

  let baseline_fds = count_open_fds().unwrap_or(0);
  let baseline_rss_kib = read_rss_kib().unwrap_or(0);
  println!(
    "soak: start runtime={} duration={}s seed={} workers={} restart={}s sample={}s warmup={}m baseline_fds={} baseline_rss_kib={}",
    R::NAME,
    cfg.duration_secs,
    cfg.seed,
    cfg.workers,
    cfg.restart_secs,
    cfg.sample_secs,
    cfg.warmup_mins,
    baseline_fds,
    baseline_rss_kib
  );

  let (tls_client, tls_server) = build_tls_pair()?;
  let endpoints = Arc::new(ServerEndpoints::new());
  let counters = Arc::new(Counters::default());
  let server_ready = StopSignal::new();
  let server_shutdown = StopSignal::new();

  let sup_task = R::spawn(run_server_supervisor::<R>(
    tls_server,
    Arc::clone(&endpoints),
    Arc::clone(&counters),
    cfg.restart_secs,
    server_ready.clone(),
    server_shutdown.clone(),
  ));
  server_ready.wait().await;
  println!(
    "soak: server bound plain=127.0.0.1:{} tls=127.0.0.1:{}",
    endpoints.plain_port(),
    endpoints.tls_port()
  );

  let client_opts = ClientOptions::new()
    .with_dial(DialOptions::new().with_tls(tls_client.clone()))
    .with_versions(&[Version::H2, Version::Http11])
    .with_h2_prior_knowledge(false)
    .with_pool(
      PoolLimits::default()
        .with_max_connections(64)
        .with_max_connections_per_origin(32)
        .with_max_idle(32)
        .with_max_shared_per_origin(4),
    )
    .with_limits(Limits::client().with_max_body_bytes(Some((MAX_BODY_BYTES + 1024) as u64)))
    .with_timeouts(
      Timeouts::client()
        .with_connect(Some(Duration::from_secs(5)))
        .with_tls(Some(Duration::from_secs(5)))
        .with_request_head(Some(Duration::from_secs(10)))
        .with_response_head(Some(Duration::from_secs(15)))
        .with_body(Some(Duration::from_secs(20)))
        .with_write(Some(Duration::from_secs(20)))
        .with_idle(Some(Duration::from_secs(10)))
        .with_total(Some(Duration::from_secs(35))),
    );
  let client =
    ClientHandle::<R::Net>::new(client_opts).map_err(|e| format!("build client handle: {e}"))?;

  let workers_stop = StopSignal::new();
  let sampler_stop = StopSignal::new();
  let samples: Arc<Mutex<Vec<Sample>>> = Arc::new(Mutex::new(Vec::new()));
  let started_at = Instant::now();

  let sampler_client = client.clone();
  let sampler_counters = Arc::clone(&counters);
  let sampler_samples = Arc::clone(&samples);
  let sampler_stop_clone = sampler_stop.clone();
  let sample_period = Duration::from_secs(cfg.sample_secs);
  let sampler_task = R::spawn(async move {
    loop {
      let elapsed = started_at.elapsed().as_secs();
      let snap = Sample::capture(elapsed, sampler_client.stats(), sampler_counters.snapshot());
      println!("{}", snap.format_line());
      if let Ok(mut guard) = sampler_samples.lock() {
        guard.push(snap);
      }
      if matches!(
        select(
          pin!(R::sleep(sample_period)),
          pin!(sampler_stop_clone.wait()),
        )
        .await,
        futures_util::future::Either::Right(_)
      ) {
        break;
      }
    }
  });

  let mut worker_tasks = Vec::with_capacity(cfg.workers);
  for worker_id in 0..cfg.workers {
    let wctx = WorkerContext::<R> {
      client: client.clone(),
      tls_client: tls_client.clone(),
      endpoints: Arc::clone(&endpoints),
      counters: Arc::clone(&counters),
      stop: workers_stop.clone(),
    };
    worker_tasks.push(R::spawn(run_worker::<R>(worker_id, cfg.seed, wctx)));
  }

  R::sleep(Duration::from_secs(cfg.duration_secs)).await;

  // 1. Stop workers and await all in-flight operations cleanly.
  workers_stop.trigger();
  for (idx, task) in worker_tasks.into_iter().enumerate() {
    match R::timeout(Duration::from_secs(60), task.join()).await {
      Some(Ok(())) => {}
      Some(Err(err)) => {
        counters.hung_ops.fetch_add(1, Ordering::Relaxed);
        eprintln!("soak: worker {idx} join error: {err}");
      }
      None => {
        counters.hung_ops.fetch_add(1, Ordering::Relaxed);
        eprintln!("soak: worker {idx} failed to exit within 60s shutdown budget");
      }
    }
  }

  // 2. Stop the sampler task and take a clean shutdown of the server supervisor.
  sampler_stop.trigger();
  let _ = R::timeout(Duration::from_secs(5), sampler_task.join()).await;

  server_shutdown.trigger();
  match R::timeout(Duration::from_secs(30), sup_task.join()).await {
    Some(Ok(Ok(()))) => {}
    Some(Ok(Err(err))) => return Err(format!("server supervisor error: {err}")),
    Some(Err(err)) => return Err(format!("server supervisor join error: {err}")),
    None => {
      counters.hung_ops.fetch_add(1, Ordering::Relaxed);
      eprintln!("soak: server supervisor failed to shut down within 30s");
    }
  }

  // 3. Wait for all pooled connections to drain back to zero after the server closes.
  let pool_deadline = Instant::now() + Duration::from_secs(20);
  let mut final_pool = client.stats();
  while Instant::now() < pool_deadline {
    final_pool = client.stats();
    let active = final_pool.dialing()
      + final_pool.busy()
      + final_pool.idle()
      + final_pool.shared()
      + final_pool.draining()
      + final_pool.waiting();
    if active == 0 {
      break;
    }
    R::sleep(Duration::from_millis(100)).await;
  }

  // 4. Drop ClientHandle and wait briefly for all remaining descriptors to close back to baseline.
  drop(client);
  let fd_deadline = Instant::now() + Duration::from_secs(5);
  let mut final_fds = count_open_fds().unwrap_or(0);
  while final_fds > baseline_fds && Instant::now() < fd_deadline {
    R::sleep(Duration::from_millis(100)).await;
    final_fds = count_open_fds().unwrap_or(0);
  }
  let final_rss_kib = read_rss_kib().unwrap_or(0);

  let recorded_samples = samples.lock().map(|g| g.clone()).unwrap_or_default();
  let final_counters = counters.snapshot();
  let rss_analysis = analyze_rss(
    &recorded_samples,
    cfg.warmup_mins,
    cfg.max_rss_slope_kib_per_min,
    cfg.max_rss_rise_kib,
  );

  // Evaluate all red conditions.
  let mut failures: Vec<String> = Vec::new();
  if final_counters.hash_mismatch > 0 {
    failures.push(format!(
      "body hash mismatch count = {}",
      final_counters.hash_mismatch
    ));
  }
  if final_counters.hung_ops > 0 {
    failures.push(format!(
      "hung operations exceeding limits = {}",
      final_counters.hung_ops
    ));
  }
  if final_counters.server_drain_leftovers > 0 {
    failures.push(format!(
      "server drain left open connections = {}",
      final_counters.server_drain_leftovers
    ));
  }
  let pool_total = final_pool.dialing()
    + final_pool.busy()
    + final_pool.idle()
    + final_pool.shared()
    + final_pool.draining()
    + final_pool.waiting();
  if pool_total > 0 {
    failures.push(format!(
      "client pool connections not back to 0 when closed: {:?}",
      final_pool
    ));
  }
  if final_fds > baseline_fds {
    failures.push(format!(
      "open FDs did not return to baseline (baseline={baseline_fds}, final={final_fds})"
    ));
  }
  if rss_analysis.leak_detected {
    failures.push(format!(
      "post-warmup minute-floor RSS kept rising: slope={:.1} KiB/min (bar {:.1}), quarter_floor_rise={} KiB (bar {} KiB), end_to_end={} KiB",
      rss_analysis.slope_kib_per_min,
      cfg.max_rss_slope_kib_per_min,
      rss_analysis.quarter_floor_rise_kib,
      cfg.max_rss_rise_kib,
      rss_analysis.end_to_end_rise_kib
    ));
  }
  if final_counters.h1_ok == 0 || final_counters.h2_ok == 0 || final_counters.ws_ok == 0 {
    failures.push(format!(
      "protocol did not complete any successful exchanges: h1_ok={}, h2_ok={}, ws_ok={}",
      final_counters.h1_ok, final_counters.h2_ok, final_counters.ws_ok
    ));
  }

  println!(
    "soak: summary runtime={} fds={}/{} rss_kib=(base:{} final:{} peak:{}) \
     rss_trend=(eval:{} slope:{:.2}KiB/m q_rise:{}KiB e2e:{}KiB leak:{}) \
     pool_final=(d:{} b:{} i:{} s:{} dr:{} w:{}) \
     ok=(h1:{} h2:{} ws:{} up1:{} up2:{}) drop={} srv_abort={} rst_err={} unexp={} hash_err={} hung={} restarts={}",
    R::NAME,
    final_fds,
    baseline_fds,
    baseline_rss_kib,
    final_rss_kib,
    rss_analysis.peak_rss_kib,
    rss_analysis.evaluated,
    rss_analysis.slope_kib_per_min,
    rss_analysis.quarter_floor_rise_kib,
    rss_analysis.end_to_end_rise_kib,
    rss_analysis.leak_detected,
    final_pool.dialing(),
    final_pool.busy(),
    final_pool.idle(),
    final_pool.shared(),
    final_pool.draining(),
    final_pool.waiting(),
    final_counters.h1_ok,
    final_counters.h2_ok,
    final_counters.ws_ok,
    final_counters.upgrade_h1_ok,
    final_counters.upgrade_h2_ok,
    final_counters.client_drop,
    final_counters.server_abort,
    final_counters.restart_err,
    final_counters.unexpected_err,
    final_counters.hash_mismatch,
    final_counters.hung_ops,
    final_counters.server_restarts,
  );
  if !rss_analysis.minute_mins_kib.is_empty() {
    println!(
      "soak: minute_min_rss_kib={:?}",
      rss_analysis.minute_mins_kib
    );
  }

  if let Some(path) = &cfg.report_json {
    write_report_json(
      path,
      &cfg,
      R::NAME,
      baseline_fds,
      final_fds,
      baseline_rss_kib,
      final_rss_kib,
      final_pool,
      final_counters,
      &rss_analysis,
      &recorded_samples,
      &failures,
    )?;
  }

  if failures.is_empty() {
    println!("soak: PASS");
    Ok(())
  } else {
    for f in &failures {
      eprintln!("soak: FAIL: {f}");
    }
    Err(format!("{} soak check(s) failed", failures.len()))
  }
}

fn main() -> ExitCode {
  let args: Vec<String> = env::args().collect();
  let cfg = match parse_cli(&args) {
    Ok(cfg) => cfg,
    Err(err) => {
      eprintln!("soak: {err}");
      return ExitCode::FAILURE;
    }
  };
  let res = match cfg.runtime {
    RuntimeKind::Tokio => TokioRt::block_on(run_soak::<TokioRt>(cfg)),
    RuntimeKind::Smol => SmolRt::block_on(run_soak::<SmolRt>(cfg)),
  };
  match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
      eprintln!("soak: {err}");
      ExitCode::FAILURE
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cli_parses_defaults_and_flags() {
    let base = vec!["soak".to_owned()];
    let cfg = parse_cli(&base).unwrap();
    assert_eq!(cfg.duration_secs, 3600);
    assert_eq!(cfg.seed, 1);
    assert_eq!(cfg.runtime, RuntimeKind::Tokio);
    assert_eq!(cfg.restart_secs, 300);
    assert_eq!(cfg.sample_secs, 10);
    assert_eq!(cfg.warmup_mins, 10);

    let custom = vec![
      "soak".to_owned(),
      "--minutes".to_owned(),
      "5".to_owned(),
      "--seed".to_owned(),
      "99".to_owned(),
      "--smol".to_owned(),
      "--workers".to_owned(),
      "8".to_owned(),
    ];
    let cfg2 = parse_cli(&custom).unwrap();
    assert_eq!(cfg2.duration_secs, 300);
    assert_eq!(cfg2.seed, 99);
    assert_eq!(cfg2.runtime, RuntimeKind::Smol);
    assert_eq!(cfg2.workers, 8);
  }
}
