#![forbid(unsafe_code)]

use futures_util::future::join_all;
use nix::sys::{
  resource::{UsageWho, getrusage},
  time::TimeValLike,
};
use std::{
  env,
  future::Future,
  io::{self, Write},
  sync::{
    Arc, Barrier, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc,
  },
  thread,
  time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
  H1,
  H2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Method {
  Get,
  Post,
}

#[derive(Clone)]
pub struct Config {
  pub url: String,
  pub protocol: Protocol,
  pub method: Method,
  pub concurrency: usize,
  pub workers: usize,
  pub requests: usize,
  pub rate: u64,
  pub ca: Option<String>,
}

impl Config {
  pub fn parse() -> Result<Self, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 8 {
      return Err("usage: client URL h1|h2 GET|POST CONCURRENCY WORKERS REQUESTS RATE CA".into());
    }
    let protocol = match args[1].as_str() {
      "h1" => Protocol::H1,
      "h2" => Protocol::H2,
      _ => return Err("protocol must be h1 or h2".into()),
    };
    let method = match args[2].as_str() {
      "GET" => Method::Get,
      "POST" => Method::Post,
      _ => return Err("method must be GET or POST".into()),
    };
    let parse = |i: usize| {
      args[i]
        .parse::<usize>()
        .map_err(|e| format!("invalid {}: {e}", args[i]))
    };
    let concurrency = parse(3)?;
    let workers = parse(4)?;
    let requests = parse(5)?;
    let rate = args[6]
      .parse::<u64>()
      .map_err(|e| format!("invalid rate: {e}"))?;
    if workers == 0 || concurrency < workers || requests == 0 {
      return Err("require WORKERS > 0, CONCURRENCY >= WORKERS, and REQUESTS > 0".into());
    }
    let ca = (args[7] != "-").then(|| args[7].clone());
    if !(args[0].starts_with("http://") && ca.is_none()
      || args[0].starts_with("https://") && ca.is_some())
    {
      return Err("http requires CA '-' and https requires a CA PEM path".into());
    }
    Ok(Self {
      url: args[0].clone(),
      protocol,
      method,
      concurrency,
      workers,
      requests,
      rate,
      ca,
    })
  }
}

pub fn validate(
  status: u16,
  protocol_ok: bool,
  content_type: Option<&[u8]>,
  body: &[u8],
) -> Result<(), String> {
  if status != 200
    || !protocol_ok
    || content_type != Some(b"application/octet-stream")
    || body.len() != 400
    || body.iter().any(|&byte| byte != b'a')
  {
    return Err(format!(
      "unexpected response: status={status}, protocol_ok={protocol_ok}, content_type={content_type:?}, body_len={}",
      body.len()
    ));
  }
  Ok(())
}

fn first_error(error: &Mutex<Option<String>>, message: String) {
  let mut slot = error.lock().expect("error mutex");
  if slot.is_none() {
    *slot = Some(message);
  }
}

fn cpu() -> Result<(u64, u64), String> {
  let usage = getrusage(UsageWho::RUSAGE_SELF).map_err(|e| e.to_string())?;
  Ok((
    usage.user_time().num_microseconds() as u64 * 1000,
    usage.system_time().num_microseconds() as u64 * 1000,
  ))
}

#[cfg(feature = "count")]
fn allocations() -> Option<usize> {
  let stats = stats_alloc::INSTRUMENTED_SYSTEM.stats();
  Some(stats.allocations + stats.reallocations)
}

#[cfg(not(feature = "count"))]
fn allocations() -> Option<usize> {
  None
}

async fn exchange<F, Fut>(request: &F) -> Result<(), String>
where
  F: Fn() -> Fut,
  Fut: Future<Output = Result<(), String>>,
{
  tokio::time::timeout(Duration::from_secs(30), request())
    .await
    .map_err(|_| "exchange timed out".to_owned())?
}

/// Runs one pool across all worker threads; each worker keeps its executor alive until measurement ends.
pub fn run<F, Fut>(config: Config, request: F) -> Result<(), String>
where
  F: Fn() -> Fut + Send + Sync + 'static,
  Fut: Future<Output = Result<(), String>> + Send + 'static,
{
  let runtimes: Vec<_> = (0..config.workers)
    .map(|_| {
      tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
    })
    .collect::<Result<_, _>>()?;
  let request = Arc::new(request);
  let (prime_tx, prime_rx) = tokio::sync::watch::channel(false);
  let (start_tx, start_rx) = tokio::sync::watch::channel(false);
  let (release_tx, release_rx) = tokio::sync::watch::channel(false);
  let (ready_tx, ready_rx) = mpsc::channel();
  let (finish_tx, finish_rx) = mpsc::channel();
  let started = Arc::new(OnceLock::<Instant>::new());
  let enabled = Arc::new(AtomicBool::new(false));
  let error = Arc::new(Mutex::new(None));
  let next = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let errors = Arc::new(AtomicUsize::new(0));
  let times = Arc::new(
    (0..config.requests)
      .map(|_| AtomicU64::new(u64::MAX))
      .collect::<Vec<_>>(),
  );
  let mut threads = Vec::with_capacity(config.workers);
  let (pace, pacer) = if config.rate == 0 {
    (None, None)
  } else {
    let (tx, rx) = mpsc::channel::<(usize, tokio::sync::oneshot::Sender<()>)>();
    let started = Arc::clone(&started);
    let rate = config.rate;
    let thread = thread::spawn(move || {
      let mut pending = Vec::<(Instant, tokio::sync::oneshot::Sender<()>)>::new();
      loop {
        if pending.is_empty() {
          match rx.recv() {
            Ok((index, notify)) => pending.push((
              *started.get().expect("measurement start")
                + Duration::from_secs_f64(index as f64 / rate as f64),
              notify,
            )),
            Err(_) => break,
          }
          continue;
        }
        let earliest = pending
          .iter()
          .enumerate()
          .min_by_key(|(_, item)| item.0)
          .expect("pending request")
          .0;
        match rx.recv_timeout(
          pending[earliest]
            .0
            .saturating_duration_since(Instant::now()),
        ) {
          Ok((index, notify)) => pending.push((
            *started.get().expect("measurement start")
              + Duration::from_secs_f64(index as f64 / rate as f64),
            notify,
          )),
          Err(mpsc::RecvTimeoutError::Timeout) => {
            let (_, notify) = pending.swap_remove(earliest);
            let _ = notify.send(());
          }
          Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
      }
    });
    (Some(tx), Some(thread))
  };

  for (worker, runtime) in runtimes.into_iter().enumerate() {
    let cfg = config.clone();
    let (request, started, enabled, error, next, completed, errors, times) = (
      Arc::clone(&request),
      Arc::clone(&started),
      Arc::clone(&enabled),
      Arc::clone(&error),
      Arc::clone(&next),
      Arc::clone(&completed),
      Arc::clone(&errors),
      Arc::clone(&times),
    );
    let (prime_tx, mut prime_rx, mut start_rx, mut release_rx, ready_tx, finish_tx) = (
      prime_tx.clone(),
      prime_rx.clone(),
      start_rx.clone(),
      release_rx.clone(),
      ready_tx.clone(),
      finish_tx.clone(),
    );
    let pace = pace.clone();
    threads.push(thread::spawn(move || {
      runtime.block_on(async {
        // Keep every executor running while peers use connections it may be driving.
        if worker == 0 {
          if let Err(e) = exchange(&*request).await {
            first_error(&error, e);
          }
          let _ = prime_tx.send(true);
        } else {
          while !*prime_rx.borrow_and_update() {
            prime_rx.changed().await.expect("prime channel");
          }
        }
        let slots = (cfg.concurrency + cfg.workers - worker - 1) / cfg.workers;
        if error.lock().expect("error mutex").is_none() {
          let work = (0..slots).map(|_| async {
            for _ in 0..5 {
              if let Err(e) = exchange(&*request).await {
                first_error(&error, e);
                break;
              }
            }
          });
          join_all(work).await;
        }
        ready_tx.send(()).expect("ready channel");
        while !*start_rx.borrow_and_update() {
          start_rx.changed().await.expect("start channel");
        }
        if enabled.load(Ordering::Acquire) {
          let _: Instant = *started.get().expect("measurement start");
          let work = (0..slots).map(|_| async {
            loop {
              let index = next.fetch_add(1, Ordering::Relaxed);
              if index >= cfg.requests {
                break;
              }
              if let Some(pace) = &pace {
                let (notify, wait) = tokio::sync::oneshot::channel();
                if pace.send((index, notify)).is_err() || wait.await.is_err() {
                  errors.fetch_add(1, Ordering::Relaxed);
                  first_error(&error, "pacer stopped".into());
                  continue;
                }
              }
              let began = Instant::now();
              match exchange(&*request).await {
                Ok(()) => {
                  times[index].store(
                    began.elapsed().as_nanos().min(u64::MAX as u128 - 1) as u64,
                    Ordering::Relaxed,
                  );
                  completed.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                  errors.fetch_add(1, Ordering::Relaxed);
                  first_error(&error, e);
                }
              }
            }
          });
          join_all(work).await;
        }
        finish_tx.send(()).expect("finish channel");
        while !*release_rx.borrow_and_update() {
          release_rx.changed().await.expect("release channel");
        }
      });
    }));
  }

  for _ in 0..config.workers {
    ready_rx.recv().map_err(|e| e.to_string())?;
  }
  if error.lock().expect("error mutex").is_none() && env::var_os("BENCH_WAIT_FOR_START").is_some() {
    eprintln!("READY {}", std::process::id());
    io::stderr().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    if io::stdin()
      .read_line(&mut line)
      .map_err(|e| e.to_string())?
      == 0
    {
      first_error(&error, "start gate reached EOF".into());
    }
  }
  let cpu_start = cpu()?;
  let alloc_start = allocations();
  let began = Instant::now();
  started
    .set(began)
    .map_err(|_| "measurement start already set")?;
  let startup_error = error.lock().expect("error mutex").clone();
  enabled.store(startup_error.is_none(), Ordering::Release);
  start_tx.send(true).map_err(|e| e.to_string())?;
  for _ in 0..config.workers {
    finish_rx.recv().map_err(|e| e.to_string())?;
  }
  let elapsed_ns = began.elapsed().as_nanos();
  let alloc_end = allocations();
  let cpu_end = cpu()?;
  release_tx.send(true).map_err(|e| e.to_string())?;
  for thread in threads {
    thread.join().map_err(|_| "worker panicked")?;
  }
  drop(pace);
  if let Some(pacer) = pacer {
    pacer.join().map_err(|_| "pacer panicked")?;
  }
  if let Some(message) = startup_error {
    return Err(format!("warmup: {message}"));
  }
  if let Some(message) = error.lock().expect("error mutex").as_ref() {
    eprintln!("exchange: {message}");
  }

  report(
    &times,
    &completed,
    &errors,
    elapsed_ns,
    cpu_start,
    cpu_end,
    alloc_start,
    alloc_end,
  );
  Ok(())
}

fn report(
  times: &[AtomicU64],
  completed: &AtomicUsize,
  errors: &AtomicUsize,
  elapsed_ns: u128,
  cpu_start: (u64, u64),
  cpu_end: (u64, u64),
  alloc_start: Option<usize>,
  alloc_end: Option<usize>,
) {
  let mut samples: Vec<u64> = times
    .iter()
    .map(|v| v.load(Ordering::Relaxed))
    .filter(|&v| v != u64::MAX)
    .collect();
  samples.sort_unstable();
  let percentile = |p: usize| -> f64 {
    if samples.is_empty() {
      0.0
    } else {
      samples[(samples.len() * p).div_ceil(100) - 1] as f64 / 1000.0
    }
  };
  let allocation_text = match (alloc_start, alloc_end) {
    (Some(before), Some(after)) => (after - before).to_string(),
    _ => "null".into(),
  };
  println!(
    "{{\"completed\":{},\"errors\":{},\"elapsed_ns\":{},\"user_ns\":{},\"sys_ns\":{},\"p50_us\":{},\"p99_us\":{},\"allocations\":{}}}",
    completed.load(Ordering::Relaxed),
    errors.load(Ordering::Relaxed),
    elapsed_ns,
    cpu_end.0 - cpu_start.0,
    cpu_end.1 - cpu_start.1,
    percentile(50),
    percentile(99),
    allocation_text
  );
}

/// Blocking exchanges need one operating-system thread per in-flight request.
pub fn run_blocking<F>(config: Config, request: F) -> Result<(), String>
where
  F: Fn() -> Result<(), String> + Send + Sync + 'static,
{
  let slots = config.concurrency;
  let request = Arc::new(request);
  let prime = Arc::new(Barrier::new(slots));
  let ready = Arc::new(Barrier::new(slots + 1));
  let start = Arc::new(Barrier::new(slots + 1));
  let finish = Arc::new(Barrier::new(slots + 1));
  let release = Arc::new(Barrier::new(slots + 1));
  let started = Arc::new(OnceLock::<Instant>::new());
  let enabled = Arc::new(AtomicBool::new(false));
  let error = Arc::new(Mutex::new(None));
  let next = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let errors = Arc::new(AtomicUsize::new(0));
  let times = Arc::new(
    (0..config.requests)
      .map(|_| AtomicU64::new(u64::MAX))
      .collect::<Vec<_>>(),
  );
  let mut threads = Vec::with_capacity(slots);
  for slot in 0..slots {
    let cfg = config.clone();
    let (
      request,
      prime,
      ready,
      start,
      finish,
      release,
      started,
      enabled,
      error,
      next,
      completed,
      errors,
      times,
    ) = (
      Arc::clone(&request),
      Arc::clone(&prime),
      Arc::clone(&ready),
      Arc::clone(&start),
      Arc::clone(&finish),
      Arc::clone(&release),
      Arc::clone(&started),
      Arc::clone(&enabled),
      Arc::clone(&error),
      Arc::clone(&next),
      Arc::clone(&completed),
      Arc::clone(&errors),
      Arc::clone(&times),
    );
    threads.push(thread::spawn(move || {
      if slot == 0 {
        if let Err(e) = request() {
          first_error(&error, e);
        }
      }
      prime.wait();
      if error.lock().expect("error mutex").is_none() {
        for _ in 0..5 {
          if let Err(e) = request() {
            first_error(&error, e);
            break;
          }
        }
      }
      ready.wait();
      start.wait();
      if enabled.load(Ordering::Acquire) {
        let base = *started.get().expect("measurement start");
        loop {
          let index = next.fetch_add(1, Ordering::Relaxed);
          if index >= cfg.requests {
            break;
          }
          if cfg.rate != 0 {
            let deadline = base + Duration::from_secs_f64(index as f64 / cfg.rate as f64);
            thread::sleep(deadline.saturating_duration_since(Instant::now()));
          }
          let began = Instant::now();
          match request() {
            Ok(()) => {
              times[index].store(
                began.elapsed().as_nanos().min(u64::MAX as u128 - 1) as u64,
                Ordering::Relaxed,
              );
              completed.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
              errors.fetch_add(1, Ordering::Relaxed);
              first_error(&error, e);
            }
          }
        }
      }
      finish.wait();
      release.wait();
    }));
  }
  ready.wait();
  if error.lock().expect("error mutex").is_none() && env::var_os("BENCH_WAIT_FOR_START").is_some() {
    eprintln!("READY {}", std::process::id());
    io::stderr().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    if io::stdin()
      .read_line(&mut line)
      .map_err(|e| e.to_string())?
      == 0
    {
      first_error(&error, "start gate reached EOF".into());
    }
  }
  let cpu_start = cpu()?;
  let alloc_start = allocations();
  let began = Instant::now();
  started
    .set(began)
    .map_err(|_| "measurement start already set")?;
  let startup_error = error.lock().expect("error mutex").clone();
  enabled.store(startup_error.is_none(), Ordering::Release);
  start.wait();
  finish.wait();
  let elapsed_ns = began.elapsed().as_nanos();
  let alloc_end = allocations();
  let cpu_end = cpu()?;
  release.wait();
  for thread in threads {
    thread.join().map_err(|_| "worker panicked")?;
  }
  if let Some(message) = startup_error {
    return Err(format!("warmup: {message}"));
  }
  if let Some(message) = error.lock().expect("error mutex").as_ref() {
    eprintln!("exchange: {message}");
  }
  report(
    &times,
    &completed,
    &errors,
    elapsed_ns,
    cpu_start,
    cpu_end,
    alloc_start,
    alloc_end,
  );
  Ok(())
}
