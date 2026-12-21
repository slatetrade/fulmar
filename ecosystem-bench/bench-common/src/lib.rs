//! Shared timing, allocation counting, host metadata, and JSON output for
//! `fulmar` cross-machine HTTP ecosystem benchmarks.

pub mod fixtures;
pub mod sha256;

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Raw per-binary JSON schema version (v6: embedded build profile, lockfile/manifest/source/exe SHA-256, git_dirty, httparse_backend, and effective memspan tier).
const SCHEMA_VERSION: u32 = 6;
/// Target wall-clock duration per calibrated timing batch (>= 50 ms).
const TARGET_BATCH: Duration = Duration::from_millis(55);
/// Minimum acceptable duration for a calibrated timing round.
const MIN_VALID_BATCH: Duration = Duration::from_millis(20);
/// Minimum elapsed time during initial doubling probe before confirmation.
const CALIBRATE_PROBE_MIN: Duration = Duration::from_millis(2);
/// Maximum iterations per batch to avoid overflow on trivial operations.
const MAX_ITERS: u64 = 100_000_000;
/// Default number of interleaved measurement rounds.
const DEFAULT_ROUNDS: usize = 7;
/// Maximum allowed rounds per CLI invocation to bound memory and runtime.
const MAX_ROUNDS: usize = 10_000;
/// Default number of measured operations for allocation counting.
const DEFAULT_ALLOC_OPS: usize = 100;

/// Global allocator wrapper counting allocations, total allocated bytes, and
/// peak live bytes while armed.
///
/// Installed ONLY by `*_alloc` binaries so timing binaries run directly on
/// `std::alloc::System` with zero instrumentation overhead.
pub struct CountingAlloc;

static ARMED: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_grow(bytes: usize, count_alloc: bool) {
  if !ARMED.load(Ordering::Relaxed) {
    return;
  }
  if count_alloc {
    ALLOCS.fetch_add(1, Ordering::Relaxed);
  }
  BYTES.fetch_add(bytes, Ordering::Relaxed);
  let now = LIVE.fetch_add(bytes, Ordering::Relaxed) + bytes;
  let mut peak = PEAK.load(Ordering::Relaxed);
  while now > peak {
    match PEAK.compare_exchange_weak(peak, now, Ordering::Relaxed, Ordering::Relaxed) {
      Ok(_) => break,
      Err(observed) => peak = observed,
    }
  }
}

#[inline]
fn record_shrink(bytes: usize) {
  if !ARMED.load(Ordering::Relaxed) {
    return;
  }
  let mut cur = LIVE.load(Ordering::Relaxed);
  loop {
    let next = cur.saturating_sub(bytes);
    match LIVE.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
      Ok(_) => break,
      Err(observed) => cur = observed,
    }
  }
}

// SAFETY: Every method forwards directly to `std::alloc::System` with the
// caller's layout and pointer invariants unchanged; bookkeeping touches only
// lock-free static atomics and never allocates or re-enters the allocator.
unsafe impl GlobalAlloc for CountingAlloc {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    // SAFETY: Caller upholds `GlobalAlloc::alloc` for `layout`.
    let ptr = unsafe { System.alloc(layout) };
    if !ptr.is_null() {
      record_grow(layout.size(), true);
    }
    ptr
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` for `layout`.
    let ptr = unsafe { System.alloc_zeroed(layout) };
    if !ptr.is_null() {
      record_grow(layout.size(), true);
    }
    ptr
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    // SAFETY: Caller upholds `GlobalAlloc::realloc` for `ptr`, `layout`, and `new_size`.
    let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
    if !new_ptr.is_null() && ARMED.load(Ordering::Relaxed) {
      ALLOCS.fetch_add(1, Ordering::Relaxed);
      BYTES.fetch_add(new_size, Ordering::Relaxed);
      if new_size >= layout.size() {
        let delta = new_size - layout.size();
        let now = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
        let mut peak = PEAK.load(Ordering::Relaxed);
        while now > peak {
          match PEAK.compare_exchange_weak(peak, now, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => peak = observed,
          }
        }
      } else {
        record_shrink(layout.size() - new_size);
      }
    }
    new_ptr
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    record_shrink(layout.size());
    // SAFETY: Caller upholds `GlobalAlloc::dealloc` for `ptr` and `layout`.
    unsafe { System.dealloc(ptr, layout) }
  }
}

/// Measured allocation totals for a single benchmark row.
#[derive(Clone, Copy, Debug)]
pub struct AllocStats {
  pub ops: usize,
  pub allocs_per_op: f64,
  pub bytes_per_op: f64,
  pub peak_bytes: usize,
}

/// Measures allocations across `ops` calls after 1 un-armed warm-up call.
pub fn measure_allocs(ops: usize, f: &mut dyn FnMut() -> u64) -> AllocStats {
  ARMED.store(false, Ordering::SeqCst);
  black_box(f());

  ALLOCS.store(0, Ordering::SeqCst);
  BYTES.store(0, Ordering::SeqCst);
  LIVE.store(0, Ordering::SeqCst);
  PEAK.store(0, Ordering::SeqCst);
  ARMED.store(true, Ordering::SeqCst);

  for _ in 0..ops {
    black_box(f());
  }

  ARMED.store(false, Ordering::SeqCst);
  let allocs = ALLOCS.load(Ordering::SeqCst);
  let bytes = BYTES.load(Ordering::SeqCst);
  let peak_bytes = PEAK.load(Ordering::SeqCst);
  let denom = ops.max(1) as f64;
  AllocStats {
    ops,
    allocs_per_op: allocs as f64 / denom,
    bytes_per_op: bytes as f64 / denom,
    peak_bytes,
  }
}

/// Metadata identifying one benchmark case within a suite and workload.
#[derive(Clone, Debug)]
pub struct CaseMeta {
  pub suite_id: &'static str,
  pub workload_id: &'static str,
  pub workload_label: &'static str,
  pub operation_group: &'static str,
  pub contender_id: &'static str,
  pub input_bytes: usize,
  pub implementation: &'static str,
  pub is_fulmar: bool,
  pub fulmar_variant: &'static str,
  pub is_reference_floor: bool,
  pub scope_note: &'static str,
}

/// One executable benchmark case with its correctness check and hot closure.
pub struct BenchCase {
  pub meta: CaseMeta,
  pub check: Box<dyn FnMut() -> Result<(), String>>,
  pub run: Box<dyn FnMut() -> u64>,
}

/// Compile-time build profile, target, manifest/lockfile/source/exe digests,
/// dependency backend probes, and runtime `memspan` tier provenance embedded
/// directly into each benchmark binary.
#[derive(Clone, Debug)]
pub struct BuildProvenance {
  pub profile: &'static str,
  pub opt_level: &'static str,
  pub debug_assertions: bool,
  pub target: &'static str,
  pub target_features: &'static str,
  pub lockfile_sha256: &'static str,
  pub manifest_sha256: &'static str,
  pub source_sha256: &'static str,
  pub git_dirty: bool,
  pub crate_features: &'static str,
  pub memspan_tier: &'static str,
  pub httparse_backend: &'static str,
  pub exe_sha256: String,
}

/// Computes the SHA-256 digest of the currently executing binary image before
/// allocation instrumentation is armed.
pub fn current_exe_sha256() -> String {
  let Ok(path) = std::env::current_exe() else {
    return String::new();
  };
  std::fs::read(&path)
    .map(|bytes| sha256::sha256_hex(&bytes))
    .unwrap_or_default()
}

/// Detects at compile time whether `httparse` was compiled with its `std`
/// feature enabled (`httparse::Error: std::error::Error` is `std`-gated)
/// via zero-unsafe autoref specialization.
#[macro_export]
macro_rules! probe_httparse_backend {
  ($err_ty:ty) => {{
    struct Probe<T>(::core::marker::PhantomData<T>);
    #[allow(
      dead_code,
      reason = "autoref specialization selects only one trait branch per feature configuration"
    )]
    trait HasStdError {
      fn has_std(&self) -> bool {
        true
      }
    }
    impl<T: ::std::error::Error> HasStdError for &Probe<T> {}
    #[allow(
      dead_code,
      reason = "autoref specialization selects only one trait branch per feature configuration"
    )]
    trait NoStdError {
      fn has_std(&self) -> bool {
        false
      }
    }
    impl<T> NoStdError for Probe<T> {}
    let probe = Probe::<$err_ty>(::core::marker::PhantomData);
    if (&&probe).has_std() { "std" } else { "no_std" }
  }};
}

/// Captures compile-time build provenance from the invoking binary crate's own
/// `build.rs` environment variables and `cfg!(debug_assertions)`.
#[macro_export]
macro_rules! crate_build_provenance {
  ($memspan_tier:expr, $httparse_backend:expr) => {
    $crate::BuildProvenance {
      profile: env!("BENCH_BUILD_PROFILE"),
      opt_level: env!("BENCH_BUILD_OPT_LEVEL"),
      debug_assertions: cfg!(debug_assertions),
      target: env!("BENCH_BUILD_TARGET"),
      target_features: env!("BENCH_BUILD_TARGET_FEATURES"),
      lockfile_sha256: env!("BENCH_BUILD_LOCKFILE_SHA256"),
      manifest_sha256: env!("BENCH_BUILD_MANIFEST_SHA256"),
      source_sha256: env!("BENCH_BUILD_SOURCE_SHA256"),
      git_dirty: env!("BENCH_BUILD_GIT_DIRTY") == "true",
      crate_features: env!("BENCH_BUILD_CRATE_FEATURES"),
      memspan_tier: $memspan_tier,
      httparse_backend: $httparse_backend,
      exe_sha256: $crate::current_exe_sha256(),
    }
  };
}

/// Host platform, CPU model, and runtime ISA capability metadata.
#[derive(Clone, Debug)]
pub struct HostInfo {
  pub os: String,
  pub arch: String,
  pub cpu_model: String,
  pub cpu_family: String,
  pub cpu_model_id: String,
  pub hypervisor: String,
  pub best_isa: String,
  pub isa_features: String,
  pub rustc_version: String,
  pub git_sha: String,
  pub runner_slot: String,
}

fn run_cmd_stdout(cmd: &str, args: &[&str]) -> Option<String> {
  let out = Command::new(cmd).args(args).output().ok()?;
  if !out.status.success() {
    return None;
  }
  Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn lscpu_field(text: &str, prefix: &str) -> Option<String> {
  for line in text.lines() {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix(prefix) {
      let val = rest.trim();
      if !val.is_empty() {
        return Some(val.to_string());
      }
    }
  }
  None
}

fn detect_isa() -> (String, String) {
  #[cfg(target_arch = "x86_64")]
  {
    // Exact 18 x86-64-v3 features (memspan AVX2 dispatch set) plus the 16
    // additional Ice Lake features (34 total: memspan AVX-512 dispatch set).
    let v3_checks: &[(&str, bool)] = &[
      ("avx", std::is_x86_feature_detected!("avx")),
      ("avx2", std::is_x86_feature_detected!("avx2")),
      ("bmi1", std::is_x86_feature_detected!("bmi1")),
      ("bmi2", std::is_x86_feature_detected!("bmi2")),
      ("cmpxchg16b", std::is_x86_feature_detected!("cmpxchg16b")),
      ("f16c", std::is_x86_feature_detected!("f16c")),
      ("fma", std::is_x86_feature_detected!("fma")),
      ("fxsr", std::is_x86_feature_detected!("fxsr")),
      ("lzcnt", std::is_x86_feature_detected!("lzcnt")),
      ("movbe", std::is_x86_feature_detected!("movbe")),
      ("popcnt", std::is_x86_feature_detected!("popcnt")),
      ("sse", std::is_x86_feature_detected!("sse")),
      ("sse2", std::is_x86_feature_detected!("sse2")),
      ("sse3", std::is_x86_feature_detected!("sse3")),
      ("sse4.1", std::is_x86_feature_detected!("sse4.1")),
      ("sse4.2", std::is_x86_feature_detected!("sse4.2")),
      ("ssse3", std::is_x86_feature_detected!("ssse3")),
      ("xsave", std::is_x86_feature_detected!("xsave")),
    ];
    let icl_extra_checks: &[(&str, bool)] = &[
      ("aes", std::is_x86_feature_detected!("aes")),
      (
        "avx512bitalg",
        std::is_x86_feature_detected!("avx512bitalg"),
      ),
      ("avx512bw", std::is_x86_feature_detected!("avx512bw")),
      ("avx512cd", std::is_x86_feature_detected!("avx512cd")),
      ("avx512dq", std::is_x86_feature_detected!("avx512dq")),
      ("avx512f", std::is_x86_feature_detected!("avx512f")),
      ("avx512ifma", std::is_x86_feature_detected!("avx512ifma")),
      ("avx512vbmi", std::is_x86_feature_detected!("avx512vbmi")),
      ("avx512vbmi2", std::is_x86_feature_detected!("avx512vbmi2")),
      ("avx512vl", std::is_x86_feature_detected!("avx512vl")),
      ("avx512vnni", std::is_x86_feature_detected!("avx512vnni")),
      (
        "avx512vpopcntdq",
        std::is_x86_feature_detected!("avx512vpopcntdq"),
      ),
      ("gfni", std::is_x86_feature_detected!("gfni")),
      ("pclmulqdq", std::is_x86_feature_detected!("pclmulqdq")),
      ("vaes", std::is_x86_feature_detected!("vaes")),
      ("vpclmulqdq", std::is_x86_feature_detected!("vpclmulqdq")),
    ];
    let mut feats: Vec<&'static str> = Vec::with_capacity(v3_checks.len() + icl_extra_checks.len());
    for &(name, ok) in v3_checks.iter().chain(icl_extra_checks.iter()) {
      if ok {
        feats.push(name);
      }
    }
    let has_v3 = v3_checks.iter().all(|&(_, ok)| ok);
    let has_avx512_icl = has_v3 && icl_extra_checks.iter().all(|&(_, ok)| ok);
    let best = if has_avx512_icl {
      "avx512"
    } else if has_v3 {
      "avx2"
    } else if std::is_x86_feature_detected!("sse2") {
      "sse2"
    } else {
      "scalar"
    };
    (best.to_string(), feats.join(","))
  }

  #[cfg(target_arch = "aarch64")]
  {
    let mut feats: Vec<&'static str> = Vec::new();
    let best = if cfg!(all(target_feature = "neon", target_endian = "little")) {
      feats.push("neon");
      "neon"
    } else {
      "scalar"
    };
    if std::arch::is_aarch64_feature_detected!("crc") {
      feats.push("crc");
    }
    if std::arch::is_aarch64_feature_detected!("aes") {
      feats.push("aes");
    }
    if std::arch::is_aarch64_feature_detected!("pmull") {
      feats.push("pmull");
    }
    if std::arch::is_aarch64_feature_detected!("sha2") {
      feats.push("sha2");
    }
    if std::arch::is_aarch64_feature_detected!("dotprod") {
      feats.push("dotprod");
    }
    (best.to_string(), feats.join(","))
  }

  #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
  {
    ("scalar".to_string(), String::new())
  }
}

pub fn gather_host_info(
  best_override: Option<String>,
  slot_override: Option<String>,
  git_sha_override: Option<String>,
  rustc_override: Option<String>,
) -> Result<HostInfo, String> {
  #[cfg(target_os = "linux")]
  let (cpu_model, cpu_family, cpu_model_id, hypervisor) = {
    let mut cpu = String::from("unknown");
    let mut family = String::from(std::env::consts::ARCH);
    let mut model = String::from("unknown");
    let mut hypervisor = String::from("none");
    if let Some(out) = run_cmd_stdout("lscpu", &[]) {
      if let Some(v) = lscpu_field(&out, "Model name:") {
        cpu = v;
      }
      if let Some(v) = lscpu_field(&out, "CPU family:") {
        family = v;
      } else if let Some(v) = lscpu_field(&out, "Vendor ID:") {
        family = v;
      }
      if let Some(v) = lscpu_field(&out, "Model:") {
        model = v;
      } else if let Some(v) = lscpu_field(&out, "Stepping:") {
        model = v;
      }
      if let Some(v) = lscpu_field(&out, "Hypervisor vendor:") {
        hypervisor = v;
      }
    }
    (cpu, family, model, hypervisor)
  };

  #[cfg(target_os = "macos")]
  let (cpu_model, cpu_family, cpu_model_id, hypervisor) = {
    let mut cpu = String::from("unknown");
    let mut model = String::from("unknown");
    if let Some(out) = run_cmd_stdout("sysctl", &["-n", "machdep.cpu.brand_string"]) {
      let val = out.trim();
      if !val.is_empty() {
        cpu = val.to_string();
      }
    }
    if let Some(out) = run_cmd_stdout("sysctl", &["-n", "hw.model"]) {
      let val = out.trim();
      if !val.is_empty() {
        model = val.to_string();
        if cpu == "unknown" {
          cpu = val.to_string();
        }
      }
    }
    (
      cpu,
      String::from(std::env::consts::ARCH),
      model,
      String::from("Apple"),
    )
  };

  #[cfg(not(any(target_os = "linux", target_os = "macos")))]
  let (cpu_model, cpu_family, cpu_model_id, hypervisor) = (
    String::from("unknown"),
    String::from(std::env::consts::ARCH),
    String::from("unknown"),
    String::from("none"),
  );

  let (detected_best, isa_features) = detect_isa();
  let best_isa = match best_override {
    Some(overridden) => {
      let trimmed = overridden.trim();
      if trimmed != detected_best {
        return Err(format!(
          "--best-isa `{overridden}` disagrees with detected host ISA `{detected_best}` (features: `{isa_features}`)"
        ));
      }
      detected_best
    }
    None => detected_best,
  };

  let compiled_rustc = option_env!("BENCH_BUILD_RUSTC")
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let rustc_version = match (rustc_override, compiled_rustc) {
    (Some(ov), Some(cr)) => {
      if ov.trim() != cr {
        return Err(format!(
          "--rustc `{ov}` disagrees with build-time compiler `{cr}`"
        ));
      }
      cr.to_string()
    }
    (None, Some(cr)) => cr.to_string(),
    (Some(ov), None) => {
      return Err(format!(
        "--rustc `{ov}` cannot override missing compile-time compiler identity"
      ));
    }
    (None, None) => String::from("unverified-build"),
  };

  let compiled_sha = option_env!("BENCH_BUILD_GIT_SHA")
    .map(str::trim)
    .filter(|s| s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
  let git_sha = match (git_sha_override, compiled_sha) {
    (Some(ov), Some(cs)) => {
      let trimmed = ov.trim();
      let valid_hex = (7..=40).contains(&trimmed.len())
        && trimmed
          .bytes()
          .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
      if !valid_hex || !cs.starts_with(trimmed) {
        return Err(format!(
          "--git-sha `{ov}` disagrees with build-time Git revision `{cs}`"
        ));
      }
      trimmed.to_string()
    }
    (None, Some(cs)) => cs[..12].to_string(),
    (Some(ov), None) => {
      return Err(format!(
        "--git-sha `{ov}` cannot override missing compile-time Git revision"
      ));
    }
    (None, None) => String::from("unverified-build"),
  };
  let runner_slot =
    slot_override.unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));

  Ok(HostInfo {
    os: std::env::consts::OS.to_string(),
    arch: std::env::consts::ARCH.to_string(),
    cpu_model,
    cpu_family,
    cpu_model_id,
    hypervisor,
    best_isa,
    isa_features,
    rustc_version,
    git_sha,
    runner_slot,
  })
}

fn json_escape(s: &str) -> String {
  let mut out = String::with_capacity(s.len() + 2);
  out.push('"');
  for ch in s.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if c.is_control() => {
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
  out.push('"');
  out
}

fn verify_memspan_tier(
  binary: &str,
  host: &HostInfo,
  build: &BuildProvenance,
) -> Result<(), String> {
  if build.memspan_tier != "none" && build.memspan_tier != host.best_isa {
    return Err(format!(
      "[{binary}] effective memspan tier `{}` disagrees with detected host ISA `{}` (features: `{}`)",
      build.memspan_tier, host.best_isa, host.isa_features
    ));
  }
  if binary == "bench-h1" && build.httparse_backend != "std" {
    return Err(format!(
      "[{binary}] expected httparse `std` backend, got `{}`",
      build.httparse_backend
    ));
  }
  if binary == "bench-httparse-scalar" && build.httparse_backend != "no_std" {
    return Err(format!(
      "[{binary}] expected httparse `no_std` scalar backend, got `{}` (recompiled with --features httparse/std?)",
      build.httparse_backend
    ));
  }
  Ok(())
}

fn write_host_and_versions(
  out: &mut String,
  binary: &str,
  mode: &str,
  host: &HostInfo,
  build: &BuildProvenance,
  versions: &BTreeMap<&'static str, &'static str>,
) {
  let _ = writeln!(out, "{{");
  let _ = writeln!(out, "  \"schema_version\": {SCHEMA_VERSION},");
  let _ = writeln!(out, "  \"binary\": {},", json_escape(binary));
  let _ = writeln!(out, "  \"mode\": {},", json_escape(mode));
  let _ = writeln!(out, "  \"host\": {{");
  let _ = writeln!(out, "    \"os\": {},", json_escape(&host.os));
  let _ = writeln!(out, "    \"arch\": {},", json_escape(&host.arch));
  let _ = writeln!(out, "    \"cpu_model\": {},", json_escape(&host.cpu_model));
  let _ = writeln!(
    out,
    "    \"cpu_family\": {},",
    json_escape(&host.cpu_family)
  );
  let _ = writeln!(
    out,
    "    \"cpu_model_id\": {},",
    json_escape(&host.cpu_model_id)
  );
  let _ = writeln!(
    out,
    "    \"hypervisor\": {},",
    json_escape(&host.hypervisor)
  );
  let _ = writeln!(out, "    \"best_isa\": {},", json_escape(&host.best_isa));
  let _ = writeln!(
    out,
    "    \"isa_features\": {},",
    json_escape(&host.isa_features)
  );
  let _ = writeln!(
    out,
    "    \"rustc_version\": {},",
    json_escape(&host.rustc_version)
  );
  let _ = writeln!(out, "    \"git_sha\": {},", json_escape(&host.git_sha));
  let _ = writeln!(
    out,
    "    \"runner_slot\": {}",
    json_escape(&host.runner_slot)
  );
  let _ = writeln!(out, "  }},");
  let _ = writeln!(out, "  \"build\": {{");
  let _ = writeln!(out, "    \"profile\": {},", json_escape(build.profile));
  let _ = writeln!(out, "    \"opt_level\": {},", json_escape(build.opt_level));
  let _ = writeln!(out, "    \"debug_assertions\": {},", build.debug_assertions);
  let _ = writeln!(out, "    \"target\": {},", json_escape(build.target));
  let _ = writeln!(
    out,
    "    \"target_features\": {},",
    json_escape(build.target_features)
  );
  let _ = writeln!(
    out,
    "    \"lockfile_sha256\": {},",
    json_escape(build.lockfile_sha256)
  );
  let _ = writeln!(
    out,
    "    \"manifest_sha256\": {},",
    json_escape(build.manifest_sha256)
  );
  let _ = writeln!(
    out,
    "    \"source_sha256\": {},",
    json_escape(build.source_sha256)
  );
  let _ = writeln!(out, "    \"git_dirty\": {},", build.git_dirty);
  let _ = writeln!(
    out,
    "    \"crate_features\": {},",
    json_escape(build.crate_features)
  );
  let _ = writeln!(
    out,
    "    \"memspan_tier\": {},",
    json_escape(build.memspan_tier)
  );
  let _ = writeln!(
    out,
    "    \"httparse_backend\": {},",
    json_escape(build.httparse_backend)
  );
  let _ = writeln!(
    out,
    "    \"exe_sha256\": {}",
    json_escape(&build.exe_sha256)
  );
  let _ = writeln!(out, "  }},");
  let _ = writeln!(out, "  \"crate_versions\": {{");
  for (idx, (k, v)) in versions.iter().enumerate() {
    let comma = if idx + 1 < versions.len() { "," } else { "" };
    let _ = writeln!(out, "    {}: {}{}", json_escape(k), json_escape(v), comma);
  }
  let _ = writeln!(out, "  }},");
}

fn run_timed_iters(f: &mut dyn FnMut() -> u64, iters: u64) -> Duration {
  let start = Instant::now();
  for _ in 0..iters {
    black_box(f());
  }
  let elapsed = start.elapsed();
  black_box(&elapsed);
  elapsed
}

fn calibrate_iters(f: &mut dyn FnMut() -> u64) -> u64 {
  black_box(f());
  let mut batch: u64 = 1;
  loop {
    let elapsed = run_timed_iters(f, batch);
    if elapsed >= CALIBRATE_PROBE_MIN || batch >= MAX_ITERS {
      break;
    }
    batch = batch.saturating_mul(4).min(MAX_ITERS);
  }

  // Confirm with 3 batches and take the minimum elapsed time so a single
  // upward scheduling pause cannot collapse the estimated iteration count.
  let mut min_elapsed = run_timed_iters(f, batch);
  for _ in 0..2 {
    let sample = run_timed_iters(f, batch);
    if sample < min_elapsed {
      min_elapsed = sample;
    }
  }

  let target_ns = TARGET_BATCH.as_nanos() as f64;
  let est_ns = min_elapsed.as_nanos().max(1) as f64;
  let mut iters = ((batch as f64) * (target_ns / est_ns)).ceil() as u64;
  iters = iters.clamp(1, MAX_ITERS);

  // Verify the scaled batch reaches at least half of TARGET_BATCH; rescale
  // upward if a warmup or frequency ramp made the initial probe too slow.
  let half_target = TARGET_BATCH / 2;
  for _ in 0..2 {
    let observed = run_timed_iters(f, iters);
    if observed >= half_target || iters >= MAX_ITERS {
      break;
    }
    let obs_ns = observed.as_nanos().max(1) as f64;
    let grown = ((iters as f64) * (target_ns / obs_ns)).ceil() as u64;
    iters = grown.max(iters.saturating_add(1)).min(MAX_ITERS);
  }
  iters
}

fn time_batch(f: &mut dyn FnMut() -> u64, iters: u64) -> (f64, Duration) {
  let elapsed = run_timed_iters(f, iters);
  let per_iter_ns = elapsed.as_nanos().max(1) as f64 / iters as f64;
  (per_iter_ns, elapsed)
}

fn compute_stats(samples: &[f64]) -> (f64, f64, f64, f64, f64) {
  let mut sorted = samples.to_vec();
  sorted.sort_by(|a, b| a.total_cmp(b));
  let n = sorted.len();
  let median = if n % 2 == 1 {
    sorted[n / 2]
  } else {
    0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
  };
  let min = sorted[0];
  let max = sorted[n - 1];
  let mean = sorted.iter().sum::<f64>() / n as f64;
  let variance = sorted
    .iter()
    .map(|&x| {
      let d = x - mean;
      d * d
    })
    .sum::<f64>()
    / n as f64;
  let cv_pct = if mean > 0.0 {
    (variance.sqrt() / mean) * 100.0
  } else {
    0.0
  };
  (median, min, max, mean, cv_pct)
}

enum CliMode {
  List,
  Check,
  Run { json_path: String },
}

struct CliArgs {
  mode: CliMode,
  rounds: usize,
  round_seed: usize,
  ops: usize,
  suites: Option<Vec<String>>,
  best_isa: Option<String>,
  slot: Option<String>,
  git_sha: Option<String>,
  rustc: Option<String>,
}

fn parse_cli(is_alloc: bool) -> Result<CliArgs, String> {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let mut list = false;
  let mut check = false;
  let mut json: Option<String> = None;
  let mut rounds = DEFAULT_ROUNDS;
  let mut round_seed = 0usize;
  let mut ops = DEFAULT_ALLOC_OPS;
  let mut suites: Option<Vec<String>> = None;
  let mut best_isa: Option<String> = None;
  let mut slot: Option<String> = None;
  let mut git_sha: Option<String> = None;
  let mut rustc: Option<String> = None;

  let mut i = 0;
  while i < args.len() {
    match args[i].as_str() {
      "--list" => list = true,
      "--check" => check = true,
      "--rounds" => {
        i += 1;
        let v = args.get(i).ok_or("--rounds requires a value")?;
        rounds = v
          .parse()
          .map_err(|e| format!("invalid --rounds `{v}`: {e}"))?;
        if rounds == 0 || rounds > MAX_ROUNDS {
          return Err(format!(
            "--rounds must be in 1..={MAX_ROUNDS}, got {rounds}"
          ));
        }
      }
      "--round-seed" => {
        i += 1;
        let v = args.get(i).ok_or("--round-seed requires a value")?;
        round_seed = v
          .parse()
          .map_err(|e| format!("invalid --round-seed `{v}`: {e}"))?;
      }
      "--ops" => {
        i += 1;
        let v = args.get(i).ok_or("--ops requires a value")?;
        ops = v.parse().map_err(|e| format!("invalid --ops `{v}`: {e}"))?;
        if ops == 0 {
          return Err(String::from("--ops must be >= 1"));
        }
      }
      "--suites" => {
        i += 1;
        let v = args.get(i).ok_or("--suites requires a value")?;
        let parsed: Vec<String> = v
          .split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(String::from)
          .collect();
        if !parsed.is_empty() {
          suites = Some(parsed);
        }
      }
      "--json" => {
        i += 1;
        let v = args.get(i).ok_or("--json requires a value")?;
        if v.trim().is_empty() {
          return Err(String::from("--json must not be empty"));
        }
        json = Some(v.clone());
      }
      "--best-isa" => {
        i += 1;
        let v = args.get(i).ok_or("--best-isa requires a value")?;
        if v.trim().is_empty() {
          return Err(String::from("--best-isa must not be empty"));
        }
        best_isa = Some(v.clone());
      }
      "--slot" => {
        i += 1;
        let v = args.get(i).ok_or("--slot requires a value")?;
        if v.trim().is_empty() {
          return Err(String::from("--slot must not be empty"));
        }
        slot = Some(v.clone());
      }
      "--git-sha" => {
        i += 1;
        let v = args.get(i).ok_or("--git-sha requires a value")?;
        if v.trim().is_empty() {
          return Err(String::from("--git-sha must not be empty"));
        }
        git_sha = Some(v.clone());
      }
      "--rustc" => {
        i += 1;
        let v = args.get(i).ok_or("--rustc requires a value")?;
        if v.trim().is_empty() {
          return Err(String::from("--rustc must not be empty"));
        }
        rustc = Some(v.clone());
      }
      other => return Err(format!("unknown argument `{other}`")),
    }
    i += 1;
  }

  round_seed
    .checked_add(rounds)
    .ok_or_else(|| String::from("--round-seed + --rounds overflows usize"))?;

  let mode = if list {
    CliMode::List
  } else if check {
    CliMode::Check
  } else if let Some(json_path) = json {
    CliMode::Run { json_path }
  } else if is_alloc {
    return Err(String::from(
      "usage: <bin> --list | --check | --json <path> [--ops N] [--suites s1,s2] [--slot S]",
    ));
  } else {
    return Err(String::from(
      "usage: <bin> --list | --check | --rounds <N> --json <path> [--suites s1,s2] [--slot S]",
    ));
  };

  Ok(CliArgs {
    mode,
    rounds,
    round_seed,
    ops,
    suites,
    best_isa,
    slot,
    git_sha,
    rustc,
  })
}

fn normalize_suites_filter(
  filter: &Option<Vec<String>>,
) -> Result<(String, Option<Vec<String>>), String> {
  let Some(items) = filter else {
    return Ok((String::from("all"), None));
  };
  let mut set = BTreeSet::new();
  for item in items {
    let norm = item.trim().to_ascii_lowercase();
    if norm.is_empty() {
      continue;
    }
    set.insert(norm);
  }
  if set.is_empty() {
    return Ok((String::from("all"), None));
  }
  if set.contains("all") {
    if set.len() > 1 {
      return Err(format!(
        "--suites cannot mix `all` with other selectors: {}",
        set.into_iter().collect::<Vec<_>>().join(",")
      ));
    }
    return Ok((String::from("all"), None));
  }
  let list: Vec<String> = set.into_iter().collect();
  Ok((list.join(","), Some(list)))
}

fn suite_matches(filter: &Option<Vec<String>>, meta: &CaseMeta) -> bool {
  let Some(items) = filter else {
    return true;
  };
  let suite_low = meta.suite_id.to_ascii_lowercase();
  let work_low = meta.workload_id.to_ascii_lowercase();
  items
    .iter()
    .any(|f| f == "all" || f == &suite_low || f == &work_low || work_low.starts_with(f.as_str()))
}

/// Entry point for wall-clock timing binaries (running on `std::alloc::System`).
pub fn run_time_cli(
  binary: &str,
  build: BuildProvenance,
  versions: BTreeMap<&'static str, &'static str>,
  mut cases: Vec<BenchCase>,
) {
  let cli = match parse_cli(false) {
    Ok(v) => v,
    Err(e) => {
      eprintln!("{e}");
      std::process::exit(2);
    }
  };
  let (suites_filter, norm_suites) = match normalize_suites_filter(&cli.suites) {
    Ok(v) => v,
    Err(e) => {
      eprintln!("{e}");
      std::process::exit(2);
    }
  };
  cases.retain(|c| suite_matches(&norm_suites, &c.meta));
  let host = match gather_host_info(cli.best_isa, cli.slot, cli.git_sha, cli.rustc) {
    Ok(h) => h,
    Err(e) => {
      eprintln!("{e}");
      std::process::exit(2);
    }
  };

  match cli.mode {
    CliMode::List => {
      for c in &cases {
        println!(
          "{}/{}/{}",
          c.meta.suite_id, c.meta.workload_id, c.meta.implementation
        );
      }
    }
    CliMode::Check => {
      if let Err(err) = verify_memspan_tier(binary, &host, &build) {
        eprintln!("{err}");
        std::process::exit(1);
      }
      println!(
        "[{binary}] host={} ({}/{} isa={} memspan_tier={})",
        host.cpu_model, host.os, host.arch, host.best_isa, build.memspan_tier
      );
      let mut failed = 0usize;
      for c in &mut cases {
        if let Err(err) = (c.check)() {
          eprintln!(
            "CHECK FAILED {}/{}/{}: {err}",
            c.meta.suite_id, c.meta.workload_id, c.meta.implementation
          );
          failed += 1;
        }
      }
      if failed > 0 {
        eprintln!("[{binary}] {failed}/{} check(s) failed", cases.len());
        std::process::exit(1);
      }
      println!("[{binary}] checked {} rows ok", cases.len());
    }
    CliMode::Run { json_path } => {
      if let Err(err) = verify_memspan_tier(binary, &host, &build) {
        eprintln!("{err}");
        std::process::exit(1);
      }
      println!(
        "[{binary}] host={} ({}/{} isa={} memspan_tier={} slot={})",
        host.cpu_model, host.os, host.arch, host.best_isa, build.memspan_tier, host.runner_slot
      );
      // Always run 100% correctness pre-checks before timing.
      for c in &mut cases {
        if let Err(err) = (c.check)() {
          eprintln!(
            "PRE-CHECK FAILED {}/{}/{}: {err}",
            c.meta.suite_id, c.meta.workload_id, c.meta.implementation
          );
          std::process::exit(1);
        }
      }

      // Group case indices by workload_id preserving insertion order so all
      // contenders within one workload run in rotated round-robin order.
      let mut workload_order: Vec<&'static str> = Vec::new();
      let mut groups: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
      for (idx, c) in cases.iter().enumerate() {
        if !groups.contains_key(c.meta.workload_id) {
          workload_order.push(c.meta.workload_id);
        }
        groups.entry(c.meta.workload_id).or_default().push(idx);
      }

      let mut json = String::new();
      write_host_and_versions(&mut json, binary, "time", &host, &build, &versions);
      let _ = writeln!(
        json,
        "  \"suites_filter\": {},",
        json_escape(&suites_filter)
      );
      let _ = writeln!(json, "  \"round_seed\": {},", cli.round_seed);
      let _ = writeln!(json, "  \"requested_rounds\": {},", cli.rounds);
      let _ = writeln!(json, "  \"rows\": [");
      let total_rows = cases.len();
      let mut emitted = 0usize;
      let round_ids_list: String = if total_rows == 0 {
        String::new()
      } else {
        (0..cli.rounds)
          .map(|r| (cli.round_seed + r).to_string())
          .collect::<Vec<_>>()
          .join(", ")
      };

      for wid in workload_order {
        let idxs = &groups[wid];
        let n = idxs.len();
        let mut iters = vec![0u64; n];
        let mut samples = vec![Vec::with_capacity(cli.rounds); n];
        let mut round_durs_ns = vec![Vec::with_capacity(cli.rounds); n];
        let mut round_durs_ms = vec![Vec::with_capacity(cli.rounds); n];
        let mut min_round_dur = vec![Duration::MAX; n];
        for (pos, &cidx) in idxs.iter().enumerate() {
          iters[pos] = calibrate_iters(cases[cidx].run.as_mut());
        }
        for round in 0..cli.rounds {
          let base_offset = (round % n + cli.round_seed % n) % n;
          for step in 0..n {
            let pos = (step + base_offset) % n;
            let cidx = idxs[pos];
            let (ns, dur) = time_batch(cases[cidx].run.as_mut(), iters[pos]);
            samples[pos].push(ns);
            round_durs_ns[pos].push(dur.as_nanos());
            round_durs_ms[pos].push(dur.as_secs_f64() * 1000.0);
            if dur < min_round_dur[pos] {
              min_round_dur[pos] = dur;
            }
          }
        }
        for (pos, &cidx) in idxs.iter().enumerate() {
          let meta = &cases[cidx].meta;
          let (median_ns, min_ns, max_ns, mean_ns, cv_pct) = compute_stats(&samples[pos]);
          let throughput_mib_s = if meta.input_bytes > 0 && median_ns > 0.0 {
            (meta.input_bytes as f64 / (1024.0 * 1024.0)) / (median_ns * 1e-9)
          } else {
            0.0
          };
          let min_round_ms = min_round_dur[pos].as_secs_f64() * 1000.0;
          let target_met = min_round_dur[pos] >= MIN_VALID_BATCH;
          emitted += 1;
          let comma = if emitted < total_rows { "," } else { "" };
          let round_list: String = samples[pos]
            .iter()
            .map(|v| format!("{v:.4}"))
            .collect::<Vec<_>>()
            .join(", ");
          let round_iters_list: String = (0..cli.rounds)
            .map(|_| iters[pos].to_string())
            .collect::<Vec<_>>()
            .join(", ");
          let round_elapsed_ns_list: String = round_durs_ns[pos]
            .iter()
            .map(u128::to_string)
            .collect::<Vec<_>>()
            .join(", ");
          let round_ms_list: String = round_durs_ms[pos]
            .iter()
            .map(|v| format!("{v:.3}"))
            .collect::<Vec<_>>()
            .join(", ");
          let _ = writeln!(
            json,
            "    {{\"suite_id\":{},\"workload_id\":{},\"workload_label\":{},\"operation_group\":{},\"contender_id\":{},\"input_bytes\":{},\"implementation\":{},\"is_fulmar\":{},\"fulmar_variant\":{},\"is_reference_floor\":{},\"scope_note\":{},\"rounds\":{},\"iters_per_round\":{},\"median_ns\":{:.4},\"min_ns\":{:.4},\"max_ns\":{:.4},\"mean_ns\":{:.4},\"cv_pct\":{:.3},\"throughput_mib_s\":{:.2},\"min_round_ms\":{:.3},\"target_met\":{},\"round_ids\":[{}],\"round_iters\":[{}],\"round_elapsed_ns\":[{}],\"round_ms\":[{}],\"round_ns\":[{}]}}{}",
            json_escape(meta.suite_id),
            json_escape(meta.workload_id),
            json_escape(meta.workload_label),
            json_escape(meta.operation_group),
            json_escape(meta.contender_id),
            meta.input_bytes,
            json_escape(meta.implementation),
            meta.is_fulmar,
            json_escape(meta.fulmar_variant),
            meta.is_reference_floor,
            json_escape(meta.scope_note),
            cli.rounds,
            iters[pos],
            median_ns,
            min_ns,
            max_ns,
            mean_ns,
            cv_pct,
            throughput_mib_s,
            min_round_ms,
            target_met,
            round_ids_list,
            round_iters_list,
            round_elapsed_ns_list,
            round_ms_list,
            round_list,
            comma,
          );
        }
      }

      let _ = writeln!(json, "  ]");
      let _ = writeln!(json, "}}");
      if let Some(parent) = std::path::Path::new(&json_path).parent()
        && !parent.as_os_str().is_empty()
      {
        let _ = std::fs::create_dir_all(parent);
      }
      if let Err(err) = std::fs::write(&json_path, json) {
        eprintln!("cannot write {json_path}: {err}");
        std::process::exit(1);
      }
      println!("[{binary}] wrote {emitted} timed rows to {json_path}");
    }
  }
}

/// Entry point for allocation-counting binaries (with `CountingAlloc` installed).
pub fn run_alloc_cli(
  binary: &str,
  build: BuildProvenance,
  versions: BTreeMap<&'static str, &'static str>,
  mut cases: Vec<BenchCase>,
) {
  let cli = match parse_cli(true) {
    Ok(v) => v,
    Err(e) => {
      eprintln!("{e}");
      std::process::exit(2);
    }
  };
  let (suites_filter, norm_suites) = match normalize_suites_filter(&cli.suites) {
    Ok(v) => v,
    Err(e) => {
      eprintln!("{e}");
      std::process::exit(2);
    }
  };
  cases.retain(|c| suite_matches(&norm_suites, &c.meta));
  let host = match gather_host_info(cli.best_isa, cli.slot, cli.git_sha, cli.rustc) {
    Ok(h) => h,
    Err(e) => {
      eprintln!("{e}");
      std::process::exit(2);
    }
  };

  match cli.mode {
    CliMode::List => {
      for c in &cases {
        println!(
          "{}/{}/{}",
          c.meta.suite_id, c.meta.workload_id, c.meta.implementation
        );
      }
    }
    CliMode::Check => {
      if let Err(err) = verify_memspan_tier(binary, &host, &build) {
        eprintln!("{err}");
        std::process::exit(1);
      }
      let mut failed = 0usize;
      for c in &mut cases {
        if let Err(err) = (c.check)() {
          eprintln!(
            "CHECK FAILED {}/{}/{}: {err}",
            c.meta.suite_id, c.meta.workload_id, c.meta.implementation
          );
          failed += 1;
        }
      }
      if failed > 0 {
        eprintln!("[{binary}] {failed}/{} alloc check(s) failed", cases.len());
        std::process::exit(1);
      }
      println!("[{binary}] checked {} alloc rows ok", cases.len());
    }
    CliMode::Run { json_path } => {
      if let Err(err) = verify_memspan_tier(binary, &host, &build) {
        eprintln!("{err}");
        std::process::exit(1);
      }
      for c in &mut cases {
        if let Err(err) = (c.check)() {
          eprintln!(
            "PRE-CHECK FAILED {}/{}/{}: {err}",
            c.meta.suite_id, c.meta.workload_id, c.meta.implementation
          );
          std::process::exit(1);
        }
      }

      let mut json = String::new();
      write_host_and_versions(&mut json, binary, "alloc", &host, &build, &versions);
      let _ = writeln!(
        json,
        "  \"suites_filter\": {},",
        json_escape(&suites_filter)
      );
      let _ = writeln!(json, "  \"rows\": [");
      let total = cases.len();
      for (idx, c) in cases.iter_mut().enumerate() {
        let stats = measure_allocs(cli.ops, c.run.as_mut());
        let comma = if idx + 1 < total { "," } else { "" };
        let _ = writeln!(
          json,
          "    {{\"suite_id\":{},\"workload_id\":{},\"operation_group\":{},\"contender_id\":{},\"implementation\":{},\"ops\":{},\"allocs_per_op\":{:.4},\"bytes_per_op\":{:.4},\"peak_bytes\":{}}}{}",
          json_escape(c.meta.suite_id),
          json_escape(c.meta.workload_id),
          json_escape(c.meta.operation_group),
          json_escape(c.meta.contender_id),
          json_escape(c.meta.implementation),
          stats.ops,
          stats.allocs_per_op,
          stats.bytes_per_op,
          stats.peak_bytes,
          comma,
        );
      }
      let _ = writeln!(json, "  ]");
      let _ = writeln!(json, "}}");
      if let Some(parent) = std::path::Path::new(&json_path).parent()
        && !parent.as_os_str().is_empty()
      {
        let _ = std::fs::create_dir_all(parent);
      }
      if let Err(err) = std::fs::write(&json_path, json) {
        eprintln!("cannot write {json_path}: {err}");
        std::process::exit(1);
      }
      println!("[{binary}] wrote {total} alloc rows to {json_path}");
    }
  }
}
