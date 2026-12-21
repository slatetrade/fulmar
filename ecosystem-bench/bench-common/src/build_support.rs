//! Shared build-script provenance and compiler-override guards for isolated
//! `ecosystem-bench` binary crates.

#[path = "sha256.rs"]
mod sha256;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_bool_flag(val: Option<&str>) -> Option<bool> {
  match val {
    None => Some(true),
    Some(v) => match v.to_ascii_lowercase().as_str() {
      "y" | "yes" | "on" | "true" => Some(true),
      "n" | "no" | "off" | "false" => Some(false),
      _ => None,
    },
  }
}

fn check_encoded_rustflags(is_bench_h1: bool, is_release: bool) {
  let Some(raw) = env::var_os("CARGO_ENCODED_RUSTFLAGS") else {
    return;
  };
  let text = raw.to_string_lossy();
  if text.is_empty() {
    return;
  }
  let flags: Vec<&str> = text.split('\x1f').filter(|s| !s.is_empty()).collect();
  if is_release {
    for &tok in &flags {
      if tok.starts_with('@') {
        panic!("release benchmark forbids response file `{tok}` in RUSTFLAGS");
      }
    }
  }
  let mut idx = 0usize;
  while idx < flags.len() {
    let tok = flags[idx];
    if tok.starts_with("--") {
      let (opt_name, eq_val) = match tok.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (tok, None),
      };
      if opt_name == "--cfg" {
        let cfg_expr = match eq_val {
          Some(v) => v,
          None => {
            idx += 1;
            match flags.get(idx).copied() {
              Some(v) => v,
              None => panic!("benchmark forbids dangling `--cfg` in RUSTFLAGS"),
            }
          }
        };
        let name = cfg_expr.split('=').next().unwrap_or(cfg_expr).trim();
        if name == "miri" {
          panic!("benchmark forbids `--cfg miri` in RUSTFLAGS");
        }
        if is_bench_h1 && (name.starts_with("memspan_") || name.starts_with("httparse_")) {
          panic!("bench-h1 forbids compiler override cfg `{cfg_expr}` in RUSTFLAGS");
        }
        idx += 1;
        continue;
      }
      if opt_name != "--codegen" {
        if is_release {
          let allowed_long = matches!(
            opt_name,
            "--allow"
              | "--warn"
              | "--deny"
              | "--forbid"
              | "--force-warn"
              | "--cap-lints"
              | "--check-cfg"
              | "--remap-path-prefix"
              | "--color"
              | "--error-format"
              | "--json"
              | "--diagnostic-width"
          );
          if !allowed_long {
            panic!("release benchmark forbids long rustc flag `{tok}` in RUSTFLAGS");
          }
          if eq_val.is_none() {
            idx += 1;
            if idx >= flags.len() {
              panic!("release benchmark forbids dangling `{opt_name}` in RUSTFLAGS");
            }
          }
        }
        idx += 1;
        continue;
      }
    } else if is_release && tok.starts_with('-') && tok.len() > 1 {
      let short_ch = tok.as_bytes()[1] as char;
      if !matches!(short_ch, 'C' | 'L' | 'l' | 'A' | 'W' | 'D' | 'F' | 'o') {
        panic!("release benchmark forbids short/grouped rustc flag `{tok}` in RUSTFLAGS");
      }
      if matches!(short_ch, 'L' | 'l' | 'A' | 'W' | 'D' | 'F' | 'o') {
        idx += if tok.len() == 2 { 2 } else { 1 };
        continue;
      }
    }

    let c_arg = if tok == "-C" || tok == "--codegen" {
      idx += 1;
      match flags.get(idx).copied() {
        Some(v) => Some(v),
        None => panic!("benchmark forbids dangling `{tok}` in RUSTFLAGS"),
      }
    } else if let Some(rest) = tok.strip_prefix("--codegen=") {
      Some(rest)
    } else if tok.len() > 2 && tok.starts_with("-C") {
      tok.strip_prefix("-C")
    } else {
      None
    };
    if let Some(opt) = c_arg {
      let (raw_key, val_opt) = match opt.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (opt, None),
      };
      let key = raw_key.trim().replace('_', "-").to_ascii_lowercase();
      if is_release {
        match key.as_str() {
          "opt-level" => {
            if val_opt != Some("3") {
              panic!("release benchmark forbids codegen `{opt}` (expected opt-level=3)");
            }
          }
          "lto" => {
            let ok = match val_opt {
              None => true,
              Some(v) => matches!(
                v.to_ascii_lowercase().as_str(),
                "y" | "yes" | "on" | "true" | "fat"
              ),
            };
            if !ok {
              panic!("release benchmark forbids codegen `{opt}` (expected lto=fat)");
            }
          }
          "codegen-units" => {
            if val_opt != Some("1") {
              panic!("release benchmark forbids codegen `{opt}` (expected codegen-units=1)");
            }
          }
          "embed-bitcode" => {
            if parse_bool_flag(val_opt) != Some(true) {
              panic!("release benchmark forbids codegen `{opt}` (bitcode required for fat LTO)");
            }
          }
          "debug-assertions" => {
            if parse_bool_flag(val_opt) != Some(false) {
              panic!("release benchmark forbids codegen `{opt}`");
            }
          }
          "overflow-checks" => {
            if parse_bool_flag(val_opt) != Some(false) {
              panic!("release benchmark forbids codegen `{opt}`");
            }
          }
          "panic" => {
            if val_opt.map(str::to_ascii_lowercase).as_deref() != Some("unwind") {
              panic!("release benchmark forbids codegen `{opt}` (expected default unwind)");
            }
          }
          "force-frame-pointers" => {
            if parse_bool_flag(val_opt) != Some(false) {
              panic!("release benchmark forbids codegen `{opt}`");
            }
          }
          "no-vectorize-loops"
          | "no-vectorize-slp"
          | "no-prepopulate-passes"
          | "inline-threshold"
          | "llvm-args"
          | "passes"
          | "instrument-coverage"
          | "profile-generate"
          | "profile-use"
          | "prefer-dynamic"
          | "soft-float"
          | "control-flow-guard" => {
            panic!("release benchmark forbids optimization override codegen `{opt}`");
          }
          _ => {}
        }
      }
      if is_bench_h1
        && key == "target-feature"
        && let Some(tf) = val_opt
      {
        for item in tf.split(',') {
          let trimmed = item.trim();
          if let Some(disabled) = trimmed.strip_prefix('-')
            && (disabled == "sse2"
              || disabled == "neon"
              || disabled.starts_with("avx2")
              || disabled.starts_with("avx512"))
          {
            panic!("bench-h1 forbids disabling SIMD feature `{trimmed}` via target-feature");
          }
        }
      }
    }
    idx += 1;
  }
}

fn check_cargo_config_overrides(manifest_dir: &Path, is_release: bool) {
  if !is_release {
    return;
  }
  let mut candidates: Vec<PathBuf> = Vec::new();
  let mut cur = Some(manifest_dir);
  while let Some(dir) = cur {
    candidates.push(dir.join(".cargo").join("config.toml"));
    candidates.push(dir.join(".cargo").join("config"));
    cur = dir.parent();
  }
  if let Some(cargo_home) = env::var_os("CARGO_HOME") {
    let ch = PathBuf::from(cargo_home);
    candidates.push(ch.join("config.toml"));
    candidates.push(ch.join("config"));
  }
  let mut seen = BTreeSet::new();
  for cfg_path in candidates {
    if !seen.insert(cfg_path.clone()) || !cfg_path.is_file() {
      continue;
    }
    println!("cargo:rerun-if-changed={}", cfg_path.display());
    if let Ok(text) = fs::read_to_string(&cfg_path) {
      let mut in_profile_table = false;
      for (lineno, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
          continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with('[') {
          let header = low
            .split('#')
            .next()
            .unwrap_or(&low)
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '"' && *c != '\'')
            .collect::<String>();
          if header.starts_with("[profile.release")
            || header.starts_with("[[profile.release")
            || header.starts_with("[patch")
            || header.starts_with("[replace")
          {
            panic!(
              "release benchmark forbids Cargo config override at {}:{}: {trimmed}",
              cfg_path.display(),
              lineno + 1
            );
          }
          in_profile_table = header == "[profile]";
          continue;
        }
        if let Some((raw_key, _)) = low.split_once('=') {
          let key = raw_key
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '"' && *c != '\'')
            .collect::<String>();
          let forbidden = (in_profile_table && (key == "release" || key.starts_with("release.")))
            || key == "profile"
            || key == "profile.release"
            || key.starts_with("profile.release.")
            || key == "patch"
            || key.starts_with("patch.")
            || key == "replace"
            || key.starts_with("replace.");
          if forbidden {
            panic!(
              "release benchmark forbids Cargo config override at {}:{}: {trimmed}",
              cfg_path.display(),
              lineno + 1
            );
          }
        }
      }
    }
  }
}

fn collect_source_tree(
  repo_root: &Path,
  dir: &Path,
  all_files: bool,
  out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
  println!("cargo:rerun-if-changed={}", dir.display());
  let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
  let mut paths: Vec<PathBuf> = Vec::new();
  for entry in entries {
    let entry = entry.map_err(|e| format!("dir entry in {}: {e}", dir.display()))?;
    paths.push(entry.path());
  }
  paths.sort();
  for path in paths {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
      continue;
    };
    if name == "target" || name == ".git" || name == "Cargo.lock" {
      continue;
    }
    if path.is_dir() {
      collect_source_tree(repo_root, &path, all_files, out)?;
    } else if path.is_file() {
      let include = all_files
        || name == "Cargo.toml"
        || name.ends_with(".rs")
        || name.ends_with(".c")
        || name.ends_with(".h");
      if !include {
        continue;
      }
      println!("cargo:rerun-if-changed={}", path.display());
      let rel = path
        .strip_prefix(repo_root)
        .map_err(|e| format!("strip_prefix {}: {e}", path.display()))?;
      let rel_posix = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
      let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
      out.insert(rel_posix, bytes);
    }
  }
  Ok(())
}

fn compute_local_source_sha256(manifest_dir: &Path) -> String {
  let Some(repo_root) = manifest_dir.parent().and_then(Path::parent) else {
    return String::new();
  };
  let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
  let root_manifest = repo_root.join("Cargo.toml");
  if root_manifest.is_file() {
    println!("cargo:rerun-if-changed={}", root_manifest.display());
    if let Ok(bytes) = fs::read(&root_manifest) {
      files.insert(String::from("Cargo.toml"), bytes);
    }
  }
  for rel_file in [
    "h1-proto/Cargo.toml",
    "http-semantics/Cargo.toml",
    "uri-proto/Cargo.toml",
    "h3-proto/Cargo.toml",
  ] {
    let p = repo_root.join(rel_file);
    if !p.is_file() {
      return String::new();
    }
    println!("cargo:rerun-if-changed={}", p.display());
    let Ok(bytes) = fs::read(&p) else {
      return String::new();
    };
    files.insert(rel_file.to_string(), bytes);
  }
  for (rel_dir, all_files) in [
    ("perf/fixtures", true),
    ("h1-proto/src", false),
    ("http-semantics/src", false),
    ("uri-proto/src", false),
    ("h3-proto/src", false),
    ("ecosystem-bench/bench-common", false),
    ("ecosystem-bench/bench-h1", false),
    ("ecosystem-bench/bench-h1-swar", false),
    ("ecosystem-bench/bench-httparse-scalar", false),
    ("ecosystem-bench/bench-semantics", false),
    ("ecosystem-bench/bench-qpack", false),
  ] {
    let d = repo_root.join(rel_dir);
    if !d.is_dir() || collect_source_tree(repo_root, &d, all_files, &mut files).is_err() {
      return String::new();
    }
  }
  let mut buf = Vec::new();
  for (rel_path, bytes) in files {
    buf.extend_from_slice(rel_path.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(&bytes);
    buf.push(0);
  }
  sha256::sha256_hex(&buf)
}

fn detect_git_dirty(manifest_dir: &Path) -> bool {
  let Some(repo_root) = manifest_dir.parent().and_then(Path::parent) else {
    return true;
  };
  for git_file in ["HEAD", "index"] {
    if let Ok(out) = Command::new("git")
      .arg("-C")
      .arg(repo_root)
      .args(["rev-parse", "--git-path", git_file])
      .output()
      && out.status.success()
    {
      let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
      if !p.is_empty() {
        let abs = if Path::new(&p).is_absolute() {
          PathBuf::from(p)
        } else {
          repo_root.join(p)
        };
        println!("cargo:rerun-if-changed={}", abs.display());
      }
    }
  }
  let Ok(out) = Command::new("git")
    .arg("-C")
    .arg(repo_root)
    .args(["status", "--porcelain", "--untracked-files=no"])
    .output()
  else {
    return true;
  };
  if !out.status.success() {
    return true;
  }
  !out.stdout.is_empty()
}

pub fn emit_crate_build_provenance(is_bench_h1: bool) {
  assert_eq!(
    sha256::sha256_hex(b""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert_eq!(
    sha256::sha256_hex(b"abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );

  println!("cargo:rerun-if-changed=build.rs");
  println!("cargo:rerun-if-changed=../bench-common/src/build_support.rs");
  println!("cargo:rerun-if-changed=../bench-common/src/sha256.rs");
  println!("cargo:rerun-if-changed=Cargo.toml");
  println!("cargo:rerun-if-changed=Cargo.lock");

  for var in [
    "PROFILE",
    "OPT_LEVEL",
    "DEBUG",
    "TARGET",
    "CARGO_HOME",
    "CARGO_CFG_TARGET_FEATURE",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_PROFILE_RELEASE_OPT_LEVEL",
    "CARGO_PROFILE_RELEASE_LTO",
    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS",
    "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS",
  ] {
    println!("cargo:rerun-if-env-changed={var}");
  }

  let profile = env::var("PROFILE").unwrap_or_default();
  let opt_level = env::var("OPT_LEVEL").unwrap_or_default();
  let target = env::var("TARGET").unwrap_or_default();
  let is_release = profile == "release";

  if is_release {
    for (k, v) in env::vars() {
      if !k.starts_with("CARGO_PROFILE_RELEASE_") {
        continue;
      }
      println!("cargo:rerun-if-env-changed={k}");
      let val = v.trim();
      let allowed = matches!(
        (k.as_str(), val),
        ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "3")
          | ("CARGO_PROFILE_RELEASE_LTO", "fat")
          | ("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1")
          | ("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS", "false")
          | ("CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS", "false")
          | ("CARGO_PROFILE_RELEASE_INCREMENTAL", "false")
      );
      if !allowed {
        panic!("release benchmark forbids profile override `{k}={v}`");
      }
    }
  }

  println!("cargo:rerun-if-env-changed=CARGO_CFG_MIRI");
  if env::var_os("CARGO_CFG_MIRI").is_some() {
    panic!("benchmark forbids `CARGO_CFG_MIRI`; clear it before building");
  }

  if is_bench_h1 {
    for var in [
      "CARGO_CFG_HTTPARSE_DISABLE_SIMD",
      "CARGO_CFG_HTTPARSE_DISABLE_SIMD_COMPILETIME",
      "CARGO_CFG_MEMSPAN_FORCE_SCALAR",
      "CARGO_CFG_MEMSPAN_DISABLE_AVX512",
      "CARGO_CFG_MEMSPAN_DISABLE_AVX2",
      "CARGO_CFG_MEMSPAN_DISABLE_SSE2",
      "CARGO_CFG_MEMSPAN_DISABLE_SIMD128",
      "CARGO_CFG_MEMSPAN_TIER_PROBE",
      "CARGO_CFG_MEMSPAN_CANARY_OVERREAD",
      "CARGO_CFG_MEMSPAN_CLASS_PROBE",
      "CARGO_CFG_MEMSPAN_NEEDLE_PROBE",
      "CARGO_CFG_MEMSPAN_TABLE_PROBE",
      "CARGO_CFG_MEMSPAN_TABLE_MIN",
    ] {
      println!("cargo:rerun-if-env-changed={var}");
      if env::var_os(var).is_some() {
        panic!("bench-h1 forbids SIMD/tier override cfg `{var}`; clear it before building");
      }
    }
  }

  let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
  check_encoded_rustflags(is_bench_h1, is_release);
  check_cargo_config_overrides(&manifest_dir, is_release);

  let target_features = env::var("CARGO_CFG_TARGET_FEATURE")
    .unwrap_or_default()
    .split(',')
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_ascii_lowercase)
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect::<Vec<_>>()
    .join(",");

  let crate_features = env::vars()
    .filter_map(|(k, _)| {
      k.strip_prefix("CARGO_FEATURE_")
        .map(|f| f.to_ascii_lowercase().replace('_', "-"))
    })
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect::<Vec<_>>()
    .join(",");

  let lockfile_sha256 = fs::read(manifest_dir.join("Cargo.lock"))
    .map(|bytes| sha256::sha256_hex(&bytes))
    .unwrap_or_default();
  let manifest_sha256 = fs::read(manifest_dir.join("Cargo.toml"))
    .map(|bytes| sha256::sha256_hex(&bytes))
    .unwrap_or_default();
  let source_sha256 = compute_local_source_sha256(&manifest_dir);
  let git_dirty = detect_git_dirty(&manifest_dir);

  println!("cargo:rustc-env=BENCH_BUILD_PROFILE={profile}");
  println!("cargo:rustc-env=BENCH_BUILD_OPT_LEVEL={opt_level}");
  println!("cargo:rustc-env=BENCH_BUILD_TARGET={target}");
  println!("cargo:rustc-env=BENCH_BUILD_TARGET_FEATURES={target_features}");
  println!("cargo:rustc-env=BENCH_BUILD_LOCKFILE_SHA256={lockfile_sha256}");
  println!("cargo:rustc-env=BENCH_BUILD_MANIFEST_SHA256={manifest_sha256}");
  println!("cargo:rustc-env=BENCH_BUILD_SOURCE_SHA256={source_sha256}");
  println!("cargo:rustc-env=BENCH_BUILD_GIT_DIRTY={git_dirty}");
  println!("cargo:rustc-env=BENCH_BUILD_CRATE_FEATURES={crate_features}");
}
