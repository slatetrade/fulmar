//! Embeds build-time compiler and Git commit provenance into benchmark binaries
//! so rerunning or moving an executable cannot rewrite its build identity.

use std::process::Command;

fn run_stdout(cmd: &std::ffi::OsStr, args: &[&str]) -> Option<String> {
  let out = Command::new(cmd).args(args).output().ok()?;
  if !out.status.success() {
    return None;
  }
  let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
  if text.is_empty() { None } else { Some(text) }
}

fn emit_git_rerun_hints() {
  let git = std::ffi::OsStr::new("git");
  if let Some(head_path) = run_stdout(git, &["rev-parse", "--git-path", "HEAD"]) {
    println!("cargo:rerun-if-changed={head_path}");
    if let Ok(head_text) = std::fs::read_to_string(&head_path)
      && let Some(ref_name) = head_text.trim().strip_prefix("ref:")
    {
      let ref_name = ref_name.trim();
      if let Some(ref_path) = run_stdout(git, &["rev-parse", "--git-path", ref_name]) {
        println!("cargo:rerun-if-changed={ref_path}");
      }
      if let Some(packed) = run_stdout(git, &["rev-parse", "--git-path", "packed-refs"]) {
        println!("cargo:rerun-if-changed={packed}");
      }
    }
  }
}

fn main() {
  println!("cargo:rerun-if-changed=build.rs");
  emit_git_rerun_hints();

  let rustc_bin = std::env::var_os("RUSTC").unwrap_or_else(|| std::ffi::OsString::from("rustc"));
  let rustc_ver = run_stdout(&rustc_bin, &["--version"]).unwrap_or_default();
  println!("cargo:rustc-env=BENCH_BUILD_RUSTC={rustc_ver}");

  let git_sha = run_stdout(std::ffi::OsStr::new("git"), &["rev-parse", "HEAD"])
    .filter(|s| s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .unwrap_or_default();
  println!("cargo:rustc-env=BENCH_BUILD_GIT_SHA={git_sha}");
}
