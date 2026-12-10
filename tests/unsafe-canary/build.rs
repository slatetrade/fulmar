//! Arms at most one of the canary's defects: the one whose feature is the only
//! canary feature on.
//!
//! `--all-features` turns on all three and so arms none, and the workspace
//! leans on that. `cargo clippy --workspace --all-features` and `cargo doc
//! --workspace --all-features` build this crate without compiling a defect,
//! and every gate job loops over its crates with `--all-features`, this one
//! among them, while its canary step turns on one feature by name.

use std::env;

/// Each defect, named by what its feature carries after `canary-`.
const DEFECTS: [&str; 3] = ["oob", "uninit", "alias"];

fn main() {
  println!("cargo::rerun-if-changed=build.rs");
  println!("cargo::rustc-check-cfg=cfg(canary, values(\"oob\", \"uninit\", \"alias\"))");
  let on: Vec<&str> = DEFECTS
    .into_iter()
    .filter(|defect| {
      env::var_os(format!("CARGO_FEATURE_CANARY_{}", defect.to_uppercase())).is_some()
    })
    .collect();
  if let [only] = on.as_slice() {
    println!("cargo::rustc-cfg=canary=\"{only}\"");
  }
}
