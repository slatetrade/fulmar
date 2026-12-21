use std::env;
use std::fs;
use std::path::PathBuf;

#[path = "../bench-common/src/build_support.rs"]
mod build_support;

// Fail compilation if the effective C compiler environment enables `__SSE4_2__`.
// `picohttpparser-sys 1.0.0` selects its range-table SIMD path via `#ifdef __SSE4_2__`
// even when its `sse4` Cargo feature is disabled, so inherited `CFLAGS` such as
// `-march=x86-64-v3` or `-mavx2` would silently reactivate it.
fn main() {
  build_support::emit_crate_build_provenance(true);

  for var in [
    "CC",
    "CFLAGS",
    "CPPFLAGS",
    "HOST_CFLAGS",
    "TARGET_CFLAGS",
    "CFLAGS_x86_64_unknown_linux_gnu",
    "CFLAGS_x86_64_apple_darwin",
  ] {
    println!("cargo:rerun-if-env-changed={var}");
  }

  let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR set by Cargo"));
  let probe_path = out_dir.join("pico_scalar_guard.c");
  let probe_src = "\
#ifdef __SSE4_2__\n\
#error \"picohttpparser-sys SSE4.2 backend is active via compiler flags; compile with -mno-sse4.2 or clear SSE4.2 CFLAGS\"\n\
#endif\n\
int bench_h1_pico_scalar_guard(void) { return 0; }\n";
  fs::write(&probe_path, probe_src).expect("write pico scalar guard probe");

  cc::Build::new()
    .file(&probe_path)
    .compile("bench_h1_pico_scalar_guard");
}
