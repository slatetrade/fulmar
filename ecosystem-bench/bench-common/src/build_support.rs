//! Shared build-script provenance and compiler-override guards for isolated
//! `ecosystem-bench` binary crates.

use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

const SHA256_H0: [u32; 8] = [
  0x6a09_e667,
  0xbb67_ae85,
  0x3c6e_f372,
  0xa54f_f53a,
  0x510e_527f,
  0x9b05_688c,
  0x1f83_d9ab,
  0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
  0x428a_2f98,
  0x7137_4491,
  0xb5c0_fbcf,
  0xe9b5_dba5,
  0x3956_c25b,
  0x59f1_11f1,
  0x923f_82a4,
  0xab1c_5ed5,
  0xd807_aa98,
  0x1283_5b01,
  0x2431_85be,
  0x550c_7dc3,
  0x72be_5d74,
  0x80de_b1fe,
  0x9bdc_06a7,
  0xc19b_f174,
  0xe49b_69c1,
  0xefbe_4786,
  0x0fc1_9dc6,
  0x240c_a1cc,
  0x2de9_2c6f,
  0x4a74_84aa,
  0x5cb0_a9dc,
  0x76f9_88da,
  0x983e_5152,
  0xa831_c66d,
  0xb003_27c8,
  0xbf59_7fc7,
  0xc6e0_0bf3,
  0xd5a7_9147,
  0x06ca_6351,
  0x1429_2967,
  0x27b7_0a85,
  0x2e1b_2138,
  0x4d2c_6dfc,
  0x5338_0d13,
  0x650a_7354,
  0x766a_0abb,
  0x81c2_c92e,
  0x9272_2c85,
  0xa2bf_e8a1,
  0xa81a_664b,
  0xc24b_8b70,
  0xc76c_51a3,
  0xd192_e819,
  0xd699_0624,
  0xf40e_3585,
  0x106a_a070,
  0x19a4_c116,
  0x1e37_6c08,
  0x2748_774c,
  0x34b0_bcb5,
  0x391c_0cb3,
  0x4ed8_aa4a,
  0x5b9c_ca4f,
  0x682e_6ff3,
  0x748f_82ee,
  0x78a5_636f,
  0x84c8_7814,
  0x8cc7_0208,
  0x90be_fffa,
  0xa450_6ceb,
  0xbef9_a3f7,
  0xc671_78f2,
];

fn sha256_hex(data: &[u8]) -> String {
  let mut h = SHA256_H0;
  let bit_len = (data.len() as u64).wrapping_mul(8);

  let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
  padded.extend_from_slice(data);
  padded.push(0x80);
  while padded.len() % 64 != 56 {
    padded.push(0);
  }
  padded.extend_from_slice(&bit_len.to_be_bytes());

  for chunk in padded.chunks_exact(64) {
    let mut w = [0u32; 64];
    for i in 0..16 {
      let off = i * 4;
      w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
    }
    for i in 16..64 {
      let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
      let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16]
        .wrapping_add(s0)
        .wrapping_add(w[i - 7])
        .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
    for i in 0..64 {
      let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
      let ch = (e & f) ^ ((!e) & g);
      let temp1 = hh
        .wrapping_add(s1)
        .wrapping_add(ch)
        .wrapping_add(SHA256_K[i])
        .wrapping_add(w[i]);
      let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
      let maj = (a & b) ^ (a & c) ^ (b & c);
      let temp2 = s0.wrapping_add(maj);

      hh = g;
      g = f;
      f = e;
      e = d.wrapping_add(temp1);
      d = c;
      c = b;
      b = a;
      a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
  }

  let mut out = String::with_capacity(64);
  for word in h {
    let _ = write!(out, "{word:08x}");
  }
  out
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
  let mut idx = 0usize;
  while idx < flags.len() {
    let tok = flags[idx];
    let cfg_val = if tok == "--cfg" {
      idx += 1;
      flags.get(idx).copied()
    } else {
      tok.strip_prefix("--cfg=")
    };
    if let Some(cfg_expr) = cfg_val {
      let name = cfg_expr.split('=').next().unwrap_or(cfg_expr).trim();
      if name == "miri" {
        panic!("benchmark forbids `--cfg miri` in RUSTFLAGS");
      }
      if is_bench_h1 && (name.starts_with("memspan_") || name.starts_with("httparse_")) {
        panic!("bench-h1 forbids compiler override cfg `{cfg_expr}` in RUSTFLAGS");
      }
    }

    let c_arg = if tok == "-C" {
      idx += 1;
      flags.get(idx).copied()
    } else {
      tok.strip_prefix("-C")
    };
    if let Some(opt) = c_arg {
      if is_release {
        if let Some(val) = opt.strip_prefix("opt-level=")
          && val != "3"
        {
          panic!("release benchmark forbids `-C opt-level={val}` (expected 3)");
        }
        if let Some(val) = opt.strip_prefix("lto=")
          && val != "fat"
        {
          panic!("release benchmark forbids `-C lto={val}` (expected fat)");
        }
        if let Some(val) = opt.strip_prefix("codegen-units=")
          && val != "1"
        {
          panic!("release benchmark forbids `-C codegen-units={val}` (expected 1)");
        }
        if let Some(val) = opt.strip_prefix("debug-assertions=")
          && !matches!(val, "n" | "no" | "false" | "off")
        {
          panic!("release benchmark forbids `-C debug-assertions={val}`");
        }
      }
      if is_bench_h1 && let Some(tf) = opt.strip_prefix("target-feature=") {
        for item in tf.split(',') {
          let trimmed = item.trim();
          if let Some(disabled) = trimmed.strip_prefix('-')
            && (disabled == "sse2"
              || disabled == "neon"
              || disabled.starts_with("avx2")
              || disabled.starts_with("avx512"))
          {
            panic!("bench-h1 forbids disabling SIMD feature `{trimmed}` via `-C target-feature`");
          }
        }
      }
    }
    idx += 1;
  }
}

pub fn emit_crate_build_provenance(is_bench_h1: bool) {
  assert_eq!(
    sha256_hex(b""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert_eq!(
    sha256_hex(b"abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );

  println!("cargo:rerun-if-changed=build.rs");
  println!("cargo:rerun-if-changed=../bench-common/src/build_support.rs");
  println!("cargo:rerun-if-changed=Cargo.toml");
  println!("cargo:rerun-if-changed=Cargo.lock");

  for var in [
    "PROFILE",
    "OPT_LEVEL",
    "DEBUG",
    "TARGET",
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
    if let Ok(v) = env::var("CARGO_PROFILE_RELEASE_OPT_LEVEL")
      && v.trim() != "3"
    {
      panic!("release benchmark requires CARGO_PROFILE_RELEASE_OPT_LEVEL=3, got `{v}`");
    }
    if let Ok(v) = env::var("CARGO_PROFILE_RELEASE_LTO")
      && v.trim() != "fat"
    {
      panic!("release benchmark requires CARGO_PROFILE_RELEASE_LTO=fat, got `{v}`");
    }
    if let Ok(v) = env::var("CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
      && v.trim() != "1"
    {
      panic!("release benchmark requires CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1, got `{v}`");
    }
    if let Ok(v) = env::var("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS")
      && v.trim() != "false"
    {
      panic!("release benchmark requires CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=false, got `{v}`");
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

  check_encoded_rustflags(is_bench_h1, is_release);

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

  let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
  let lockfile_sha256 = fs::read(manifest_dir.join("Cargo.lock"))
    .map(|bytes| sha256_hex(&bytes))
    .unwrap_or_default();
  let manifest_sha256 = fs::read(manifest_dir.join("Cargo.toml"))
    .map(|bytes| sha256_hex(&bytes))
    .unwrap_or_default();

  println!("cargo:rustc-env=BENCH_BUILD_PROFILE={profile}");
  println!("cargo:rustc-env=BENCH_BUILD_OPT_LEVEL={opt_level}");
  println!("cargo:rustc-env=BENCH_BUILD_TARGET={target}");
  println!("cargo:rustc-env=BENCH_BUILD_TARGET_FEATURES={target_features}");
  println!("cargo:rustc-env=BENCH_BUILD_LOCKFILE_SHA256={lockfile_sha256}");
  println!("cargo:rustc-env=BENCH_BUILD_MANIFEST_SHA256={manifest_sha256}");
  println!("cargo:rustc-env=BENCH_BUILD_CRATE_FEATURES={crate_features}");
}
