use std::env;
use std::path::PathBuf;

fn main() {
  println!("cargo::rustc-check-cfg=cfg(has_ls_hpack)");
  println!("cargo:rerun-if-env-changed=LSHPACK_DIR");
  println!("cargo:rerun-if-changed=csrc/lshpack_shim.c");

  let Ok(dir) = env::var("LSHPACK_DIR") else {
    return;
  };
  let root = PathBuf::from(&dir);
  let lshpack_c = root.join("lshpack.c");
  let xxhash_c = root.join("deps/xxhash/xxhash.c");
  if !lshpack_c.exists() || !xxhash_c.exists() {
    panic!(
      "LSHPACK_DIR={} does not contain lshpack.c and deps/xxhash/xxhash.c",
      root.display()
    );
  }

  let mut build = cc::Build::new();
  build
    .include(&root)
    .include(root.join("deps/xxhash"))
    .file(&lshpack_c)
    .file(&xxhash_c)
    .file("csrc/lshpack_shim.c")
    .opt_level(3)
    .warnings(false)
    .define("NDEBUG", None)
    .define("XXH_HEADER_NAME", Some("\"xxhash.h\""))
    .define("LSHPACK_DEC_HTTP1X_OUTPUT", Some("0"))
    .define("LSHPACK_DEC_CALC_HASH", Some("0"));
  build.compile("lshpack_bench");
  println!("cargo:rustc-cfg=has_ls_hpack");
}
