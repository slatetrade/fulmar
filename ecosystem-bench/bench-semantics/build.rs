#[path = "../bench-common/src/build_support.rs"]
mod build_support;

fn main() {
  build_support::emit_crate_build_provenance(false);
}
