//! Suite 6: HTTP/2 HPACK, Huffman, framing, and connection cores (`h2-proto`
//! vs Rust and C libraries).

pub mod c_ffi;
mod conn_cases;
mod frame_cases;
mod hpack_cases;

use std::collections::BTreeMap;

use bench_common::BenchCase;

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("h2-proto", "workspace (std)");
  m.insert("libnghttp2-sys", "0.1.13+1.68.1 (C nghttp2 1.68.1)");
  #[cfg(has_ls_hpack)]
  m.insert("ls-hpack", "2.4.0 (C, -O3, large Huffman tables)");
  m.insert("h2", "0.4.21 (unstable)");
  m.insert("hpack", "0.3.0");
  m.insert("fluke-hpack", "0.3.1");
  m.insert("fluke-h2-parse", "0.1.1");
  m.insert("loona-h2", "0.4.2");
  m.insert("httlib-hpack", "0.1.3");
  m.insert("httlib-huffman", "0.3.4 (FiveBits)");
  m.insert("ntex-h2", "4.10.0");
  m.insert("verilith-hpack", "0.1.0");
  m.insert("turnloop-http", "0.1.0-beta.2 (no-default-features)");
  m.insert("octets", "0.3.7 (huffman_hpack)");
  m
}

pub fn build_cases(track_c_allocs: bool) -> Vec<BenchCase> {
  let mut cases = Vec::new();
  cases.extend(hpack_cases::build_hpack_cases(track_c_allocs));
  cases.extend(frame_cases::build_frame_cases());
  cases.extend(conn_cases::build_conn_cases(track_c_allocs));
  cases
}
