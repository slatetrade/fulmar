//! Suite 7: HTTP/3 & QPACK core benchmarks (`h3-proto` vs `nghttp3`, `ls-qpack`,
//! `verilith-qpack`, `quiche`, `h3`, `qpack`).

use std::collections::BTreeMap;

use bench_common::BenchCase;

pub mod c_ffi;
mod conn_cases;
mod qpack_cases;
mod stream_cases;

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("h3-proto", "workspace");
  m.insert("nghttp3-sys", "0.3.0");
  m.insert("ls-qpack-rs-sys", "0.3.4 (ls-qpack 2.7.1)");
  m.insert("verilith-qpack", "0.1.0");
  m.insert("quiche", "0.30.2");
  m.insert("h3", "0.0.9");
  m.insert("qpack", "0.1.0");
  m
}

pub fn build_cases(track_alloc: bool) -> Vec<BenchCase> {
  let mut out = Vec::new();
  out.extend(qpack_cases::build_qpack_cases(track_alloc));
  out.extend(stream_cases::build_stream_cases(track_alloc));
  out.extend(conn_cases::build_conn_cases(track_alloc));
  out
}
