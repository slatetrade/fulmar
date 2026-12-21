fn main() {
  bench_common::run_time_cli(
    "bench-qpack",
    bench_qpack::build_provenance(),
    bench_qpack::crate_versions(),
    bench_qpack::build_cases(),
  );
}
