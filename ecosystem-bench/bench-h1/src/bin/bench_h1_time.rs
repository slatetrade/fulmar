fn main() {
  bench_common::run_time_cli(
    "bench-h1",
    bench_h1::build_provenance(),
    bench_h1::crate_versions(),
    bench_h1::build_cases(),
  );
}
