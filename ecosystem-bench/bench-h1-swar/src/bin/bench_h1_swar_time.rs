fn main() {
  bench_common::run_time_cli(
    "bench-h1-swar",
    bench_h1_swar::build_provenance(),
    bench_h1_swar::crate_versions(),
    bench_h1_swar::build_cases(),
  );
}
