fn main() {
  bench_common::run_time_cli(
    "bench-h2",
    bench_h2::crate_versions(),
    bench_h2::build_cases(false),
  );
}
