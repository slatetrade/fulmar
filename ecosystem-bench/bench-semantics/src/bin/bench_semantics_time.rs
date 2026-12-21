fn main() {
  bench_common::run_time_cli(
    "bench-semantics",
    bench_semantics::build_provenance(),
    bench_semantics::crate_versions(),
    bench_semantics::build_cases(),
  );
}
