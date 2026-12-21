fn main() {
  bench_common::run_time_cli(
    "bench-httparse-scalar",
    bench_httparse_scalar::build_provenance(),
    bench_httparse_scalar::crate_versions(),
    bench_httparse_scalar::build_cases(),
  );
}
