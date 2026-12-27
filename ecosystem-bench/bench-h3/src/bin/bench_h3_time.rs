fn main() {
  let cases = bench_h3::build_cases(false);
  bench_common::run_time_cli("bench-h3", bench_h3::crate_versions(), cases);
}
