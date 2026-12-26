fn main() {
  let cases = bench_h3::build_cases(false);
  bench_common::run_time_main("bench_h3_time", bench_h3::crate_versions(), cases);
}
