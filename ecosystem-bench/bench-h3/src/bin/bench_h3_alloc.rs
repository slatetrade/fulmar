#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  let cases = bench_h3::build_cases(true);
  bench_common::run_alloc_main("bench_h3_alloc", bench_h3::crate_versions(), cases);
}
