#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  bench_common::run_alloc_cli(
    "bench-h2",
    bench_h2::crate_versions(),
    bench_h2::build_cases(true),
  );
}
