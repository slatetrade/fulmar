#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  bench_common::run_alloc_cli(
    "bench-h1",
    bench_h1::build_provenance(),
    bench_h1::crate_versions(),
    bench_h1::build_cases(),
  );
}
