#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  bench_common::run_alloc_cli(
    "bench-h1-swar",
    bench_h1_swar::build_provenance(),
    bench_h1_swar::crate_versions(),
    bench_h1_swar::build_cases(),
  );
}
