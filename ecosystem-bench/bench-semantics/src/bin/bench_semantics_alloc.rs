#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  bench_common::run_alloc_cli(
    "bench-semantics",
    bench_semantics::build_provenance(),
    bench_semantics::crate_versions(),
    bench_semantics::build_cases(),
  );
}
