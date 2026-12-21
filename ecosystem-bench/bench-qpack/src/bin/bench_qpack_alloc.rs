#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  bench_common::run_alloc_cli(
    "bench-qpack",
    bench_qpack::build_provenance(),
    bench_qpack::crate_versions(),
    bench_qpack::build_cases(),
  );
}
