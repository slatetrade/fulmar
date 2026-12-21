#[global_allocator]
static ALLOC: bench_common::CountingAlloc = bench_common::CountingAlloc;

fn main() {
  bench_common::run_alloc_cli(
    "bench-httparse-scalar",
    bench_httparse_scalar::build_provenance(),
    bench_httparse_scalar::crate_versions(),
    bench_httparse_scalar::build_cases(),
  );
}
