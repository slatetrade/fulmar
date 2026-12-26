# ecosystem-bench

`fulmar`'s codecs against the Rust and C libraries that do the same work. The crates here are
outside the root workspace, so no competitor enters `fulmar`'s lockfile or its CI.

## What is measured

| Crate | Measures |
|---|---|
| `bench-h1` | HTTP/1.1 head parsing, chunked decoding and head encoding, `h1-proto` with `memspan` |
| `bench-h1-swar` | the same `h1-proto` rows without `memspan` |
| `bench-httparse-scalar` | `httparse` without SIMD |
| `bench-semantics` | `http-semantics`: media types, `Accept`, dates, multipart |
| `bench-qpack` | `h3-proto`'s QPACK static-table decoding |
| `bench-h2` | `h2-proto` HPACK, Huffman, frame parsing, and sans-I/O connection exchanges |
| `bench-h3` | `h3-proto` QPACK static/dynamic, stream framing, and sans-I/O connection exchanges |
| `bench-common` | the harness, the fixtures and the varied heads |

Each row reports the median time of an operation over several rounds, and its allocations,
allocated bytes and peak. A second binary counts those, so timing runs on the plain system
allocator.

- **Fixed heads** read one buffer again and again. The CPU learns its branches by heart, so
  this is every parser's best case.
- **Varied heads** read 64 or 256 heads of one shape in an order that does not repeat, the
  same for every parser, which is closer to what a server sees. The row "draw a head and
  leave it" is the cost of drawing one, which every row of the group pays.
- **`Connection::handle_into`** is what a driver of ours pays, **`Connection::handle`** what one
  pays that lends no slots, and the `parse_*_into` rows what a caller without the state machine
  pays. Each has a line in the headline table.
- **"bytes"** stands for a caller that takes the method and the target as bytes. Most competitors
  hand out `&str`, as the line without the word does.

The Notes column says what each parser checks and what it leaves out. Every row's output is
verified before it is timed.

## How to start it

On CI, by hand only:

```sh
gh workflow run ecosystem-bench.yml --ref <branch> -f rounds=7 -f suites=1a,suite2
```

The run's summary holds the report, and its artifacts the JSON. `suites` is optional. A pull
request that touches these benchmarks only builds them and runs each row once.

On your own machine:

```sh
# Verify every row and run it once.
cargo run --release --manifest-path ecosystem-bench/bench-h1/Cargo.toml --bin bench_h1_time -- --check

# Measure.
cargo run --release --manifest-path ecosystem-bench/bench-h1/Cargo.toml --bin bench_h1_time -- \
  --rounds 7 --json out.json
```

`--list` prints the rows and `--suites` filters them. The `_alloc` binaries take `--json`.

## How to read it

The report opens with a headline table: `fulmar` against the fastest competitor for each
operation, where a ratio under `1.00x` means `fulmar` is faster. Then come `memspan` against
SWAR, and every row for every CPU.

Compare rows within one group only. Groups that do different work ("parse only", owned
results, an async transport, standalone dynamic QPACK codecs vs connection-level dynamic QPACK)
stay out of the headline. A round under 20 ms is flagged and its group is not ranked; for Suites
1–5 a headline group is also left unranked if a ranked row allocates, while Suites 6–7 rank on
timing and report allocations on every row.

`bench-h2` optionally compiles `ls-hpack` (`v2.4.0`) when `LSHPACK_DIR` points at a checkout of
`litespeedtech/ls-hpack`. `bench-h3` builds `nghttp3` and `ls-qpack` from source via `cmake`
and `bindgen` (`cmake` and `libclang` are required).

## What the numbers cannot say

- **Nothing about a server.** There are no sockets, system calls, TLS or scheduler here, and
  parsing is a small part of a request.
- **The rows do not do equal work.** A faster parser may only check less: read the Notes.
- **Absolute times move** between runs and machines, above all on shared CI runners. Compare
  the rows of one run, and take a few percent for noise: see the spread (min..max, CV).
- **The heads are made, not captured.** The varied ones defeat the branch predictor; they do
  not reproduce any server's traffic.
- **Default builds only.** Every competitor is at the version pinned in its manifest, built as
  it comes (picohttpparser with SSE4.2 on x86-64). Nobody is given `target-cpu=native`.
