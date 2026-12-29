# ecosystem-bench

`fulmar`'s codecs and socket drivers against libraries that do the same work. The crates here are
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

- **The codec rows say nothing about a server.** They have no sockets, system calls, TLS or
  scheduler, and parsing is a small part of a request.
- **The rows do not do equal work.** A faster parser may only check less: read the Notes.
- **Absolute times move** between runs and machines, above all on shared CI runners. Compare
  the rows of one run, and take a few percent for noise: see the spread (min..max, CV).
- **The heads are made, not captured.** The varied ones defeat the branch predictor; they do
  not reproduce any server's traffic.
- **Default builds only.** Every competitor is at the version pinned in its manifest, built as
  it comes (picohttpparser with SSE4.2 on x86-64). Nobody is given `target-cpu=native`.

## Suite 8 socket clients and servers

Suite 8 measures whole HTTP/1.1 and HTTP/2 clients and servers over loopback on Linux. Its rows
cover 400-byte replies, idle connections, a small response beside four large HTTP/2 streams,
500,000-byte bodies, client requests, and client pool scaling. All contenders receive the same
request and response body. Before measurement, the harness checks the response status, content type,
length and bytes. The retained response headers show fields added by each server. Native nginx and
nghttp2 use the runner's OpenSSL. Rust contenders use their pinned libraries. Each build artifact
contains its resolved lockfile, dependency tree and toolchain details.

A server and the load run on separate physical cores, keeping sibling threads together. Each case
uses at least five rotated rounds at saturation and at a fixed rate near one third of the slowest
contender. `h2load` drives the server rows and its individual request logs provide their fixed-rate
p50 and p99. Client rows send requests to nginx and calculate fixed-rate p50 and p99 from the clients'
own timed request intervals. p50 and p99 are reported for the fixed-rate load only. Rank uses the
median saturated total of user and system CPU time per completed exchange. `h2load --rps` schedules
requests in 10 ms batches. For server timing rows with a separate warm-up batch, `h2load` opens new connections
for the measured batch. CPU is the server process tree's user and system time, or the client's
measured user and system time, per completed exchange. Samples below 20 ms and CPU totals below two
clock ticks are excluded. Syscalls, allocations and Callgrind run separately so their instrumentation
does not affect timing. Callgrind is collected unless Fulmar leads the fastest comparable rival by
at least 5%. Results record missing tools, failed contenders and unsupported combinations.

The idle row takes a baseline process-tree PSS snapshot, opens 1,000 idle connections, and takes a
second snapshot before starting 20 busy connections. The harness checks that the idle connections
remain open during the busy load. PSS excludes kernel socket memory. The mixed row verifies four
active long streams and a whole small response on the same HTTP/2 connection, then caps only the
server-to-client IPv4 TCP traffic at 100 Mbit/s. Client acknowledgments and flow-control updates are
unshaped. Each stream has 65,535 bytes of credit and the connection has 1,048,575. The traffic shaper
has a 256 KiB burst and a 1 MiB queue. Its measured interval is 16 seconds. The result retains the
preflight, DATA bytes and elapsed time, queue and filter counters before and after each load, and the
per-request log. Client async and blocking families are ranked separately. The worker-scaling row
includes pool locking, runtime scheduling and network work. Every worker count in a series runs on
the same runner.

Use the existing workflow for build, smoke, diagnostic, measurement and recovery runs.

```sh
gh workflow run ecosystem-bench.yml --ref <branch> -f suites=suite8 -f sockets_mode=build
gh workflow run ecosystem-bench.yml --ref <branch> -f suites=suite8 -f sockets_mode=smoke -f sockets_build_run=<build-run-id>
gh workflow run ecosystem-bench.yml --ref <branch> -f suites=suite8 -f sockets_mode=diagnostics -f sockets_build_run=<build-run-id>
gh workflow run ecosystem-bench.yml --ref <branch> -f suites=suite8 -f sockets_mode=measure -f sockets_build_run=<build-run-id> -f rounds=5
gh workflow run ecosystem-bench.yml --ref <branch> -f suites=suite8 -f sockets_mode=recover -f sockets_recover_run=<original-run-id> -f sockets_recover_sha=<original-full-sha>
```

A reusable build run must have succeeded on the same branch, and its source fingerprint, architecture,
Rust toolchain and binary hashes must match. Omit `sockets_build_run` to build first in the same run.
The `sockets_cases` input accepts comma-separated rows, groups or exact cases, for example
`8a-h2-tls-c32-m100,8d-h1-plain-post`. Shell-style patterns are supported. The default `suite8`
selects everything. `check_only=true` runs the short HTTP/1.1 pilot. Normal measurement uses four
x86-64 and two arm64 Linux runner slots per case group. Each job has a 30-minute timeout.

The compact results and report are separate artifacts from compressed request logs and profiler
output. TLS uses an ephemeral local CA and leaf certificate, TLS 1.3 and `TLS_AES_128_GCM_SHA256`.
Session resumption is disabled. Private keys stay in the runner's temporary directory and are not
uploaded. Ranks compare CPU times only within one runner.

For cleartext HTTP/2 GET `/small`, nginx returns a 400-byte literal body. The `/down` route serves a
file with `sendfile` off. For POST to `/up` or `/small`, nginx consumes the complete upload and
returns a 400-byte literal through its internal response route. Other protocol and TLS configurations
serve files. Affected case and validation records carry `nginx_fixture_id` to identify the fixture.
Diagnostics check that H2 uploads receive a response only after the full request body and `END_STREAM`,
then verify the complete response. Their unranked nginx controls measure file-based and configured
response modes at one connection/64 small requests, 32 connections/2,000 small requests and 40
requests in each body direction. They retain headers, bodies, commands, outputs and durations.
Saturated and fixed-rate mixed loads use the server-port traffic shaper before profiling.

For cleartext HTTP/2 8d alone, all saturated rounds use
`max(40, min(ceil(fastest_rps), floor(20 * slowest_rps)))` requests. Fixed-rate rounds use at least
200 requests, and the same wall-time and CPU-resolution validity checks apply. The exact body-case
selectors are `8d-h2-plain-get` and `8d-h2-plain-post`.

Select the cleartext HTTP/2 rows on all six slots with this command.

```sh
gh workflow run ecosystem-bench.yml --ref <branch> -f suites=suite8 -f sockets_mode=measure -f sockets_build_run=<build-run-id> -f sockets_cases='8a-h2-plain,8b-h2,8c,8d-h2-plain,8e-h2-plain,8f-h2-plain' -f rounds=5
```

Recovery reads artifacts from a completed dispatch on the same branch and workflow. It verifies the
run ID and full SHA using the checked-out recovery script and system demanglers. Each recovered
slot/group artifact contains a sidecar compact directory and a ledger. The workflow summary lists
missing or expired pairs. Recovery excludes the 8c row. `sockets_recover_group` accepts
comma-separated exact groups, such as `8e-h1-tls,8e-h2-tls,8f-h2-tls`.
