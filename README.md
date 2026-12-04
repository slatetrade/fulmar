<div align="center">
<h1>Fulmar</h1>
</div>
<div align="center">

A Sans-I/O **HTTP & WebSocket** protocol family for Rust — `no_std`-capable, panic-free protocol cores with pluggable async drivers.

[<img alt="github" src="https://img.shields.io/badge/github-slatetrade/fulmar-8da0cb?style=for-the-badge&logo=Github" height="22">][Github-url]
[<img alt="Build" src="https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?logo=Github-Actions&style=for-the-badge" height="22">][CI-url]
[<img alt="codecov" src="https://img.shields.io/codecov/c/gh/slatetrade/fulmar?style=for-the-badge&logo=codecov" height="22">][codecov-url]

[<img alt="docs.rs" src="https://img.shields.io/badge/docs.rs-fulmar-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs" height="20">][doc-url]
[<img alt="crates.io" src="https://img.shields.io/crates/v/fulmar?style=for-the-badge&logo=rust" height="22">][crates-url]
[<img alt="crates.io" src="https://img.shields.io/crates/d/fulmar?color=critical&logo=rust&style=for-the-badge" height="22">][crates-url]
<img alt="license" src="https://img.shields.io/badge/License-Apache%202.0/MIT-blue.svg?style=for-the-badge&fontColor=white&logoColor=f5c076&logo=data:image/svg+xml;base64,PCFET0NUWVBFIHN2ZyBQVUJMSUMgIi0vL1czQy8vRFREIFNWRyAxLjEvL0VOIiAiaHR0cDovL3d3dy53My5vcmcvR3JhcGhpY3MvU1ZHLzEuMS9EVEQvc3ZnMTEuZHRkIj4KDTwhLS0gVXBsb2FkZWQgdG86IFNWRyBSZXBvLCB3d3cuc3ZncmVwby5jb20sIFRyYW5zZm9ybWVkIGJ5OiBTVkcgUmVwbyBNaXhlciBUb29scyAtLT4KPHN2ZyBmaWxsPSIjZmZmZmZmIiBoZWlnaHQ9IjgwMHB4IiB3aWR0aD0iODAwcHgiIHZlcnNpb249IjEuMSIgaWQ9IkNhcGFfMSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiB4bWxuczp4bGluaz0iaHR0cDovL3d3dy53My5vcmcvMTk5OS94bGluayIgdmlld0JveD0iMCAwIDI3Ni43MTUgMjc2LjcxNSIgeG1sOnNwYWNlPSJwcmVzZXJ2ZSIgc3Ryb2tlPSIjZmZmZmZmIj4KDTxnIGlkPSJTVkdSZXBvX2JnQ2FycmllciIgc3Ryb2tlLXdpZHRoPSIwIi8+Cg08ZyBpZD0iU1ZHUmVwb190cmFjZXJDYXJyaWVyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz4KDTxnIGlkPSJTVkdSZXBvX2ljb25DYXJyaWVyIj4gPGc+IDxwYXRoIGQ9Ik0xMzguMzU3LDBDNjIuMDY2LDAsMCw2Mi4wNjYsMCwxMzguMzU3czYyLjA2NiwxMzguMzU3LDEzOC4zNTcsMTM4LjM1N3MxMzguMzU3LTYyLjA2NiwxMzguMzU3LTEzOC4zNTcgUzIxNC42NDgsMCwxMzguMzU3LDB6IE0xMzguMzU3LDI1OC43MTVDNzEuOTkyLDI1OC43MTUsMTgsMjA0LjcyMywxOCwxMzguMzU3UzcxLjk5MiwxOCwxMzguMzU3LDE4IHMxMjAuMzU3LDUzLjk5MiwxMjAuMzU3LDEyMC4zNTdTMjA0LjcyMywyNTguNzE1LDEzOC4zNTcsMjU4LjcxNXoiLz4gPHBhdGggZD0iTTE5NC43OTgsMTYwLjkwM2MtNC4xODgtMi42NzctOS43NTMtMS40NTQtMTIuNDMyLDIuNzMyYy04LjY5NCwxMy41OTMtMjMuNTAzLDIxLjcwOC0zOS42MTQsMjEuNzA4IGMtMjUuOTA4LDAtNDYuOTg1LTIxLjA3OC00Ni45ODUtNDYuOTg2czIxLjA3Ny00Ni45ODYsNDYuOTg1LTQ2Ljk4NmMxNS42MzMsMCwzMC4yLDcuNzQ3LDM4Ljk2OCwyMC43MjMgYzIuNzgyLDQuMTE3LDguMzc1LDUuMjAxLDEyLjQ5NiwyLjQxOGM0LjExOC0yLjc4Miw1LjIwMS04LjM3NywyLjQxOC0xMi40OTZjLTEyLjExOC0xNy45MzctMzIuMjYyLTI4LjY0NS01My44ODItMjguNjQ1IGMtMzUuODMzLDAtNjQuOTg1LDI5LjE1Mi02NC45ODUsNjQuOTg2czI5LjE1Miw2NC45ODYsNjQuOTg1LDY0Ljk4NmMyMi4yODEsMCw0Mi43NTktMTEuMjE4LDU0Ljc3OC0zMC4wMDkgQzIwMC4yMDgsMTY5LjE0NywxOTguOTg1LDE2My41ODIsMTk0Ljc5OCwxNjAuOTAzeiIvPiA8L2c+IDwvZz4KDTwvc3ZnPg==" height="22">

</div>

## Introduction

Fulmar splits protocol logic from I/O, mirroring the [`quinn-proto`] layering over one shared base
of HTTP rules that belong to no single version. The protocol cores ([`http-semantics`](http-semantics),
[`formdata-proto`](formdata-proto), [`h1-proto`](h1-proto), [`h2-proto`](h2-proto), [`h3-proto`](h3-proto), and [`websocket-proto`](websocket-proto))
are pure state machines with **no sockets, no clocks, no threads, and no async runtime** — the
embedding application or driver supplies transport bytes, a monotonic `now`, and randomness, and
drives each connection through a small `handle` / `poll_transmit` / `poll_timeout` surface.

The same protocol cores therefore run identically under `tokio`, `smol`, [compio], bare metal
(`no_std`, even without `alloc` or native atomic CAS), WebAssembly, language FFI boundaries, or a
deterministic test harness. The [`fulmar`](fulmar) umbrella crate re-exports the protocol cores,
the zero-cost tracing shim, and opt-in async drivers behind feature flags.

## Status

**Pre-release.** The shared HTTP semantics base (`http-semantics`), the Sans-I/O protocol cores
(`h1-proto`, `h3-proto`, `websocket-proto`, `formdata-proto`), the zero-cost tracing shim (`fulmar-trace`),
the async WebSocket drivers (`fulmar-reactor` for `tokio`/`smol` and `fulmar-compio` for [compio]),
and the [`fulmar`](fulmar) umbrella crate are implemented and verified by CI (see *Correctness &
Conformance* below). The HTTP/2 protocol core (`h2-proto`) and versioned async HTTP drivers
(`fulmar-h1`, `fulmar-h2`, `fulmar-h3`) are scaffolded in the workspace and under active
development; the public API may still change before 1.0.

[compio]: https://github.com/compio-rs/compio

## The family

| Crate | Role |
|-------|------|
| [`fulmar`](fulmar) | umbrella facade re-exporting the protocol cores (`proto::*`), tracing shim (`trace`), and opt-in async drivers (`h1`, `h2`, `h3`, `reactor`, `compio`) |
| [`http-semantics`](http-semantics) | version-independent HTTP semantics — RFC 9110 field grammar, media types, negotiation, `HTTP-date`, `Retry-After`, safe & idempotent methods, validators, conditional & range requests, an incremental RFC 2046 multipart framer, auth, status codes (`no_std`, no-alloc capable, panic-free) |
| [`formdata-proto`](formdata-proto) | Sans-I/O `multipart/form-data` reader — RFC 7578 over `http-semantics`'s incremental RFC 2046 framer: an event stream of parts and their bytes under caller-set limits, with a contiguous and a discontiguous feed (`no_std`, no-alloc capable, panic-free) |
| [`h1-proto`](h1-proto) | Sans-I/O HTTP/1.1 connection state machine — RFC 9110 / RFC 9112 request/response, request-target parts and the §3.3 target URI, and `Tunnel` upgrades (`no_std`, no-alloc capable, panic-free) |
| [`h2-proto`](h2-proto) | Sans-I/O HTTP/2 protocol core — RFC 9113 / RFC 7541 / RFC 8441 (`no_std`, no-alloc capable, panic-free; *scaffold*) |
| [`h3-proto`](h3-proto) | Sans-I/O HTTP/3 Extended-CONNECT tunnel & request/response core — RFC 9114 / RFC 9204 / RFC 9220 (`no_std`, no-alloc capable, panic-free) |
| [`websocket-proto`](websocket-proto) | Sans-I/O WebSocket protocol state machines — RFC 6455 client & server, RFC 7692 permessage-deflate, RFC 8441 / RFC 9220 negotiation (`no_std`, no-alloc capable, panic-free) |
| [`fulmar-h1`](fulmar-h1) | async HTTP/1.1 driver over [`h1-proto`] (*scaffold*) |
| [`fulmar-h2`](fulmar-h2) | async HTTP/2 & RFC 8441 Extended-CONNECT driver over [`h2-proto`] (*scaffold*) |
| [`fulmar-h3`](fulmar-h3) | async HTTP/3 & RFC 9220 Extended-CONNECT driver over [`h3-proto`] (*scaffold*) |
| [`fulmar-reactor`](fulmar-reactor) | runtime-agnostic async h1 WebSocket driver (`tokio` & `smol` via [`agnostic`]) — split-transport full duplex, `tls` / `deflate` / `tracing` |
| [`fulmar-compio`](fulmar-compio) | [compio] (thread-per-core: io_uring / IOCP / kqueue) async h1 WebSocket driver — client + server, `tls` / `deflate` / `tracing` |
| [`fulmar-trace`](fulmar-trace) | zero-cost tracing shim (`no_std`) |

## Features

- **Shared HTTP semantics (`http-semantics`)**: RFC 9110 field grammar, media types and `Accept`
  weight selection, `HTTP-date`, `Retry-After`, RFC 9110 §9.2's safe and idempotent method
  properties, ETags and validators, conditional and range requests, authentication
  challenges/credentials, and status vocabulary — implemented once and inherited by every wire
  protocol.
- **Complete Sans-I/O protocol cores**: `h1-proto` (full HTTP/1.1 connection FSM with atomic
  upgrade handover, the request-target's parts and RFC 9112 §3.3's target URI), `websocket-proto`
  (RFC 6455 framing and close handshake, RFC 7692 permessage-deflate, lending-iterator in-place
  unmasking, bounded `Connection` slab sizing), and `h3-proto` (QUIC varints, static-table QPACK,
  Extended-CONNECT tunnel and request/response streams).
- **A `multipart/form-data` reader (`formdata-proto`)**: RFC 7578 over the incremental RFC 2046
  framer in `http-semantics`. Each part's `name`, `filename` and `Content-Type` are read, with a
  raw and a decoded view of names and filenames, under caller-set limits on parts, head bytes and
  body bytes. A caller that keeps its input in one buffer and a caller whose inputs are separate
  buffers each have a feed, and no payload byte is copied.
- **Panic-free by construction**: `forbid(unsafe_code)` paired with a crate-wide panic-freedom
  clippy lint wall (`deny(clippy::panic, clippy::unwrap_used, clippy::indexing_slicing, ...)`) and
  release-mode `no-panic` link-time proofs over opaque `black_box` inputs.
- **Four portability tiers**: bare `no_std` (no allocator, stack-only), `no_std + alloc`,
  `no_std + no-atomic` (via `portable-atomic` for targets without native atomic CAS such as
  Cortex-M0+ / `thumbv6m`), and `std`.
- **Pluggable async drivers**: [`fulmar-reactor`](fulmar-reactor) (caller-driven split full-duplex
  over `tokio` or `smol` with no background tasks) and [`fulmar-compio`](fulmar-compio)
  (completion-I/O thread-per-core), both with optional `tls` (rustls) and `deflate`.

## Correctness & Conformance

Every protocol core is backed by automated conformance, differential, and documentation gates in CI:

- **Autobahn TestSuite**: full client and server conformance runs (including sections 1–9 and the
  §12/§13 permessage-deflate suites) in `.github/workflows/autobahn.yml`.
- **Differential & adversarial corpora**: `auth-corpus` (935,032 RFC 9110 §11 records with SHA-256
  verdict pinning), `coding-corpus` (245,049 transfer-coding records across independent readers),
  `handshake-corpus`, plus `h1-proto` `httparse` differential, request-smuggling, and
  arbitrary-split proptests.
- **Link-time panic-freedom proofs**: release `no-panic` suites across all five pure cores (with
  fat LTO where required), paired with must-fail `test-no-panic-lie` controls, `assert-contracts`
  link verification, and `xtask shim-check`.
- **Miri, fuzzing & cross-target checks**: `xtask miri-test` on all five pure cores, bounded
  `cargo-fuzz` smoke suites for `websocket-proto` and `h3-proto`, and embedded/WASM `no_std`
  target checks (`thumbv7em-none-eabihf`, `thumbv6m-none-eabi`, `wasm32-unknown-unknown`).
- **Verbatim spec & documentation gates**: `xtask quote-check` checks every RFC quotation and ABNF
  production verbatim against cached RFC texts; `xtask doc-check --require-all` verifies private
  intra-doc links across every workspace crate and tracks documented-item continuity snapshots.

## Example (shape of the API)

Using the umbrella crate with the default `tokio` reactor driver:

```rust,no_run
use fulmar::reactor::{ClientOptions, CloseCode, Message, tokio::connect};

async fn run() -> Result<(), Box<dyn std::error::Error>> {
  let (mut ws, response) =
    connect("ws://127.0.0.1:9001/chat", ClientOptions::new().with_subprotocols(["chat"])).await?;
  println!("subprotocol: {:?}", response.subprotocol());

  ws.send_text("hello").await?;
  while let Some(message) = ws.next().await {
    match message? {
      Message::Text(text) => println!("text: {text}"),
      Message::Binary(data) => println!("{} bytes", data.len()),
    }
    break;
  }
  ws.close(CloseCode::Normal, "done").await?;
  Ok(())
}
```

Or embedding the Sans-I/O protocol cores directly (`fulmar::proto::*`):

```rust,ignore
use fulmar::proto::websocket::{Connection, ConnectionConfig, connection::role};

let mut conn = Connection::new(role::Server, negotiated, ConnectionConfig::default(), now);

// The driver loop: feed inbound bytes, drain events and outbound frames, arm the deadline.
let mut events = conn.handle(now, &mut rx_buf)?;
while let Some(ev) = events.next() { /* borrowed text/binary/ping/close events */ }
while let Some(n) = conn.poll_transmit(now, &mut tx_buf)? { /* send &tx_buf[..n] */ }
let next_deadline = conn.poll_timeout();
```

## Feature flags (`fulmar` umbrella crate)

| Flag | What it enables | `std`? |
|------|-----------------|:------:|
| `std` *(default)* | `std` tier for enabled protocol cores | std |
| `alloc` | `no_std` + `alloc` heap tier for enabled cores | no_std |
| `no-atomic` | `no_std` heap tier via `portable-atomic` for targets without native atomic CAS | no_std |
| `http-semantics` | `proto::http_semantics` (RFC 9110 shared semantics) | no_std |
| `h1-proto` | `proto::h1` + `http-semantics` (RFC 9110 / 9112) | no_std |
| `h2-proto` | `proto::h2` + `http-semantics` (RFC 9113 / 7541 / 8441) | no_std |
| `h3-proto` | `proto::h3` (RFC 9114 / 9204 / 9220) | no_std |
| `formdata` | `proto::formdata` + `http-semantics` (RFC 7578 / 2046) | no_std |
| `websocket` *(default)* | `proto::websocket` + `h1-proto` (RFC 6455 / 7692 / 8441 / 9220) | no_std |
| `trace` *(default)* | `trace` (`fulmar-trace` zero-cost shim) | no_std |
| `h1` | `h1` (`fulmar-h1` async HTTP/1.1 driver; implies `h1-proto`, `trace`, `std`) | std |
| `h2` | `h2` (`fulmar-h2` async HTTP/2 driver; implies `h2-proto`, `trace`, `std`) | std |
| `h3` | `h3` (`fulmar-h3` async HTTP/3 driver; implies `h3-proto`, `trace`, `std`) | std |
| `reactor` | `reactor` (`fulmar-reactor` runtime-generic driver; implies `websocket`, `trace`, `std`) | std |
| `tokio` *(default)* | `reactor` + `fulmar-reactor/tokio` | std |
| `smol` | `reactor` + `fulmar-reactor/smol` | std |
| `compio` | `compio` (`fulmar-compio` thread-per-core driver; implies `websocket`, `trace`, `std`) | std |
| `tls` | `wss://` via rustls on enabled drivers (`fulmar-reactor`, `fulmar-compio`) | std |
| `deflate` | RFC 7692 permessage-deflate on `websocket-proto` and enabled drivers | no_std + alloc (core) / std (drivers) |
| `tracing` | forwards `tracing` instrumentation to `fulmar-trace` and enabled drivers | std |
| `assert-contracts` | opt-in panic on caller-contract violations in `websocket-proto` | no_std |

MSRV: **1.95**.

## License

`fulmar` is under the terms of both the MIT license and the Apache License
(Version 2.0).

See [LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[`quinn-proto`]: https://docs.rs/quinn-proto
[`agnostic`]: https://crates.io/search?q=agnostic
[`fulmar`]: https://crates.io/crates/fulmar
[`http-semantics`]: https://crates.io/crates/http-semantics
[`formdata-proto`]: https://crates.io/crates/formdata-proto
[`h1-proto`]: https://crates.io/crates/h1-proto
[`h2-proto`]: https://crates.io/crates/h2-proto
[`h3-proto`]: https://crates.io/crates/h3-proto
[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-h1`]: https://crates.io/crates/fulmar-h1
[`fulmar-h2`]: https://crates.io/crates/fulmar-h2
[`fulmar-h3`]: https://crates.io/crates/fulmar-h3
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-compio`]: https://crates.io/crates/fulmar-compio
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[Github-url]: https://github.com/slatetrade/fulmar/
[CI-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar/
[doc-url]: https://docs.rs/fulmar
[crates-url]: https://crates.io/crates/fulmar
