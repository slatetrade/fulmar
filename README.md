<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-white-ink.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-dark-ink.svg">
  <img alt="Fulmar" src="https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png" height="140">
</picture>

<h1>fulmar</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**A Sans-I/O HTTP & WebSocket protocol family for Rust.**

`no_std`-capable, panic-free protocol cores with pluggable async drivers.

</div>

---

## Introduction

Fulmar splits protocol logic from I/O, mirroring the [`quinn-proto`] layering over one shared base
of HTTP rules that belong to no single version. The protocol cores ([`http-semantics`](http-semantics),
[`uri-proto`](uri-proto), [`formdata-proto`](formdata-proto), [`h1-proto`](h1-proto), [`h2-proto`](h2-proto), [`h3-proto`](h3-proto), and [`websocket-proto`](websocket-proto))
are pure state machines with **no sockets, no clocks, no threads, and no async runtime** — the
embedding application or driver supplies transport bytes, a monotonic `now`, and randomness, and
drives each connection through a small `handle` / `poll_transmit` / `poll_timeout` surface.

The same protocol cores therefore run identically under `tokio`, `smol`, [compio], bare metal
(`no_std`, even without `alloc` or native atomic CAS), WebAssembly, language FFI boundaries, or a
deterministic test harness. The [`fulmar`](fulmar) umbrella crate re-exports the protocol cores,
the zero-cost tracing shim, and opt-in async drivers behind feature flags.

## Status

**Pre-release.** The shared HTTP semantics base (`http-semantics`), the Sans-I/O protocol cores
(`uri-proto`, `h1-proto`, `h3-proto`, `websocket-proto`, `formdata-proto`), the zero-cost tracing shim (`fulmar-trace`),
the async WebSocket drivers (`fulmar-reactor` for `tokio`/`smol` and `fulmar-compio` for [compio]),
and the [`fulmar`](fulmar) umbrella crate are implemented and verified by CI (see *Correctness &
Conformance* below). The HTTP/2 protocol core (`h2-proto`) and versioned async HTTP drivers
(`fulmar-h1`, `fulmar-h2`, `fulmar-h3`) are scaffolded in the workspace and under active
development; the public API may still change before 1.0.

[compio]: https://github.com/compio-rs/compio

## The family

| Crate | Role |
|-------|------|
| [`fulmar`](fulmar) | umbrella facade re-exporting the protocol cores (`proto::*`), tracing shim (`trace`), network layer (`net`), HTTP client (`http`), and opt-in async drivers (`h1`, `h2`, `h3`, `reactor`, `compio`) |
| [`http-semantics`](http-semantics) | version-independent HTTP semantics — RFC 9110 field grammar, media types, negotiation, `HTTP-date`, `Retry-After`, safe & idempotent methods, validators, conditional & range requests, an incremental RFC 2046 multipart framer, auth, status codes (`no_std`, no-alloc capable, panic-free) |
| [`uri-proto`](uri-proto) | Sans-I/O RFC 3986 URI & URI-reference parser, HTTP(S)/WS(S) endpoints and prefix-preserving join, and strict percent-encoding (`no_std`, no-alloc capable, panic-free) |
| [`formdata-proto`](formdata-proto) | Sans-I/O `multipart/form-data` reader — RFC 7578 over `http-semantics`'s incremental RFC 2046 framer: an event stream of parts and their bytes under caller-set limits, with a contiguous and a discontiguous feed (`no_std`, no-alloc capable, panic-free) |
| [`h1-proto`](h1-proto) | Sans-I/O HTTP/1.1 connection state machine — RFC 9110 / RFC 9112 request/response, request-target parts and the §3.3 target URI, and `Tunnel` upgrades (`no_std`, no-alloc capable, panic-free) |
| [`h2-proto`](h2-proto) | Sans-I/O HTTP/2 protocol core — RFC 9113 / RFC 7541 / RFC 8441 (`no_std`, frames and HPACK also without `alloc`, panic-free; *scaffold*) |
| [`h3-proto`](h3-proto) | Sans-I/O HTTP/3 Extended-CONNECT tunnel & request/response core — RFC 9114 / RFC 9204 / RFC 9220 (`no_std`, codecs also without `alloc`, panic-free) |
| [`websocket-proto`](websocket-proto) | Sans-I/O WebSocket protocol state machines — RFC 6455 client & server, RFC 7692 permessage-deflate, RFC 8441 / RFC 9220 negotiation (`no_std`, no-alloc capable, panic-free) |
| [`fulmar-h1`](fulmar-h1) | async HTTP/1.1 driver over [`h1-proto`] (*scaffold*) |
| [`fulmar-h2`](fulmar-h2) | async HTTP/2 & RFC 8441 Extended-CONNECT driver over [`h2-proto`] (*scaffold*) |
| [`fulmar-h3`](fulmar-h3) | async HTTP/3 & RFC 9220 Extended-CONNECT driver over [`h3-proto`] (*scaffold*) |
| [`fulmar-proto`](fulmar-proto) | what the HTTP drivers share: requests, responses, fields, bodies, errors that say whether a repeat is safe, limits and timeouts, the same for every version (no I/O, no runtime) |
| [`fulmar-net`](fulmar-net) | from a URI to a byte stream: name lookup, Happy Eyeballs, TCP options, TLS, `NetStream`, `Watch`, `LazyTimer`, and the connection-pool traits (proxies and the async pool come next) |
| [`fulmar-http`](fulmar-http) | pooled async HTTP client and unified HTTP server (HTTP/1.1 and opt-in HTTP/2 with TLS, bounded response decompression, redirects, and safe single-retry semantics) over `fulmar-net`, `fulmar-h1`, and `fulmar-h2` |
| [`fulmar-reactor`](fulmar-reactor) | runtime-agnostic async h1 WebSocket driver (`tokio` & `smol` via [`fulmar-net`] and [`agnostic`]) — split-transport full duplex, `tls` / `platform-roots` / `deflate` / `tracing` |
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
- **Four portability tiers**: bare `no_std` (no allocator, stack-only; an HTTP/2 or HTTP/3
  `Connection` needs one of the other three), `no_std + alloc`,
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
| `uri` | `proto::uri` (`uri-proto`: RFC 3986 URIs, HTTP(S)/WS(S) endpoints, strict percent-encoding) | no_std |
| `websocket` *(default)* | `proto::websocket` + `h1-proto` (RFC 6455 / 7692 / 8441 / 9220) | no_std |
| `trace` *(default)* | `trace` (`fulmar-trace` zero-cost shim) | no_std |
| `net` | `net` (`fulmar-net` from a URI to a byte stream; implies `trace`, `std`) | std |
| `http` | `http` (`fulmar-http` pooled HTTP client; implies `trace`, `std`) | std |
| `h1` | `h1` (`fulmar-h1` async HTTP/1.1 driver; implies `h1-proto`, `trace`, `std`) | std |
| `h2` | `h2` (`fulmar-h2` async HTTP/2 driver; implies `h2-proto`, `trace`, `std`, and enables `fulmar-http/h2` when `http` is enabled) | std |
| `h3` | `h3` (`fulmar-h3` async HTTP/3 driver; implies `h3-proto`, `trace`, `std`) | std |
| `reactor` | `reactor` (`fulmar-reactor` runtime-generic driver; implies `websocket`, `trace`, `std`, and enables `websocket` on `fulmar-h1` and `fulmar-http` when enabled) | std |
| `tokio` *(default)* | `reactor` + `fulmar-reactor/tokio` (and `fulmar-net/tokio`, `fulmar-h1/tokio`, `fulmar-http/tokio` when enabled) | std |
| `smol` | `reactor` + `fulmar-reactor/smol` (and `fulmar-net/smol`, `fulmar-h1/smol`, `fulmar-http/smol` when enabled) | std |
| `compio` | `compio` (`fulmar-compio` thread-per-core driver; implies `websocket`, `trace`, `std`) | std |
| `tls` | `wss://` via rustls on enabled drivers (`fulmar-reactor`, `fulmar-compio`), and TLS for `fulmar-net` and `fulmar-http` | std |
| `platform-roots` | the system's trust anchors for the clients of `fulmar-net`, `fulmar-http`, and `fulmar-reactor` | std |
| `deflate` | RFC 7692 permessage-deflate on `websocket-proto` and enabled drivers | no_std + alloc (core) / std (drivers) |
| `decompress` | bounded streaming `gzip`/`deflate` response decompression in `http-semantics` and `fulmar-http` | no_std (core) / std (`fulmar-http`) |
| `tracing` | forwards `tracing` instrumentation to `fulmar-trace` and enabled drivers | std |
| `assert-contracts` | opt-in panic on caller-contract violations in `websocket-proto` | no_std |

MSRV: **1.100**.

## License

`fulmar` is under the terms of both the MIT license and the Apache License
(Version 2.0).

See [LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[`quinn-proto`]: https://docs.rs/quinn-proto
[`agnostic`]: https://crates.io/search?q=agnostic
[`fulmar`]: https://crates.io/crates/fulmar
[`http-semantics`]: https://crates.io/crates/http-semantics
[`uri-proto`]: https://crates.io/crates/uri-proto
[`formdata-proto`]: https://crates.io/crates/formdata-proto
[`h1-proto`]: https://crates.io/crates/h1-proto
[`h2-proto`]: https://crates.io/crates/h2-proto
[`h3-proto`]: https://crates.io/crates/h3-proto
[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-h1`]: https://crates.io/crates/fulmar-h1
[`fulmar-h2`]: https://crates.io/crates/fulmar-h2
[`fulmar-h3`]: https://crates.io/crates/fulmar-h3
[`fulmar-proto`]: https://crates.io/crates/fulmar-proto
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-http`]: https://crates.io/crates/fulmar-http
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-compio`]: https://crates.io/crates/fulmar-compio
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar
[docs-url]: https://docs.rs/fulmar
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
