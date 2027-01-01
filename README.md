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

**A Sans-I/O HTTP, WebSocket, and JSON-RPC protocol family for Rust.**

`no_std`-capable, panic-free protocol cores with pluggable async and blocking drivers.

</div>

---

## Introduction

Fulmar splits HTTP, WebSocket, and JSON-RPC protocol logic from I/O, mirroring the [`quinn-proto`]
layering over one shared base of version-independent HTTP rules. Its protocol cores
([`http-semantics`](http-semantics), [`uri-proto`](uri-proto), [`formdata-proto`](formdata-proto),
[`h1-proto`](h1-proto), [`h2-proto`](h2-proto), [`websocket-proto`](websocket-proto), and
[`jsonrpc-proto`](jsonrpc-proto)) are pure state machines with **no sockets, no clocks, no threads,
and no async runtime** — the embedding application or driver supplies transport bytes, a monotonic
clock, and randomness.

Above the cores, Fulmar provides a shared HTTP type crate ([`fulmar-proto`](fulmar-proto)), a
network and connection-pooling layer ([`fulmar-net`](fulmar-net)), versioned HTTP/1.1 and HTTP/2
drivers ([`fulmar-h1`](fulmar-h1), [`fulmar-h2`](fulmar-h2)), one unified pooled client and server
([`fulmar-http`](fulmar-http)), and WebSocket drivers for `tokio`/`smol`
([`fulmar-reactor`](fulmar-reactor)) and [compio] ([`fulmar-compio`](fulmar-compio)). The
[`fulmar`](fulmar) umbrella crate re-exports the family behind feature flags.

New to Fulmar? See the [first-page walkthrough in `fulmar-http`](fulmar-http/README.md) and the
[Coming from hyper and reqwest](guides/coming-from-hyper-and-reqwest.md) guide.

## First-release scope and what it does not include

**Pre-release (public API may still change before 1.0).** The first release ships HTTP/1.1, HTTP/2,
WebSocket (over HTTP/1.1 and HTTP/2 Extended CONNECT), JSON-RPC 2.0 wire codecs, `multipart/form-data`
reading, RFC 3986 URIs, and shared HTTP semantics.

What the first release deliberately does **not** include:

- **No HTTP/3 in the first release.** HTTP/3 lives in the workspace as work in progress and is not
  part of the first release.
- **Crates pinned on rustls 0.24 pre-release (`fulmar-tls`, `fulmar-net`, `fulmar-reactor`,
  `fulmar-http`)** remain `publish = false` until rustls 0.24.0 is stable.
- **No automatic redirects by default** (`ClientOptions::with_redirects(0)`), **no cookie jar**,
  and **no web router, middleware, or templating framework**.
- **No `br` (Brotli) or `zstd` response decompression** (the optional `decompress` feature decodes
  `gzip` and `deflate` under bounded expansion limits).
- **No HTTP/2 server push** (`PUSH_PROMISE` is refused) and **no SOCKS proxy support** (HTTP
  `CONNECT` and forward proxies only).

[compio]: https://github.com/compio-rs/compio

## The family

| Crate | Role |
|-------|------|
| [`fulmar`](fulmar) | umbrella facade re-exporting the protocol cores (`proto::*`), tracing shim (`trace`), network layer (`net`), HTTP client/server (`http`), and opt-in drivers (`h1`, `h2`, `reactor`, `compio`) |
| [`http-semantics`](http-semantics) | version-independent HTTP semantics — RFC 9110 field grammar, media types, negotiation, `HTTP-date`, `Retry-After`, safe & idempotent methods, validators, conditional & range requests, an incremental RFC 2046 multipart framer, auth, status codes, and bounded `gzip`/`deflate` decoding (`no_std`, no-alloc capable, panic-free) |
| [`uri-proto`](uri-proto) | Sans-I/O RFC 3986 URI & URI-reference parser, reference resolution, normalisation, HTTP(S)/WS(S) endpoints and prefix-preserving join, and strict percent-encoding (`no_std`, no-alloc capable, zero-dependency, panic-free) |
| [`formdata-proto`](formdata-proto) | Sans-I/O `multipart/form-data` reader — RFC 7578 over `http-semantics`'s incremental RFC 2046 framer: an event stream of parts and their bytes under caller-set limits, with a contiguous and a discontiguous feed (`no_std`, no-alloc capable, panic-free) |
| [`h1-proto`](h1-proto) | Sans-I/O HTTP/1.1 connection state machine — RFC 9110 / RFC 9112 request/response, request-target parts and the §3.3 target URI, and `Tunnel` upgrades (`no_std`, no-alloc capable, panic-free) |
| [`h2-proto`](h2-proto) | Sans-I/O HTTP/2 protocol core — RFC 9113 / RFC 7541 / RFC 8441 / RFC 9218 (`no_std`, frames and HPACK also without `alloc`, panic-free) |
| [`websocket-proto`](websocket-proto) | Sans-I/O WebSocket protocol state machines — RFC 6455 client & server, RFC 7692 permessage-deflate, RFC 8441 negotiation, and buffered opening handshake helpers (`no_std`, no-alloc capable, panic-free) |
| [`jsonrpc-proto`](jsonrpc-proto) | Sans-I/O JSON-RPC 2.0 wire layer — zero-DOM envelope classifier, request/success/error encoders, HTTP reply helpers, batch correlation, and pluggable codecs (`no_std` bare or `alloc`) |
| [`fulmar-proto`](fulmar-proto) | shared HTTP driver types: requests, responses, fields, streaming bodies, errors with `RetryClass`, limits, timeouts, and the pure pool state machine (no I/O, no runtime) |
| [`fulmar-tls`](fulmar-tls) | Sans-I/O TLS 1.2 / 1.3 record layer on rustls 0.24 (*waits for rustls 0.24 stable to publish*) |
| [`fulmar-net`](fulmar-net) | name lookup, Happy Eyeballs, TCP options, HTTP `CONNECT`/forward proxies, TLS (`TlsClient`/`TlsServer`), async & blocking `NetStream`, and `ClientPool` (*waits for rustls 0.24 stable to publish*) |
| [`fulmar-h1`](fulmar-h1) | Sans-I/O HTTP/1.1 connection engines plus caller-driven async (`tokio`/`smol`) and blocking client drivers over [`h1-proto`] |
| [`fulmar-h2`](fulmar-h2) | Sans-I/O HTTP/2 connection engine plus async (`tokio`/`smol`) HTTP/2 and RFC 8441 Extended-CONNECT driver over [`h2-proto`] |
| [`fulmar-http`](fulmar-http) | pooled async & blocking HTTP client and unified HTTP/1.1 + HTTP/2 server (`serve`, TLS, graceful drain, bounded decompression, redirects, safe single-retry semantics, and one-port WebSocket upgrade) (*waits for rustls 0.24 stable to publish*) |
| [`fulmar-reactor`](fulmar-reactor) | runtime-agnostic caller-driven async HTTP/1.1 WebSocket driver (`tokio` & `smol`) — split full duplex, `tls` / `platform-roots` / `deflate` / `tracing` (*waits for rustls 0.24 stable to publish*) |
| [`fulmar-compio`](fulmar-compio) | [compio] (thread-per-core: io_uring / IOCP / kqueue) async HTTP/1.1 WebSocket driver — client + server, `tls` / `deflate` / `tracing` |
| [`fulmar-jsonrpc`](fulmar-jsonrpc) | JSON-RPC 2.0 entry point for Fulmar's drivers (re-exports core `jsonrpc-proto` vocabulary in this release) |
| [`fulmar-trace`](fulmar-trace) | optional `tracing` shim (`no_std`, compiles out when disabled) |

## Features

- **Shared HTTP semantics (`http-semantics`)**: RFC 9110 field grammar, media types and `Accept`
  weight selection, `HTTP-date`, `Retry-After`, RFC 9110 §9.2's safe and idempotent method
  properties, ETags and validators, conditional and range requests, authentication
  challenges/credentials, bounded `gzip`/`deflate` decoding, and status vocabulary — implemented
  once and inherited by every wire protocol.
- **Sans-I/O protocol cores**: `h1-proto` (HTTP/1.1 connection FSM with atomic upgrade handover,
  request-target parts, and RFC 9112 §3.3 target URI), `h2-proto` (HTTP/2 framing, HPACK,
  multiplexing, flow control, RFC 8441 Extended CONNECT, RFC 9218 Extensible Priority, and
  caller-allocator memory budgets), `websocket-proto` (RFC 6455 framing and close handshake,
  RFC 7692 permessage-deflate, lending-iterator in-place unmasking), `uri-proto` (strict RFC 3986
  parsing, resolution, normalisation, and percent-encoding), `formdata-proto` (RFC 7578 reader),
  and `jsonrpc-proto` (zero-DOM JSON-RPC 2.0 wire layer).
- **Panic-free by construction**: `forbid(unsafe_code)` paired with a crate-wide panic-freedom
  clippy lint wall (`deny(clippy::panic, clippy::unwrap_used, clippy::indexing_slicing, ...)`) and
  release-mode `no-panic` link-time proofs over opaque `black_box` inputs across the pure cores.
- **Four portability tiers**: bare `no_std` (no allocator, stack-only; an HTTP/2 `Connection`
  needs one of the heap tiers), `no_std + alloc`, `no_std + no-atomic` (via `portable-atomic` for
  targets without native atomic CAS such as Cortex-M0+ / `thumbv6m`), and `std`.
- **Pluggable async and blocking drivers**: unified HTTP/1.1 + HTTP/2 client and server
  ([`fulmar-http`](fulmar-http)), blocking HTTP/1.1 client with no async runtime, caller-driven
  split full-duplex WebSocket on `tokio`/`smol` ([`fulmar-reactor`](fulmar-reactor)), and
  completion-I/O thread-per-core WebSocket ([`fulmar-compio`](fulmar-compio)).

## Correctness & Conformance

Every protocol core and driver is backed by automated conformance, differential, and documentation
gates in CI:

- **Autobahn TestSuite**: full client and server WebSocket conformance runs (sections 1–9 and
  §12/§13 permessage-deflate) across `websocket-proto`, `fulmar-reactor`, `fulmar-compio`,
  `fulmar-h2`, and `fulmar-http` in `.github/workflows/autobahn.yml`.
- **HTTP/2 Conformance & Interop**: `h2spec` and cross-implementation interoperability tests
  against `curl`, `hyper`, and `nghttp2`.
- **Differential & adversarial corpora**: `auth-corpus` (935,032 RFC 9110 §11 records with SHA-256
  verdict pinning), `coding-corpus` (245,049 transfer-coding records across independent readers),
  `handshake-corpus`, plus `h1-proto` `httparse` differential, request-smuggling, and
  arbitrary-split proptests.
- **Link-time panic-freedom proofs**: release `no-panic` suites across the pure cores (with fat
  LTO where required), paired with must-fail `test-no-panic-lie` controls, `assert-contracts` link
  verification, and `xtask shim-check`.
- **Miri, Loom, fuzzing & cross-target checks**: `xtask miri-test` on the pure cores, Loom
  concurrency models on `fulmar-proto`, `fulmar-net`, `fulmar-h1`, and `fulmar-h2`, bounded
  `cargo-fuzz` smoke suites, and embedded/WASM `no_std` target checks (`thumbv7em-none-eabihf`,
  `thumbv6m-none-eabi`, `wasm32-unknown-unknown`).
- **Verbatim spec & documentation gates**: `xtask quote-check` checks every RFC quotation and ABNF
  production verbatim against cached RFC texts; `xtask doc-check --require-all` verifies private
  intra-doc links across every workspace crate and tracks documented-item continuity snapshots.

## Examples & Guides

- [Coming from hyper and reqwest](guides/coming-from-hyper-and-reqwest.md): API mapping and
  deliberate design differences.
- Compiled examples in [`fulmar-http/examples/`](fulmar-http/examples):
  - `http-client`: pooled async client with explicit timeouts, limits, and safe retry rules
  - `http-blocking-client`: blocking HTTP/1.1 client with no async runtime
  - `http-server`: unified HTTP/1.1 + HTTP/2 server using `serve` with limits and graceful drain
  - `http-tls`: end-to-end TLS client and server with ALPN negotiation
  - `http-pool`: configuring `PoolLimits`, `Lane::Urgent`, and inspecting `PoolStats`
  - `http-streaming`: streaming uploads (`Body::channel`), streaming responses (`BodyWriter`), and trailers
  - `http-websocket`: one-port HTTP + WebSocket server (`Responder::into_websocket`) and client
  - `signed_api`: signed API client preserving exact target and header wire bytes

## Quick Example (HTTP client)

```rust,no_run
use fulmar::http::{ClientOptions, Request, tokio::ClientHandle};
use std::time::Duration;

async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let client = ClientHandle::new(
    ClientOptions::new().with_total_timeout(Duration::from_secs(10)),
  )?;
  let response = client
    .send_request(Request::get("https://example.com/status")?)
    .await?;
  let status = response.status();
  let body = response.into_body().collect(4 * 1024 * 1024).await?;
  println!("{status}: {} bytes", body.len());
  Ok(())
}
```

Or embed the Sans-I/O protocol cores directly (`fulmar::proto::*`):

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
| `h2-proto` | `proto::h2` + `http-semantics` (RFC 9113 / 7541 / 8441 / 9218) | no_std |
| `formdata` | `proto::formdata` + `http-semantics` (RFC 7578 / 2046) | no_std |
| `jsonrpc-proto` | `proto::jsonrpc` (JSON-RPC 2.0 wire layer) | no_std |
| `uri` | `proto::uri` (`uri-proto`: RFC 3986 URIs, HTTP(S)/WS(S) endpoints, strict percent-encoding) | no_std |
| `websocket` *(default)* | `proto::websocket` + `h1-proto` (RFC 6455 / 7692 / 8441) | no_std |
| `trace` *(default)* | `trace` (`fulmar-trace` optional tracing shim) | no_std |
| `net` | `net` (`fulmar-net` dialling, TLS, proxies, and connection pool; implies `trace`, `std`) | std |
| `http` | `http` (`fulmar-http` pooled HTTP client and server; implies `trace`, `std`) | std |
| `h1` | `h1` (`fulmar-h1` HTTP/1.1 engine and driver; implies `h1-proto`, `trace`, `std`) | std |
| `h2` | `h2` (`fulmar-h2` HTTP/2 driver; implies `h2-proto`, `trace`, `std`, and enables `fulmar-http/h2` when `http` is enabled) | std |
| `reactor` | `reactor` (`fulmar-reactor` runtime-generic WebSocket driver; implies `websocket`, `trace`, `std`, and enables `websocket` on `fulmar-h1` and `fulmar-http` when enabled) | std |
| `tokio` *(default)* | `reactor` + `fulmar-reactor/tokio` (and `fulmar-net/tokio`, `fulmar-h1/tokio`, `fulmar-h2/tokio`, `fulmar-http/tokio` when enabled) | std |
| `smol` | `reactor` + `fulmar-reactor/smol` (and `fulmar-net/smol`, `fulmar-h1/smol`, `fulmar-h2/smol`, `fulmar-http/smol` when enabled) | std |
| `blocking` | blocking HTTP/1.1 client and dialer (`fulmar-net/blocking`, `fulmar-h1/blocking`, `fulmar-http/blocking`) with no async runtime | std |
| `compio` | `compio` (`fulmar-compio` thread-per-core WebSocket driver; implies `websocket`, `trace`, `std`) | std |
| `tls` | rustls (`aws-lc-rs`) for enabled drivers, `fulmar-net`, and `fulmar-http` | std |
| `tls-aws-lc-rs` | rustls with the `aws-lc-rs` crypto provider | std |
| `tls-ring` | rustls with the `ring` crypto provider (with both enabled, `aws-lc-rs` wins) | std |
| `platform-roots` | system trust anchors for `fulmar-net`, `fulmar-http`, and `fulmar-reactor` clients | std |
| `deflate` | RFC 7692 permessage-deflate on `websocket-proto` and enabled drivers | no_std + alloc (core) / std (drivers) |
| `decompress` | bounded streaming `gzip`/`deflate` response decompression in `http-semantics` and `fulmar-http` | no_std (core) / std (`fulmar-http`) |
| `tracing` | forwards `tracing` instrumentation to `fulmar-trace` and enabled drivers | std |
| `assert-contracts` | opt-in panic on caller-contract violations in `websocket-proto` | no_std |
| `memspan` | SIMD scanning in `http-semantics` and `h1-proto` via `memspan` | no_std |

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
[`jsonrpc-proto`]: https://crates.io/crates/jsonrpc-proto
[`h1-proto`]: https://crates.io/crates/h1-proto
[`h2-proto`]: https://crates.io/crates/h2-proto
[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-h1`]: https://crates.io/crates/fulmar-h1
[`fulmar-h2`]: https://crates.io/crates/fulmar-h2
[`fulmar-proto`]: https://crates.io/crates/fulmar-proto
[`fulmar-tls`]: https://crates.io/crates/fulmar-tls
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-http`]: https://crates.io/crates/fulmar-http
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-compio`]: https://crates.io/crates/fulmar-compio
[`fulmar-jsonrpc`]: https://crates.io/crates/fulmar-jsonrpc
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
