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

`no_std`-capable, panic-free protocol cores with pluggable async drivers, behind one umbrella crate.

</div>

---

## Overview

`fulmar` is the umbrella crate for the Fulmar HTTP, WebSocket, and JSON-RPC protocol family. It
re-exports the Sans-I/O protocol cores under `proto` (`http-semantics`, `formdata-proto`,
`h1-proto`, `h2-proto`, `h3-proto`, `jsonrpc-proto`, `uri-proto`, `websocket-proto`), the zero-cost tracing
shim as `trace` (`fulmar-trace`), and pluggable async drivers (`h1`, `h2`, `h3`, `reactor`,
`compio`), each behind feature flags.

```toml
# Default: std + WebSocket/H1/HTTP-semantics cores + tokio reactor driver
fulmar = "0.1"

# Reactor driver on smol with TLS and permessage-deflate
fulmar = { version = "0.1", default-features = false, features = ["smol", "tls", "deflate"] }

# Blocking HTTP/1.1 client with TLS (no async runtime)
fulmar = { version = "0.1", default-features = false, features = ["http", "blocking", "tls"] }

# Completion-I/O (compio) driver with TLS
fulmar = { version = "0.1", default-features = false, features = ["compio", "tls"] }

# Pure no_std protocol cores only (no allocator, no async runtime)
fulmar = { version = "0.1", default-features = false, features = ["h1-proto", "h2-proto", "h3-proto", "formdata", "websocket"] }
```

## Example (shape of the API)

With the default `tokio` reactor driver:

```rust,no_run
#[cfg(feature = "tokio")]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
  use fulmar::reactor::{ClientOptions, CloseCode, Message, tokio::connect};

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

Or drive the Sans-I/O cores directly (`fulmar::proto::websocket`, `fulmar::proto::h1`,
`fulmar::proto::h2`, `fulmar::proto::h3`, `fulmar::proto::formdata`,
`fulmar::proto::uri`, `fulmar::proto::http_semantics`) on any transport,
runtime, FFI boundary, or bare-metal target:

```rust,ignore
use fulmar::proto::websocket::{Connection, ConnectionConfig, connection::role};

let mut conn = Connection::new(role::Server, negotiated, ConnectionConfig::default(), now);
let mut events = conn.handle(now, &mut rx_buf)?;
while let Some(ev) = events.next() { /* handle borrowed frame/control events */ }
while let Some(n) = conn.poll_transmit(now, &mut tx_buf)? { /* write &tx_buf[..n] */ }
let next_deadline = conn.poll_timeout();
```

## Re-exported modules

| Module | Underlying crate | Feature | `no_std`? |
|--------|------------------|---------|:---------:|
| `proto::http_semantics` | [`http-semantics`] | `http-semantics` *(implied by `h1-proto` / `h2-proto` / `formdata`)* | yes |
| `proto::h1` | [`h1-proto`] | `h1-proto` *(implied by `websocket` / `h1`)* | yes |
| `proto::h2` | [`h2-proto`] | `h2-proto` *(implied by `h2`)* | yes |
| `proto::h3` | [`h3-proto`] | `h3-proto` *(implied by `h3`)* | yes |
| `proto::formdata` | [`formdata-proto`] | `formdata` | yes |
| `proto::jsonrpc` | [`jsonrpc-proto`] | `jsonrpc-proto` | yes |
| `proto::uri` | [`uri-proto`] | `uri` | yes |
| `proto::websocket` | [`websocket-proto`] | `websocket` *(default)* | yes |
| `trace` | [`fulmar-trace`] | `trace` *(default)* | yes |
| `net` | [`fulmar-net`] | `net` | std |
| `http` | [`fulmar-http`] | `http` | std |
| `h1` | [`fulmar-h1`] | `h1` | std |
| `h2` | [`fulmar-h2`] | `h2` | std |
| `h3` | [`fulmar-h3`] | `h3` | std |
| `reactor` | [`fulmar-reactor`] | `reactor` (`tokio` default, or `smol`) | std |
| `compio` | [`fulmar-compio`] | `compio` | std |

## Feature flags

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
| `jsonrpc-proto` | `proto::jsonrpc` (JSON-RPC 2.0 wire layer) | no_std |
| `uri` | `proto::uri` (`uri-proto`: RFC 3986 URIs, HTTP(S)/WS(S) endpoints, strict percent-encoding) | no_std |
| `websocket` *(default)* | `proto::websocket` + `h1-proto` (RFC 6455 / 7692 / 8441 / 9220) | no_std |
| `trace` *(default)* | `trace` (`fulmar-trace` zero-cost shim) | no_std |
| `net` | `net` (`fulmar-net` from a URI to a byte stream, implies `trace`, `std`) | std |
| `http` | `http` (`fulmar-http` pooled HTTP client and server over `fulmar-net`, `fulmar-h1`, and optionally `fulmar-h2`, implies `trace`, `std`) | std |
| `h1` | `h1` (`fulmar-h1` async HTTP/1.1 driver, implies `h1-proto`, `trace`, `std`) | std |
| `h2` | `h2` (`fulmar-h2` async HTTP/2 driver, implies `h2-proto`, `trace`, `std`, and enables `fulmar-http/h2` when `http` is enabled) | std |
| `h3` | `h3` (`fulmar-h3` async HTTP/3 driver, implies `h3-proto`, `trace`, `std`) | std |
| `reactor` | `reactor` (`fulmar-reactor` runtime-generic driver; implies `websocket`, `trace`, `std`, and enables `websocket` on `fulmar-h1` and `fulmar-http` when enabled) | std |
| `tokio` *(default)* | `reactor` + `fulmar-reactor/tokio` (and `fulmar-net/tokio`, `fulmar-h1/tokio`, `fulmar-http/tokio` when enabled) | std |
| `smol` | `reactor` + `fulmar-reactor/smol` (and `fulmar-net/smol`, `fulmar-h1/smol`, `fulmar-http/smol` when enabled) | std |
| `blocking` | blocking HTTP/1.1 client and dialer (`fulmar-net/blocking`, `fulmar-h1/blocking`, `fulmar-http/blocking`) with no async runtime | std |
| `compio` | `compio` (`fulmar-compio` thread-per-core driver, implies `websocket`, `trace`, `std`) | std |
| `tls` | `wss://` via rustls on enabled drivers (`fulmar-reactor`, `fulmar-compio`), and TLS for `fulmar-net` and `fulmar-http`; an alias of `tls-aws-lc-rs` | std |
| `tls-aws-lc-rs` | rustls with the aws-lc-rs crypto provider, on enabled drivers, `fulmar-net`, and `fulmar-http` | std |
| `tls-ring` | rustls with the ring crypto provider, on enabled drivers, `fulmar-net`, and `fulmar-http`; with both on, aws-lc-rs is chosen | std |
| `platform-roots` | the system's trust anchors for the clients of `fulmar-net`, `fulmar-http`, and `fulmar-reactor` | std |
| `deflate` | RFC 7692 permessage-deflate on `websocket-proto` and enabled drivers | no_std + alloc (core) / std (drivers) |
| `decompress` | bounded streaming `gzip`/`deflate` response decompression in `http-semantics` and `fulmar-http` | no_std (core) / std (`fulmar-http`) |
| `tracing` | forwards `tracing` instrumentation to `fulmar-trace` and enabled drivers | std |
| `assert-contracts` | opt-in panic on caller-contract violations in `websocket-proto` | no_std |

MSRV: **1.100**.

## License

`fulmar` is under the terms of both the MIT license and the Apache License
(Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[`http-semantics`]: https://crates.io/crates/http-semantics
[`formdata-proto`]: https://crates.io/crates/formdata-proto
[`jsonrpc-proto`]: https://crates.io/crates/jsonrpc-proto
[`uri-proto`]: https://crates.io/crates/uri-proto
[`h1-proto`]: https://crates.io/crates/h1-proto
[`h2-proto`]: https://crates.io/crates/h2-proto
[`h3-proto`]: https://crates.io/crates/h3-proto
[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-http`]: https://crates.io/crates/fulmar-http
[`fulmar-h1`]: https://crates.io/crates/fulmar-h1
[`fulmar-h2`]: https://crates.io/crates/fulmar-h2
[`fulmar-h3`]: https://crates.io/crates/fulmar-h3
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-compio`]: https://crates.io/crates/fulmar-compio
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
