<div align="center">
<h1>Fulmar</h1>
</div>
<div align="center">

A Sans-I/O **HTTP & WebSocket** protocol family for Rust — `no_std`-capable, panic-free protocol cores with pluggable async drivers, behind one umbrella crate.

[<img alt="github" src="https://img.shields.io/badge/github-slatetrade/fulmar-8da0cb?style=for-the-badge&logo=Github" height="22">][Github-url]
[<img alt="Build" src="https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?logo=Github-Actions&style=for-the-badge" height="22">][CI-url]
[<img alt="codecov" src="https://img.shields.io/codecov/c/gh/slatetrade/fulmar?style=for-the-badge&logo=codecov" height="22">][codecov-url]

[<img alt="docs.rs" src="https://img.shields.io/badge/docs.rs-fulmar-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs" height="20">][doc-url]
[<img alt="crates.io" src="https://img.shields.io/crates/v/fulmar?style=for-the-badge&logo=rust" height="22">][crates-url]
[<img alt="crates.io" src="https://img.shields.io/crates/d/fulmar?color=critical&logo=rust&style=for-the-badge" height="22">][crates-url]
<img alt="license" src="https://img.shields.io/badge/License-Apache%202.0/MIT-blue.svg?style=for-the-badge&fontColor=white&logoColor=f5c076&logo=data:image/svg+xml;base64,PCFET0NUWVBFIHN2ZyBQVUJMSUMgIi0vL1czQy8vRFREIFNWRyAxLjEvL0VOIiAiaHR0cDovL3d3dy53My5vcmcvR3JhcGhpY3MvU1ZHLzEuMS9EVEQvc3ZnMTEuZHRkIj4KDTwhLS0gVXBsb2FkZWQgdG86IFNWRyBSZXBvLCB3d3cuc3ZncmVwby5jb20sIFRyYW5zZm9ybWVkIGJ5OiBTVkcgUmVwbyBNaXhlciBUb29scyAtLT4KPHN2ZyBmaWxsPSIjZmZmZmZmIiBoZWlnaHQ9IjgwMHB4IiB3aWR0aD0iODAwcHgiIHZlcnNpb249IjEuMSIgaWQ9IkNhcGFfMSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiB4bWxuczp4bGluaz0iaHR0cDovL3d3dy53My5vcmcvMTk5OS94bGluayIgdmlld0JveD0iMCAwIDI3Ni43MTUgMjc2LjcxNSIgeG1sOnNwYWNlPSJwcmVzZXJ2ZSIgc3Ryb2tlPSIjZmZmZmZmIj4KDTxnIGlkPSJTVkdSZXBvX2JnQ2FycmllciIgc3Ryb2tlLXdpZHRoPSIwIi8+Cg08ZyBpZD0iU1ZHUmVwb190cmFjZXJDYXJyaWVyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiLz4KDTxnIGlkPSJTVkdSZXBvX2ljb25DYXJyaWVyIj4gPGc+IDxwYXRoIGQ9Ik0xMzguMzU3LDBDNjIuMDY2LDAsMCw2Mi4wNjYsMCwxMzguMzU3czYyLjA2NiwxMzguMzU3LDEzOC4zNTcsMTM4LjM1N3MxMzguMzU3LTYyLjA2NiwxMzguMzU3LTEzOC4zNTcgUzIxNC42NDgsMCwxMzguMzU3LDB6IE0xMzguMzU3LDI1OC43MTVDNzEuOTkyLDI1OC43MTUsMTgsMjA0LjcyMywxOCwxMzguMzU3UzcxLjk5MiwxOCwxMzguMzU3LDE4IHMxMjAuMzU3LDUzLjk5MiwxMjAuMzU3LDEyMC4zNTdTMjA0LjcyMywyNTguNzE1LDEzOC4zNTcsMjU4LjcxNXoiLz4gPHBhdGggZD0iTTE5NC43OTgsMTYwLjkwM2MtNC4xODgtMi42NzctOS43NTMtMS40NTQtMTIuNDMyLDIuNzMyYy04LjY5NCwxMy41OTMtMjMuNTAzLDIxLjcwOC0zOS42MTQsMjEuNzA4IGMtMjUuOTA4LDAtNDYuOTg1LTIxLjA3OC00Ni45ODUtNDYuOTg2czIxLjA3Ny00Ni45ODYsNDYuOTg1LTQ2Ljk4NmMxNS42MzMsMCwzMC4yLDcuNzQ3LDM4Ljk2OCwyMC43MjMgYzIuNzgyLDQuMTE3LDguMzc1LDUuMjAxLDEyLjQ5NiwyLjQxOGM0LjExOC0yLjc4Miw1LjIwMS04LjM3NywyLjQxOC0xMi40OTZjLTEyLjExOC0xNy45MzctMzIuMjYyLTI4LjY0NS01My44ODItMjguNjQ1IGMtMzUuODMzLDAtNjQuOTg1LDI5LjE1Mi02NC45ODUsNjQuOTg2czI5LjE1Miw2NC45ODYsNjQuOTg1LDY0Ljk4NmMyMi4yODEsMCw0Mi43NTktMTEuMjE4LDU0Ljc3OC0zMC4wMDkgQzIwMC4yMDgsMTY5LjE0NywxOTguOTg1LDE2My41ODIsMTk0Ljc5OCwxNjAuOTAzeiIvPiA8L2c+IDwvZz4KDTwvc3ZnPg==" height="22">

</div>

## Overview

`fulmar` is the umbrella crate for the Fulmar HTTP, WebSocket, and JSON-RPC protocol family. It
re-exports the Sans-I/O protocol cores under `proto` (`http-semantics`, `formdata-proto`,
`h1-proto`, `h2-proto`, `h3-proto`, `jsonrpc-proto`, `websocket-proto`), the zero-cost tracing
shim as `trace` (`fulmar-trace`), and pluggable async drivers (`h1`, `h2`, `h3`, `reactor`,
`compio`), each behind feature flags.

```toml
# Default: std + WebSocket/H1/HTTP-semantics cores + tokio reactor driver
fulmar = "0.1"

# Reactor driver on smol with TLS and permessage-deflate
fulmar = { version = "0.1", default-features = false, features = ["smol", "tls", "deflate"] }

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
`fulmar::proto::http_semantics`) on any transport,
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
| `proto::websocket` | [`websocket-proto`] | `websocket` *(default)* | yes |
| `trace` | [`fulmar-trace`] | `trace` *(default)* | yes |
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
| `websocket` *(default)* | `proto::websocket` + `h1-proto` (RFC 6455 / 7692 / 8441 / 9220) | no_std |
| `trace` *(default)* | `trace` (`fulmar-trace` zero-cost shim) | no_std |
| `h1` | `h1` (`fulmar-h1` async HTTP/1.1 driver, implies `h1-proto`, `trace`, `std`) | std |
| `h2` | `h2` (`fulmar-h2` async HTTP/2 driver, implies `h2-proto`, `trace`, `std`) | std |
| `h3` | `h3` (`fulmar-h3` async HTTP/3 driver, implies `h3-proto`, `trace`, `std`) | std |
| `reactor` | `reactor` (`fulmar-reactor` runtime-generic driver, implies `websocket`, `trace`, `std`) | std |
| `tokio` *(default)* | `reactor` + `fulmar-reactor/tokio` | std |
| `smol` | `reactor` + `fulmar-reactor/smol` | std |
| `compio` | `compio` (`fulmar-compio` thread-per-core driver, implies `websocket`, `trace`, `std`) | std |
| `tls` | `wss://` via rustls on enabled drivers (`fulmar-reactor`, `fulmar-compio`); an alias of `tls-aws-lc-rs` | std |
| `tls-aws-lc-rs` | rustls with the aws-lc-rs crypto provider, on enabled drivers | std |
| `tls-ring` | rustls with the ring crypto provider, on enabled drivers; with both on, aws-lc-rs is chosen | std |
| `deflate` | RFC 7692 permessage-deflate on `websocket-proto` and enabled drivers | no_std + alloc (core) / std (drivers) |
| `tracing` | forwards `tracing` instrumentation to `fulmar-trace` and enabled drivers | std |
| `assert-contracts` | opt-in panic on caller-contract violations in `websocket-proto` | no_std |

MSRV: **1.95**.

## License

`fulmar` is under the terms of both the MIT license and the Apache License
(Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[`http-semantics`]: https://crates.io/crates/http-semantics
[`formdata-proto`]: https://crates.io/crates/formdata-proto
[`jsonrpc-proto`]: https://crates.io/crates/jsonrpc-proto
[`h1-proto`]: https://crates.io/crates/h1-proto
[`h2-proto`]: https://crates.io/crates/h2-proto
[`h3-proto`]: https://crates.io/crates/h3-proto
[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[`fulmar-h1`]: https://crates.io/crates/fulmar-h1
[`fulmar-h2`]: https://crates.io/crates/fulmar-h2
[`fulmar-h3`]: https://crates.io/crates/fulmar-h3
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-compio`]: https://crates.io/crates/fulmar-compio
[Github-url]: https://github.com/slatetrade/fulmar/
[CI-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar/
[doc-url]: https://docs.rs/fulmar
[crates-url]: https://crates.io/crates/fulmar
