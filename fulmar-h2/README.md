<div align="center">

<h1>fulmar-h2</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**HTTP/2 connection engine and async client/server driver for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

</div>

---

## What it is

`fulmar-h2` drives multiplexed HTTP/2 client and server connections, CONNECT
tunnels, and RFC 8441 Extended-CONNECT WebSocket streams over the Sans-I/O
[`h2-proto`] core, [`fulmar-proto`], and [`fulmar-net`]. It provides a Sans-I/O
connection engine in [`engine`] (available without any async runtime) and async
`tokio`/`smol` drivers behind the `net` feature.

## What it provides

- **Sans-I/O engine (`engine`):** allocator-backed HTTP/2 client and server
  engines with RFC 9218 / round-robin scheduling ([`Scheduling`]), flow-control
  bookkeeping, per-exchange deadlines, and graceful `GOAWAY` drain, with no
  sockets, clocks, or async runtime.
- **Async client and server drivers (`net`, `tokio`, `smol`):**
  `ClientConnection` (cloneable multiplexed handle), `ClientDriver`,
  `ServerConnection`, `Exchange`, `Responder`, `BodyWriter`, `Tunnel`,
  `Switch`, `H2` (plugs directly into `fulmar-net::ClientPool`), and HTTP/2
  socket defaults (`tcp_options`).
- **Connection tuning:** [`Options`], [`KeepAlive`] (`PING` keepalives with
  optional `while_idle`), [`Scheduling`], and [`Reason`] (HTTP/2 error codes).
- **WebSocket over HTTP/2 (`websocket`, `deflate`):** RFC 8441 Extended-CONNECT
  client and server WebSocket upgrade over `fulmar-reactor` and
  `websocket-proto`.
- **Re-exports and tracing:** re-exports [`h2-proto`] as [`proto`] and wires
  optional `tracing` diagnostics via [`fulmar-trace`].

## What it does not do

- It does not include its own connection pool, redirect follower, or HTTP
  content-coding decompressor; use `fulmar-http` (or plug `H2` into
  `fulmar-net::ClientPool`) for those.
- It does not fall back to HTTP/1.1 or negotiate ALPN by itself; callers pass
  an already-connected `NetStream` from `fulmar-net` (or let `fulmar-http`
  select the version).
- It does not support HTTP/2 server push (`PUSH_PROMISE` is refused).
- It provides no blocking (non-async) HTTP/2 client and carries no gRPC codec
  or service trait (see the gRPC notes in the crate docs).

## Features

| Feature | Enables |
|---------|---------|
| `net` | async client, server, tunnel, and pool-protocol drivers over `fulmar-net` and `futures-util` |
| `tokio` | `net` with the `tokio` runtime backend |
| `smol` | `net` with the `smol` runtime backend |
| `tls`, `tls-aws-lc-rs`, `tls-ring`, `platform-roots` | forwards TLS provider and root-store options to `fulmar-net` when `net` is enabled |
| `websocket` | RFC 8441 Extended-CONNECT WebSocket client and server support over `fulmar-reactor` and `websocket-proto` (implies `net`) |
| `deflate` | permessage-deflate on WebSocket streams when `websocket` is enabled |
| `tracing` | structured `tracing` instrumentation via [`fulmar-trace`], [`fulmar-proto`], `fulmar-net`, and `fulmar-reactor` |

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`h2-proto`]: https://crates.io/crates/h2-proto
[`fulmar-proto`]: https://crates.io/crates/fulmar-proto
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-h2?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-h2?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-h2
[docs-url]: https://docs.rs/fulmar-h2
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
