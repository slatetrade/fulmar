<div align="center">

<h1>fulmar-h1</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**HTTP/1.1 connection engine and client/server driver for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

</div>

---

## What it is

`fulmar-h1` drives HTTP/1.1 client and server connections over the Sans-I/O
[`h1-proto`] state machine, [`fulmar-proto`], and [`fulmar-net`]. It provides
zero-allocation Sans-I/O connection engines in [`engine`], caller-driven async
client and server drivers (`net`, `tokio`, `smol`), and a synchronous HTTP/1.1
client driver (`blocking`) with no async runtime.

## What it provides

- **Sans-I/O engines (`engine`):** client and server HTTP/1.1 connection
  engines with no sockets, clocks, locks, or async runtime (available with
  default features).
- **Async client and server drivers (`net`, `tokio`, `smol`):** caller-driven
  `ClientConnection`, `H1Connection`, `ServerConnection`, `Exchange`,
  `Responder`, `BodyWriter`, `Switch`, and `Upgraded` with no background
  connection tasks.
- **Blocking client driver (`blocking`):** `blocking::H1Connection`,
  `blocking::BodyReader`, and `blocking::SendBody` over `std::net::TcpStream`
  without pulling in any async runtime.
- **WebSocket upgrade (`websocket`):** `Responder::into_websocket` and
  `UpgradeError::suggested_response` over `fulmar-reactor` and
  `websocket-proto`.
- **Re-exports and tracing:** re-exports [`h1-proto`] as [`proto`] and wires
  optional `tracing` diagnostics via [`fulmar-trace`].

## What it does not do

- It does not manage a connection pool, follow redirects, or decompress
  responses; use `fulmar-http` (or pair `H1Connection` with
  `fulmar-net::ClientPool`) for those.
- It does not dial TCP or TLS sockets by itself: callers hand it a `NetStream`
  from `fulmar-net` (or any compatible transport).
- It speaks HTTP/1.1 and HTTP/1.0 only; it does not speak HTTP/2.
- It spawns no background connection tasks: progress happens only while the
  caller polls connection or body futures.

## Features

| Feature | Enables |
|---------|---------|
| `net` | async client and server drivers over `fulmar-net` and `futures-util` |
| `blocking` | blocking HTTP/1.1 client driver (`blocking::H1Connection`, `BodyReader`, `SendBody`) over `fulmar-net/blocking`, with no async runtime |
| `tokio` | `net` with the `tokio` runtime backend |
| `smol` | `net` with the `smol` runtime backend |
| `websocket` | `Responder::into_websocket` and `UpgradeError::suggested_response` over `fulmar-reactor` and `websocket-proto` (implies `net`) |
| `tracing` | structured `tracing` instrumentation via [`fulmar-trace`], [`fulmar-proto`], `fulmar-net`, and `fulmar-reactor` |

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`h1-proto`]: https://crates.io/crates/h1-proto
[`fulmar-proto`]: https://crates.io/crates/fulmar-proto
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-h1?style=flat-square&logo=rust&logoColor=38BDF8&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-h1?style=flat-square&logo=docsdotrs&logoColor=38BDF8&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-h1
[docs-url]: https://docs.rs/fulmar-h1
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
