<div align="center">

<h1>fulmar-h1</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**HTTP/1.1 connection engine and driver crate for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

Built over the Sans-I/O [`h1-proto`] state machine, [`fulmar-proto`], and [`fulmar-net`].

</div>

---

## Status

Provides:

- the Sans-I/O, zero-allocation HTTP/1.1 client and server connection engines in [`engine`] (compiled with no async runtime or TLS dependency when default features are used);
- the caller-driven HTTP/1.1 client driver behind the `net` feature (`ClientConnection`, `H1Connection`, `ClientOptions`, `Switch`, and `Upgraded`) with no background connection task;
- the caller-driven HTTP/1.1 server driver behind the `net` feature (`ServerConnection`, `ServerOptions`, `Exchange`, `Responder`, `BodyWriter`, and `UpgradeError`) with no background connection task, plus `Responder::into_websocket` and `UpgradeError::suggested_response` behind the `websocket` feature;
- re-export of [`h1-proto`] as [`proto`] and structured tracing through [`fulmar-trace`].

## Features

- `net`: enables the async client and server drivers over `fulmar-net` and `futures-util`.
- `tokio`: enables `net` with the `tokio` runtime backend.
- `smol`: enables `net` with the `smol` runtime backend.
- `websocket`: enables `Responder::into_websocket` and `UpgradeError::suggested_response` over `fulmar-reactor` and `websocket-proto` (implies `net`).
- `tracing`: enables structured `tracing` instrumentation via [`fulmar-trace`], [`fulmar-proto`], `fulmar-net`, and `fulmar-reactor`.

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
