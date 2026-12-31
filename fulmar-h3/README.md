<div align="center">

<h1>fulmar-h3</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Async HTTP/3 and RFC 9220 Extended-CONNECT driver crate for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

Built over the Sans-I/O [`h3-proto`] core.

</div>

---

## Status

Async HTTP/3 client, sharded multi-socket server (`bind_shards` on Linux `SO_REUSEPORT`),
`ClientPool` connector, plain and RFC 9220 Extended `CONNECT` tunnels, and WebSocket over HTTP/3
on both `tokio` and `smol`.

## Features

- `tokio` (default): enables the `tokio` UDP driver (`fulmar_h3::tokio`).
- `smol`: enables the `smol` UDP driver (`fulmar_h3::smol`).
- `tls-aws-lc-rs` (default; alias `tls`) / `tls-ring`: selects the rustls crypto provider.
- `platform-roots`: forwards `platform-roots` to `fulmar-net`.
- `websocket`: enables `ClientConnection::connect_websocket`, `Responder::into_websocket`, and
  `UpgradeError::suggested_response` over `fulmar-reactor`.
- `deflate`: enables `permessage-deflate` negotiation when `websocket` is enabled.
- `tracing`: enables structured `tracing` instrumentation via [`fulmar-trace`]. At the level
  `DEBUG` it has the text of a TLS error, which can quote names from the peer's certificate. It
  does not turn on the trace of rustls, which prints whole session tickets.

## Early data

It is off by default, on both sides. A client with `ClientOptions::with_early_data(true)` sends a
request before the handshake is over if the request is marked with `Request::with_early_data(true)`
and a ticket of the server allows it. A server with
`ServerOptions::with_early_data(EarlyData::SafeOnly)` gives such tickets out, each for one use.

**Anybody on the path can record early data and send it again.** So the mark says that a request may
reach the server more than once, and it counts only if the method is safe and there is no body. The
server gives out no other request before the handshake is over, whatever a client sends.
`Exchange::is_early` says that a request came early. An application that cannot bear it twice
answers 425 (Too Early).

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`h3-proto`]: https://crates.io/crates/h3-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-h3?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-h3?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-h3
[docs-url]: https://docs.rs/fulmar-h3
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
