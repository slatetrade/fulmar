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

**Early scaffold.** Re-exports [`h3-proto`] and wires the zero-cost [`fulmar-trace`] shim;
async HTTP/3 over QUIC and Extended-CONNECT WebSocket tunneling drivers are under development.

## Features

- `tracing`: enables structured `tracing` instrumentation via [`fulmar-trace`]. At the level
  `DEBUG` it has the text of a TLS error, which can quote names from the peer's certificate. It
  does not turn on the trace of rustls, which prints whole session tickets.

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
