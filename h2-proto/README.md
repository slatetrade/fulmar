<div align="center">

<h1>h2-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O HTTP/2 protocol core for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

`no_std`-capable (including bare no-alloc and `no-atomic` targets), forbids `unsafe` code, and owns no sockets, clocks, or async runtime. Builds on [`http-semantics`] for shared HTTP semantics and targets HTTP/2 framing, HPACK header compression, flow control, and Extended-CONNECT upgrades (RFC 9113, RFC 7541, and RFC 8441).

</div>

---

## Status

**Early scaffold.** Core wire constants and `http-semantics` integration are in place; full
HTTP/2 frame, HPACK, and stream multiplexing state machines are under development.

## Features

- `std` *(default)*: enables `std` support on `http-semantics` and error types.
- `alloc`: `no_std` + `alloc` heap tier.
- `no-atomic`: `no_std` heap tier for targets without native atomic CAS.

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`http-semantics`]: https://crates.io/crates/http-semantics
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/h2-proto?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/h2-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/h2-proto
[docs-url]: https://docs.rs/h2-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
