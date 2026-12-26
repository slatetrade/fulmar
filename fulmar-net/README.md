<div align="center">

<h1>fulmar-net</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**From a URI to a byte stream, for fulmar's HTTP drivers.**

</div>

---

## Overview

`fulmar-net` turns an `Origin` into a configured byte stream (`NetStream`), and wraps an accepted
TCP socket into the same surface. It provides:

- **Name lookup (`Resolve`, `SystemResolver`, `ServiceHint`)** and **Happy Eyeballs (`Eyeballs`,
  `Next`)** implementing RFC 8305 §4–§5 address interleaving and attempt spacing without I/O.
- **Client dialling (`Dialer`, `DialOptions`)** and **server acceptance (`Acceptor`,
  `AcceptorOptions`)** with `TcpOptions`, `Keepalive`, per-step timeouts, and `Family` filtering.
- **`NetStream` and `Duplex`**: windowed reads (`poll_fill`, `filled`, `consume`, `settle`),
  direct reads (`poll_read`), vectored writes with monotonic `Progress` accounting, graceful
  shutdown and discard, and reset-on-drop `abort`.
- **Driver utilities**: `Watch` (one stable waker per connection) and `LazyTimer` (one lazy sleep
  that avoids resetting the timer wheel when deadlines move later).
- **Connection-pool traits**: `Protocol`, `Established`, `Exclusive`, `Parking`,
  `SharedConnection`, and `Change`.

TLS, CONNECT proxies, and the async connection pool layer on top of these types.

## License

`fulmar-net` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-net?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-net?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-net
[docs-url]: https://docs.rs/fulmar-net
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
