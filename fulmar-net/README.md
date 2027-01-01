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

`fulmar-net` turns an `Origin` into a configured TCP or TLS `NetStream` and
manages HTTP connection pools, HTTP proxies, and accepted server streams for
Fulmar's HTTP and WebSocket drivers. It is runtime-agnostic over `tokio` and
`smol`, with a synchronous `blocking` transport layer that requires no async
runtime.

It provides:

- **Name lookup (`Resolve`, `SystemResolver`, `ServiceHint`)** and **Happy Eyeballs (`Eyeballs`,
  `Next`)** implementing RFC 8305 §4–§5 address interleaving and attempt spacing without I/O.
- **Client dialling (`Dialer`, `DialOptions`)** and **server acceptance (`Acceptor`,
  `AcceptorOptions`)** with `TcpOptions`, `Keepalive`, per-step timeouts, and `Family` filtering.
- **HTTP proxies (`ProxyOptions`, `Forward`)**: `CONNECT` tunnelling for `https` origins and
  forward-proxy routing for plain `http` origins.
- **TLS (`TlsClient`, `TlsServer`)** 1.2 and 1.3 with rustls 0.24, for dialled and accepted streams
  and over any other stream. The result is the same `NetStream`: whoever reads and writes it need
  not know.
- **Connection pooling (`ClientPool`, `Lease`, `Home`, `WeakClientPool`)** and pool traits
  (`Protocol`, `Established`, `Exclusive`, `Parking`, `SharedConnection`, `Change`).
- **`NetStream` and `Duplex`**: windowed reads (`poll_fill`, `filled`, `consume`, `settle`),
  direct reads (`poll_read`), vectored writes with monotonic `Progress` accounting, graceful
  shutdown and discard, and reset-on-drop `abort`.
- **Blocking transport (`blocking` feature)**: `blocking::Dialer` and `blocking::NetStream` over
  `std::net::TcpStream` with no async runtime.
- **Driver utilities**: `Watch` (one stable waker per connection) and `LazyTimer` (one lazy sleep
  that avoids resetting the timer wheel when deadlines move later).

## What it does not do

- **Not published yet:** a crates.io release waits for rustls 0.24 to be stable.
- It does not parse or encode HTTP/1.1 or HTTP/2 requests and responses (beyond the HTTP `CONNECT`
  proxy handshake); use `fulmar-h1`, `fulmar-h2`, or `fulmar-http` above it.
- It does not support SOCKS proxies (`socks4` / `socks5`).
- `SystemResolver` uses the operating system's address resolver and does not query DNS `SVCB` or
  `HTTPS` records (callers with custom DNS can plug in `Resolve`).
- `ClientPool` evicts idle exclusive (HTTP/1.1) connections under `max_connections`; idle shared
  (HTTP/2) connections are not evicted to make room for a new origin.

## TLS

- **A client** needs nothing: an `https` origin is dialled with Mozilla's roots. `DialOptions::with_tls`
  takes the system's roots (`TlsClient::platform_roots`) or a configuration of your own.
- **A server** makes a `TlsServer` out of its `rustls::ServerConfig` and the versions of HTTP that it
  speaks, and gives it to `AcceptorOptions::with_tls`.
- What was agreed is in the stream's `info()`: the version of HTTP, the version of TLS, the cipher
  suite, whether the session was resumed, and on a server the name that the client asked for and its
  certificates.
- `Progress::exposed` counts a byte only when the socket has the last byte of its record, because
  nobody can open a part of one. So a request whose first record was cut off can go to another
  connection.
- `abort` writes nothing more, no closure alert either. Without that alert a stream ends as
  `InputEnd::Truncated`, and `AsyncRead` says `UnexpectedEof`.

## Features

| Feature | What it adds |
|---|---|
| `tokio` (default), `smol` | that runtime |
| `blocking` | blocking `Dialer` and `NetStream` over `std::net::TcpStream` with no async runtime |
| `tls-aws-lc-rs`, or its alias `tls` | TLS with the crypto provider aws-lc-rs |
| `tls-ring` | TLS with the crypto provider ring. With both on, aws-lc-rs is used unless a configuration says otherwise |
| `platform-roots` | `TlsClient::platform_roots`, where there is TLS |
| `tracing` | diagnostics |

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
