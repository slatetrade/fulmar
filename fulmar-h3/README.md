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
`ClientPool` connector, plain and RFC 9220 Extended `CONNECT` tunnels, HTTP datagrams (RFC 9297)
and `CONNECT-UDP` proxying (RFC 9298), and WebSocket over HTTP/3 on both `tokio` and `smol`.

## HTTP Datagrams and `CONNECT-UDP`

Set `Limits::with_datagram_buffer` to at least `2_048` octets (the default is `0`, disabled) to
negotiate HTTP datagrams (RFC 9297) on `connect-udp` and `connect-ip` tunnels, or open a proxied
UDP tunnel with `ClientConnection::connect_udp` and `UdpTunnel`.

- **Sharing with streams:** When a datagram tunnel and HTTP streams send at the same time on one
  connection, they take turns packet by packet, so about half of the packets carry datagrams; what
  a datagram leaves free in its packet goes to the streams. Both share the congestion control, so
  give heavy datagram tunnels a connection of their own when you want them isolated from ordinary
  requests.
- **Inner QUIC (HTTP/3 over `CONNECT-UDP`):** QUIC Initial packets need at least `1_200` octets of
  UDP payload. Poll `UdpTunnel::max_payload()` again until it reports at least `1_200` octets, a
  few round trips after the outer connection opens and path MTU discovery runs.
- **Always read capsules:** even a caller that only sends UDP datagrams must still poll
  `UdpTunnel::recv` so incoming capsules on the underlying stream are drained and flow control does
  not stall.
- **Server configuration:** enable `ServerOptions::with_extended_connect(true)` so `connect-udp`
  requests are accepted, and include `capsule-protocol: ?1` on the `2xx` upgrade response
  (RFC 9297 §3.4).

## Path Health and Network Changes

- **Silence detection:** an open client connection doubts its path when an ACK-eliciting packet
  goes unanswered for `max(3 s, 4 * rtt)`, shifting new requests onto a fresh connection while
  in-flight exchanges continue and recover once any packet arrives.
- **Closed peer port & network changes:** ICMP unreachable errors on an open client connection
  follow the same suspicion-then-doubt flow as local routing errors; call
  `ClientConnection::network_changed` or `H3::network_changed` when the operating system reports
  a network change.
- **Server peer address:** `ServerConnection::peer()` returns the client's current address (which
  updates on peer migration and reverts if unconfirmed), while `info()` keeps the handshake
  address.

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
