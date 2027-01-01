<div align="center">

<h1>fulmar-reactor</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Runtime-agnostic (`tokio` + `smol`) async WebSocket driver with a split transport.**

</div>

---

## Overview

`fulmar-reactor` is a caller-driven async WebSocket client and server driver
over the Sans-I/O [`websocket-proto`] core for `tokio` and `smol` (via
[`agnostic-net`] and [`agnostic-lite`]). It spawns no background tasks —
polling `next()` and the `Sink` drives the connection, and `split()` yields
concurrent read and write halves.

## What it does not do

- **Not published yet:** its dialling and TLS stand on [`fulmar-net`] and
  rustls 0.24, so a crates.io release waits for rustls 0.24 to be stable.
- It speaks WebSocket over HTTP/1.1 only; for a unified HTTP + WebSocket server
  on one port (including HTTP/2 Extended CONNECT), use `fulmar-http`.
- It enforces no handshake, liveness, read, write, or close deadlines on its
  own (dialling in `connect` applies `DialOptions` resolve/connect/TLS limits,
  but once TCP/TLS connects every WebSocket deadline is the caller's).
- It spawns no background ping loop and does not reconnect automatically.
- `connect` offers no ALPN protocol during TLS handshakes, and server-side TLS
  comes from wrapping accepted sockets with `fulmar_reactor::net::Acceptor`
  before calling `accept` or `accept_pending`.

```rust,no_run
use fulmar_reactor::{ClientOptions, CloseCode, Message, tokio::connect};

async fn run() -> Result<(), Box<dyn std::error::Error>> {
  let (mut ws, response) =
    connect("wss://example.com/chat", ClientOptions::new().with_subprotocols(["chat"])).await?;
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

Server side: `accept` answers 101 unconditionally; use `accept_pending` to
inspect the request — Origin, path, Host — and `reject` before establishing
anything. For TLS on the server side, wrap accepted sockets with
`fulmar_net::Acceptor` (re-exported as `fulmar_reactor::net::Acceptor`) to
obtain a `NetStream`, and pass that `NetStream` straight to `accept` or
`accept_pending`.

```rust,no_run
use agnostic_net::{Net, TcpListener as _};
use fulmar_reactor::{AcceptOptions, tokio::accept};

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
  type N = agnostic_net::tokio::Net;
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:9001").await?;
  let (stream, peer) = listener.accept().await?;
  let (mut ws, summary) = accept(stream, AcceptOptions::new()).await?;
  println!("{peer} connected on {}", summary.path());
  while let Some(message) = ws.next().await {
    ws.send(message?).await?;
  }
  Ok(())
}
```

## Full duplex

`WebSocket::split()` yields independently-owned read and write halves that share
the connection through a mutex (tokio-tungstenite-style) — **no background
tasks**. The lock is held only across brief, non-blocking poll steps and never
across a pending I/O, so a stalled write returns `Pending` and releases it:
reads never head-of-line-block behind a slow write, and a backpressured read
never stalls a send. The halves also implement `futures::Stream` / `Sink`,
composing with the `StreamExt` / `SinkExt` combinators.

A send is cancellation-safe — a dropped send never leaves a partial frame on the
wire and still backpressures the next one. **Liveness, write deadlines, and the
close handshake are the caller's** (tungstenite / soketto parity): bound them
with `timeout(next())`, `timeout(send())`, `timeout(close())`, a ping loop
reading `last_received()` and `last_pong()` (exposed on `WebSocket`, `ReadHalf`,
and `WriteHalf`), or OS TCP keepalive. A single ordered write buffer keeps the
Close behind queued data, so a close never overtakes it; to guarantee a send is
delivered, await it (or flush) before closing.

## Features

| Feature | Description |
|---------|-------------|
| `tokio` (default) | tokio runtime via [`agnostic-net`]. |
| `smol` | smol runtime via [`agnostic-net`]. |
| `tls` | `wss://` via [`fulmar-net`] and rustls 0.24, an alias of `tls-aws-lc-rs`; webpki roots by default, overridable via `ClientOptions::with_dial` (`net::TlsClient::from_config`). |
| `tls-aws-lc-rs` | `wss://` over rustls 0.24 with the aws-lc-rs crypto provider. |
| `tls-ring` | `wss://` over rustls 0.24 with the ring crypto provider. With both features on, aws-lc-rs is chosen; rustls 0.24 has no process default provider. |
| `platform-roots` | OS trust anchors (`net::TlsClient::platform_roots`), where a TLS feature is enabled. |
| `deflate` | permessage-deflate: transparent inflate on receive, `send_*_compressed` on send. |
| `tracing` | structured diagnostics via [`fulmar-trace`]. |

Custom dialers, proxies, or pre-wrapped TLS plug in through the runtime-generic
`client` / `accept` (over any `futures::io::{AsyncRead, AsyncWrite}` stream).
Bespoke handshake flows can drive the re-exported [`websocket-proto`] machines
directly (`fulmar_reactor::proto`).

#### License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[`agnostic-net`]: https://crates.io/crates/agnostic-net
[`agnostic-lite`]: https://crates.io/crates/agnostic-lite
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-reactor?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-reactor?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-reactor
[docs-url]: https://docs.rs/fulmar-reactor
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
