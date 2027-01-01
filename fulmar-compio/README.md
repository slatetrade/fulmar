<div align="center">

<h1>fulmar-compio</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**`compio`-native async WebSocket driver (client + server), thread-per-core.**

</div>

---

## Overview

`fulmar-compio` is a thread-per-core async WebSocket client and server driver
for the [compio] completion-based runtime (io_uring / IOCP / kqueue), built
over the Sans-I/O [`websocket-proto`] core. It uses one direct connection
object with no background tasks: polling `next()` drives reads, keepalive and
close timers, pong echoes, and queued writes from a split writer.

## What it does not do

- It speaks WebSocket over HTTP/1.1 only; it is not a general HTTP client or
  server and does not speak HTTP/2 Extended CONNECT (use `fulmar-http` or
  `fulmar-h2` for those).
- It spawns no background tasks: a split writer's sends and connection timers
  make progress only while the read half (`next()`) is polled.
- Outbound and inbound traffic share one pump, so a large queued write to a
  slow peer delays delivery of buffered inbound frames until it drains. Because
  it reads nothing while a write waits, two peers that both send more than the
  socket buffers hold wait for each other forever; give such a send a `timeout`,
  or use `fulmar-reactor` with `split()` and a task for each half (its
  undivided `send` reads nothing either).
- Its `tls` features use rustls 0.23 through [compio-tls] with Mozilla roots
  ([webpki-roots]) and do not offer `platform-roots`; supply a custom
  `TlsConnector` if you need system roots or custom verification.
- It does not automatically reconnect on drop or transport errors.

```rust,no_run
use fulmar_compio::{connect, ClientOptions, CloseCode, Message};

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

Server side, one upgrade per accepted connection (`accept` answers 101
unconditionally; use `accept_pending` to inspect the request — Origin,
path, Host — and `reject` before establishing anything):

```rust,no_run
use fulmar_compio::{accept, AcceptOptions};

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
  let listener = compio_net::TcpListener::bind("127.0.0.1:9001").await?;
  loop {
    let (stream, _peer) = listener.accept().await?;
    compio_runtime::spawn(async move {
      let Ok((mut ws, summary)) = accept(stream, AcceptOptions::new()).await else {
        return;
      };
      println!("{} connected", summary.path());
      while let Some(Ok(message)) = ws.next().await {
        let _ = ws.send(message).await;
      }
    })
    .detach();
  }
}
```

## Split connections

`WebSocket::split()` yields independently-owned read and write halves for
ANY stream type — no `Clone` bound. The write half encodes and enqueues;
the read half's pump flushes the queue. **A split writer's sends progress
only while the read half is being polled** — the same "keep polling"
contract the timers have (and the same contract tungstenite documents).

The flip side of one pump: outbound and inbound share it. A large queued
write headed for a slow-reading peer is flushed before already-buffered
inbound messages are handed out, and nothing is read while a write waits: if
both sides send more than the socket buffers hold, they wait for each other
forever — give such a send a `timeout`, or use [`fulmar-reactor`] with
`split()` and a task for each half (its undivided `send` reads nothing
either).

## Cancellation safety

`next()` and every send are safe to race in a `select!` or wrap in a
timeout: dropping them mid-await neither loses inbound bytes, nor strands
the transport, nor corrupts the outbound stream. The driver runs on a
poll-based duplex (completion streams are adapted through
`compio_io::compat::AsyncStream`, the same adapter compio-tls uses), so a
dropped future never owns an in-flight kernel operation, and partial
write progress is tracked in the connection — the next call resumes
where the cancelled one stopped.

## Features

| Feature | Description |
|---------|-------------|
| `tls` | `wss://` out of the box via [compio-tls], an alias of `tls-aws-lc-rs`; default trust roots are [webpki-roots], overridable with a full `TlsConnector`. |
| `tls-aws-lc-rs` | `wss://` over rustls with the aws-lc-rs crypto provider. |
| `tls-ring` | `wss://` over rustls with the ring crypto provider. With both features on, aws-lc-rs is chosen; a process default installed with `CryptoProvider::install_default` wins over either. |
| `deflate` | permessage-deflate passthrough: transparent inflate on receive, `send_*_compressed` on send. |
| `tracing` | structured diagnostics via [`fulmar-trace`]. |

Custom dialers, proxies, or pre-wrapped TLS plug in through
`client(stream, …)` / `accept(stream, …)`, generic over the `IntoDuplex`
transports: compio's socket streams, `compio_tls::TlsStream`, or your own
(implement `IntoDuplex` — identity for a poll-based stream, via
`AsyncStream` for a completion-based `Splittable` one). Bespoke handshake
flows can drive the re-exported [`websocket-proto`] machines directly
(`fulmar_compio::proto`).

[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[compio]: https://crates.io/crates/compio
[compio-tls]: https://crates.io/crates/compio-tls
[webpki-roots]: https://crates.io/crates/webpki-roots

#### License

`fulmar-compio` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for
details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-compio?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-compio?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-compio
[docs-url]: https://docs.rs/fulmar-compio
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
