<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-white-ink.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-dark-ink.svg">
  <img alt="Fulmar" src="https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png" height="140">
</picture>

<h1>fulmar</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Umbrella crate for the Fulmar HTTP/1.1, HTTP/2, WebSocket, and JSON-RPC protocol family.**

</div>

---

## Overview

`fulmar` is the single-entry umbrella crate for the Fulmar family: it re-exports the `no_std`,
panic-free Sans-I/O protocol cores under `proto` (`http-semantics`, `uri-proto`, `formdata-proto`,
`h1-proto`, `h2-proto`, `websocket-proto`, `jsonrpc-proto`), the optional tracing shim as `trace`,
and the async and blocking HTTP and WebSocket drivers (`net`, `http`, `h1`, `h2`, `reactor`,
`compio`), each behind feature flags. Enable only the layers you need so unused protocol stacks and
runtimes never enter your build.

Coming from `hyper` or `reqwest`? Read [Coming from hyper and reqwest][coming-from] for the API
mapping and deliberate design differences, and browse the compiled examples in
[`fulmar-http/examples/`][examples].

## What it does not do

- **No HTTP/3 in the first release.** First-release guides and examples cover HTTP/1.1, HTTP/2,
  WebSocket, and JSON-RPC 2.0.
- **Not a web framework:** there is no router, middleware layer, templating engine, or cookie jar.
- **No automatic redirects by default** (`ClientOptions::with_redirects(0)`), **no `br`/`zstd`
  decompression** (`decompress` handles `gzip` and `deflate` under bounded expansion caps), and
  **no silent retries when the peer may have acted** (`Request::with_retry(false)` disables all
  automatic retries).
- **No hidden defaults on untrusted networks:** client `total` timeout and `max_body_bytes`, server
  `max_per_address`, and WebSocket liveness/handshake timeouts are explicit choices (see *Timeouts
  and limits* below).

## Choosing features

```toml
# Async HTTP/1.1 + HTTP/2 client & server with TLS, decompression, and WebSocket on tokio
fulmar = { version = "0.1", features = ["http", "h2", "tls", "decompress", "tokio"] }

# Blocking HTTP/1.1 client with TLS and no async runtime
fulmar = { version = "0.1", default-features = false, features = ["http", "blocking", "tls"] }

# WebSocket only on smol with TLS and permessage-deflate
fulmar = { version = "0.1", default-features = false, features = ["smol", "tls", "deflate"] }

# Completion-I/O (compio) WebSocket driver with TLS
fulmar = { version = "0.1", default-features = false, features = ["compio", "tls"] }

# Pure no_std protocol cores only (no allocator, no async runtime)
fulmar = { version = "0.1", default-features = false, features = ["h1-proto", "h2-proto", "formdata", "websocket", "uri"] }
```

## From nothing to production

### 1. Client (async and blocking)

`fulmar::http::tokio::ClientHandle` is cheaply cloneable (`Arc`), pools connections per origin, and
speaks HTTP/1.1 and HTTP/2 (`h2` feature) through the same API. Always set a `total` timeout and
bound `collect(limit)` on untrusted networks:

```rust,no_run
#[cfg(all(feature = "http", feature = "tokio"))]
async fn run_client() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar::http::{ClientOptions, Request, Timeouts, tokio::ClientHandle};
  use std::time::Duration;

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(10))))
      .with_https_only(true),
  )?;

  let request = Request::post("https://api.example.com/v1/orders")?
    .with_field("content-type", "application/json")?
    .with_retry(false)
    .with_body(r#"{"ok":true}"#);

  let response = client.send_request(request).await?;
  let body = response.into_body().collect(4 * 1024 * 1024).await?;
  let _ = body.len();
  Ok(())
}
```

For programs without an async runtime (`features = ["http", "blocking", "tls"]`):

```rust,no_run
#[cfg(all(feature = "http", feature = "blocking"))]
fn run_blocking() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar::http::{ClientOptions, Request, blocking::Client};
  use std::time::Duration;

  let client = Client::new(
    ClientOptions::new().with_total_timeout(Duration::from_secs(10)),
  )?;
  let response = client.send_request(Request::get("https://api.example.com/status")?)?;
  let body = response.into_body().collect(4 * 1024 * 1024)?;
  let _ = body.len();
  Ok(())
}
```

### 2. Server

Configure shared `ServerOptions` and `ServeOptions` (total and per-address connection limits,
header/body caps, and graceful drain timeout) and handle each `Exchange` linearly — dropping an
unanswered `Responder` sends `500`:

```rust,no_run
#[cfg(all(feature = "http", feature = "tokio"))]
async fn handle_connection(
  mut conn: fulmar::http::tokio::ServerConnection,
) -> Result<(), fulmar::http::Error> {
  use fulmar::http::{Response, StatusCode};

  while let Some(exchange) = conn.next_request().await? {
    let (request, responder) = exchange.into_parts();
    let answer = match (request.head().method().as_str(), request.head().path()) {
      ("GET", "/health") => Response::new(StatusCode::OK).with_body("ok"),
      _ => Response::new(StatusCode::NOT_FOUND),
    };
    let _ = responder.respond(answer).await;
  }
  Ok(())
}

#[cfg(all(feature = "http", feature = "tokio"))]
fn build_serve_options() -> Result<fulmar::http::tokio::ServeOptions, fulmar::http::OptionsError> {
  use fulmar::http::{
    AcceptorOptions, Limits, Timeouts,
    tokio::{ServeOptions, ServerOptions},
  };

  let server = ServerOptions::new(AcceptorOptions::new())?
    .with_limits(Limits::server().with_max_body_bytes(Some(1024 * 1024)))
    .with_timeouts(Timeouts::server());

  // Pass the resulting `ServeOptions` to `fulmar::http::serve(listener, options, handler, stop)`.
  // Set `with_max_per_address` on direct internet-facing listeners (omit behind a reverse proxy).
  Ok(
    ServeOptions::new(server)
      .with_max_connections(4_096)
      .with_max_per_address(64),
  )
}
```

See the full runnable server example in [`fulmar-http/examples/http-server.rs`][ex-server].

### 3. TLS

Enable `tls` (`aws-lc-rs`, chosen if both providers are enabled) or `tls-ring`. Clients trust
Mozilla's roots by default; enable `platform-roots` for `TlsClient::platform_roots()`, or supply a
rustls `ClientConfig` / `ServerConfig` directly:

```rust,no_run
#[cfg(all(
  feature = "http",
  feature = "net",
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
fn configure_tls(
  client_cfg: std::sync::Arc<fulmar::net::rustls::ClientConfig>,
  server_cfg: fulmar::net::rustls::ServerConfig,
) -> Result<
  (fulmar::http::tokio::ClientHandle, fulmar::http::tokio::ServerOptions),
  fulmar::http::OptionsError,
> {
  use fulmar::http::{
    AcceptorOptions, ClientOptions, DialOptions, TlsClient, TlsServer, Version,
    tokio::{ClientHandle, ServerOptions},
  };
  use std::time::Duration;

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_dial(DialOptions::new().with_tls(TlsClient::from_config(client_cfg)))
      .with_https_only(true),
  )?;

  let tls_server = TlsServer::from_config(server_cfg, &[Version::H2, Version::Http11])?;
  let accept = AcceptorOptions::new()
    .with_tls(tls_server)
    .with_tls_timeout(Some(Duration::from_secs(10)));
  let server = ServerOptions::new(accept)?;
  Ok((client, server))
}
```

### 4. Connection pool

Tune per-origin and global concurrency, reserve slots for urgent requests (`Lane::Urgent`), and
observe live pool counters via `client.stats()`:

```rust,no_run
#[cfg(all(feature = "http", feature = "tokio"))]
async fn run_pooled() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar::http::{ClientOptions, Lane, PoolLimits, Request, tokio::ClientHandle};
  use std::time::Duration;

  let pool = PoolLimits::default()
    .with_max_connections_per_origin(32)
    .with_urgent_reserve(4)
    .with_max_connections(512)
    .with_max_idle(128);

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_pool(pool)
      .with_total_timeout(Duration::from_secs(10)),
  )?;

  let _resp = client
    .send_request(Request::get("https://api.example.com/health")?.with_lane(Lane::Urgent))
    .await?;
  let stats = client.stats();
  let _ = (stats.busy(), stats.idle(), stats.shared(), stats.waiting());
  Ok(())
}
```

### 5. Streaming bodies and trailers

Clients stream uploads via `Body::channel(max_buffered)` and read responses chunk by chunk with
`Body::data()` + `Body::trailers()`. Servers stream responses with `Responder::start` and
`BodyWriter::send` / `BodyWriter::finish`:

```rust,no_run
#[cfg(all(feature = "http", feature = "tokio"))]
async fn stream_exchange(exchange: fulmar::http::tokio::Exchange) {
  use fulmar::http::{BodyLength, Fields, Response, StatusCode};

  let (request, responder) = exchange.into_parts();
  let mut incoming = request.into_body();
  let head = Response::new(StatusCode::OK)
    .with_field("trailer", "x-bytes")
    .expect("valid header")
    .map_body(|_| ());

  let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
    return;
  };
  let mut total: u64 = 0;
  while let Some(Ok(chunk)) = incoming.data().await {
    total = total.saturating_add(chunk.len() as u64);
    if writer.send(chunk).await.is_err() {
      return;
    }
  }
  let mut trailers = Fields::new();
  if trailers.append("x-bytes", total.to_string()).is_ok() {
    let _ = writer.finish(Some(&trailers)).await;
  } else {
    let _ = writer.finish(None).await;
  }
}
```

See [`fulmar-http/examples/http-streaming.rs`][ex-streaming] for a complete client + server
streaming round-trip over loopback.

### 6. WebSocket (standalone client and one-port HTTP upgrade)

Standalone WebSocket client with the default `tokio` reactor driver (wrap `connect`, `next`,
`send`, and `close` in your runtime's timeout because `fulmar-reactor` imposes no WebSocket-level
deadlines):

```rust,no_run
#[cfg(feature = "tokio")]
async fn run_ws_client() -> Result<(), Box<dyn std::error::Error>> {
  use fulmar::reactor::{ClientOptions, CloseCode, Message, tokio::connect};

  let (mut ws, response) = connect(
    "ws://127.0.0.1:9001/chat",
    ClientOptions::new()
      .with_subprotocols(["chat"])
      .with_max_message_size(1024 * 1024),
  )
  .await?;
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

On a unified HTTP + WebSocket server (`features = ["http", "tokio"]`), validate `Origin` on the
incoming request and call `responder.into_websocket(AcceptOptions::new())`:

```rust,no_run
#[cfg(all(feature = "http", feature = "tokio"))]
async fn upgrade_ws(exchange: fulmar::http::tokio::Exchange) {
  use fulmar::http::{AcceptOptions, Response, StatusCode};

  let (request, responder) = exchange.into_parts();
  if request.head().fields().get("origin") != Some(b"https://example.com".as_slice()) {
    let _ = responder.respond(Response::new(StatusCode::FORBIDDEN)).await;
    return;
  }
  match responder
    .into_websocket(AcceptOptions::new().with_max_message_size(1024 * 1024))
    .await
  {
    Ok(mut ws) => {
      while let Some(Ok(message)) = ws.next().await {
        if ws.send(message).await.is_err() {
          break;
        }
      }
    }
    Err(err) => {
      let answer = err.suggested_response();
      if let Some(responder) = err.into_responder() {
        let _ = responder.respond(answer).await;
      }
    }
  }
}
```

### Sans-I/O protocol cores (`fulmar::proto::*`)

Embed the `no_std` cores directly on any transport, runtime, FFI boundary, or bare-metal target:

```rust,ignore
use fulmar::proto::websocket::{Connection, ConnectionConfig, connection::role};

let mut conn = Connection::new(role::Server, negotiated, ConnectionConfig::default(), now);
let mut events = conn.handle(now, &mut rx_buf)?;
while let Some(ev) = events.next() { /* handle borrowed frame/control events */ }
while let Some(n) = conn.poll_transmit(now, &mut tx_buf)? { /* write &tx_buf[..n] */ }
let next_deadline = conn.poll_timeout();
```

## Timeouts and limits to check before exposing to the network

| Area | Setting | Default | What to check |
|---|---|---:|---|
| Client timeouts (`Timeouts::client`) | `resolve` / `connect` / `proxy` / `tls` | `5 s` / `10 s` / `10 s` / `10 s` | Happy Eyeballs spacing is `250 ms`; `TCP_NODELAY` is `true` |
| Client timeouts | `pool_wait` / `response_head` / `body` / `write` | `30 s` / `60 s` / `30 s` / `30 s` | `continue_wait` is `1 s`; `idle` is `30 s`; `linger` is `5 s` |
| **Client total timeout** | **`total`** | **`None`** | **Set `with_total_timeout`** so slow-drip peers cannot hold a call open indefinitely |
| Server timeouts (`Timeouts::server`) | `AcceptorOptions::tls_timeout` / `request_head` / `body` / `write` | `10 s` / `30 s` / `30 s` / `30 s` | `idle` is `75 s`; `linger` is `5 s`; `drain` is `30 s` |
| Client limits (`Limits::client`) | `max_head_bytes` / `max_fields` / `max_body_bytes` | `64 KiB` / `256` / **`None`** | HTTP/1.1 hard-caps heads at `16 KiB` / `64` lines; **pass a cap to `collect(limit)`** or set `with_max_body_bytes` |
| Client decompression (`Limits`) | `max_decoded_bytes` / `max_expansion` | `None` / `Some(100)` | Expansion ratio is checked after the first `64 KiB` |
| Server limits (`Limits::server`) | `max_head_bytes` / `max_fields` / `max_body_bytes` | `16 KiB` / `100` / `1 MiB` | `max_interim`: `8` sent (`16` client); `max_drain_bytes` & `send_high_water`: `64 KiB` |
| Pool (`PoolLimits`) | per-origin / shared / draining / waiters / global / idle | `100` / `1` / `16` / `1,024` / `1,024` / `256` | `urgent_reserve = 0`; idle HTTP/2 connections do not evict under `max_connections` |
| Server accept (`ServeOptions`) | `max_connections` / **`max_per_address`** | `10,000` / **`None`** | **Set `with_max_per_address`** on internet-facing listeners (omit behind a reverse proxy) |
| HTTP/2 (`h2::Options`) | `max_concurrent_streams` / `keep_alive` | `1,024` / `None` (client); `128` / `60 s` + `20 s` (server) | `handshake` is `10 s`; windows `8 MiB`/`1 MiB` (client), `2 MiB`/`65,535 B` (server) |
| **WebSocket (`fulmar-reactor`)** | **`max_message_size` / timers** | **`64 MiB` / none** | **Lower `max_message_size`** for untrusted peers and wrap `next()`/`send()`/`close()` in timeouts |

## Re-exported modules

| Module | Underlying crate | Feature | `no_std`? |
|--------|------------------|---------|:---------:|
| `proto::http_semantics` | [`http-semantics`] | `http-semantics` *(implied by `h1-proto` / `h2-proto` / `formdata`)* | yes |
| `proto::h1` | [`h1-proto`] | `h1-proto` *(implied by `websocket` / `h1`)* | yes |
| `proto::h2` | [`h2-proto`] | `h2-proto` *(implied by `h2`)* | yes |
| `proto::formdata` | [`formdata-proto`] | `formdata` | yes |
| `proto::jsonrpc` | [`jsonrpc-proto`] | `jsonrpc-proto` | yes |
| `proto::uri` | [`uri-proto`] | `uri` | yes |
| `proto::websocket` | [`websocket-proto`] | `websocket` *(default)* | yes |
| `trace` | [`fulmar-trace`] | `trace` *(default)* | yes |
| `net` | [`fulmar-net`] | `net` | std |
| `http` | [`fulmar-http`] | `http` | std |
| `h1` | [`fulmar-h1`] | `h1` | std |
| `h2` | [`fulmar-h2`] | `h2` | std |
| `reactor` | [`fulmar-reactor`] | `reactor` (`tokio` default, or `smol`) | std |
| `compio` | [`fulmar-compio`] | `compio` | std |

## Feature flags

| Flag | What it enables | `std`? |
|------|-----------------|:------:|
| `std` *(default)* | `std` tier for enabled protocol cores | std |
| `alloc` | `no_std` + `alloc` heap tier for enabled cores | no_std |
| `no-atomic` | `no_std` heap tier via `portable-atomic` for targets without native atomic CAS | no_std |
| `http-semantics` | `proto::http_semantics` (RFC 9110 shared semantics) | no_std |
| `h1-proto` | `proto::h1` + `http-semantics` (RFC 9110 / 9112) | no_std |
| `h2-proto` | `proto::h2` + `http-semantics` (RFC 9113 / 7541 / 8441 / 9218) | no_std |
| `formdata` | `proto::formdata` + `http-semantics` (RFC 7578 / 2046) | no_std |
| `jsonrpc-proto` | `proto::jsonrpc` (JSON-RPC 2.0 wire layer) | no_std |
| `uri` | `proto::uri` (`uri-proto`: RFC 3986 URIs, HTTP(S)/WS(S) endpoints, strict percent-encoding) | no_std |
| `websocket` *(default)* | `proto::websocket` + `h1-proto` (RFC 6455 / 7692 / 8441) | no_std |
| `trace` *(default)* | `trace` (`fulmar-trace` optional tracing shim) | no_std |
| `net` | `net` (`fulmar-net` dialling, TLS, proxies, and connection pool; implies `trace`, `std`) | std |
| `http` | `http` (`fulmar-http` pooled HTTP client and server over `fulmar-net`, `fulmar-h1`, and optionally `fulmar-h2`; implies `trace`, `std`) | std |
| `h1` | `h1` (`fulmar-h1` HTTP/1.1 engine and driver; implies `h1-proto`, `trace`, `std`) | std |
| `h2` | `h2` (`fulmar-h2` HTTP/2 driver; implies `h2-proto`, `trace`, `std`, and enables `fulmar-http/h2` when `http` is enabled) | std |
| `reactor` | `reactor` (`fulmar-reactor` runtime-generic WebSocket driver; implies `websocket`, `trace`, `std`, and enables `websocket` on `fulmar-h1` and `fulmar-http` when enabled) | std |
| `tokio` *(default)* | `reactor` + `fulmar-reactor/tokio` (and `fulmar-net/tokio`, `fulmar-h1/tokio`, `fulmar-h2/tokio`, `fulmar-http/tokio` when enabled) | std |
| `smol` | `reactor` + `fulmar-reactor/smol` (and `fulmar-net/smol`, `fulmar-h1/smol`, `fulmar-h2/smol`, `fulmar-http/smol` when enabled) | std |
| `blocking` | blocking HTTP/1.1 client and dialer (`fulmar-net/blocking`, `fulmar-h1/blocking`, `fulmar-http/blocking`) with no async runtime | std |
| `compio` | `compio` (`fulmar-compio` thread-per-core WebSocket driver; implies `websocket`, `trace`, `std`) | std |
| `tls` | rustls (`aws-lc-rs`) on enabled drivers, `fulmar-net`, and `fulmar-http`; alias of `tls-aws-lc-rs` | std |
| `tls-aws-lc-rs` | rustls with the `aws-lc-rs` crypto provider | std |
| `tls-ring` | rustls with the `ring` crypto provider; with both enabled, `aws-lc-rs` is chosen | std |
| `platform-roots` | system trust anchors for `fulmar-net`, `fulmar-http`, and `fulmar-reactor` clients | std |
| `deflate` | RFC 7692 permessage-deflate on `websocket-proto` and enabled drivers | no_std + alloc (core) / std (drivers) |
| `decompress` | bounded streaming `gzip`/`deflate` response decompression in `http-semantics` and `fulmar-http` | no_std (core) / std (`fulmar-http`) |
| `tracing` | forwards `tracing` instrumentation to `fulmar-trace` and enabled drivers | std |
| `assert-contracts` | opt-in panic on caller-contract violations in `websocket-proto` | no_std |
| `memspan` | SIMD scanning in `http-semantics` and `h1-proto` via `memspan` | no_std |

MSRV: **1.100**.

## License

`fulmar` is under the terms of both the MIT license and the Apache License
(Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[coming-from]: https://github.com/slatetrade/fulmar/blob/main/guides/coming-from-hyper-and-reqwest.md
[examples]: https://github.com/slatetrade/fulmar/tree/main/fulmar-http/examples
[ex-server]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-server.rs
[ex-streaming]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-streaming.rs
[`http-semantics`]: https://crates.io/crates/http-semantics
[`formdata-proto`]: https://crates.io/crates/formdata-proto
[`jsonrpc-proto`]: https://crates.io/crates/jsonrpc-proto
[`uri-proto`]: https://crates.io/crates/uri-proto
[`h1-proto`]: https://crates.io/crates/h1-proto
[`h2-proto`]: https://crates.io/crates/h2-proto
[`websocket-proto`]: https://crates.io/crates/websocket-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
[`fulmar-net`]: https://crates.io/crates/fulmar-net
[`fulmar-http`]: https://crates.io/crates/fulmar-http
[`fulmar-h1`]: https://crates.io/crates/fulmar-h1
[`fulmar-h2`]: https://crates.io/crates/fulmar-h2
[`fulmar-reactor`]: https://crates.io/crates/fulmar-reactor
[`fulmar-compio`]: https://crates.io/crates/fulmar-compio
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar
[docs-url]: https://docs.rs/fulmar
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
