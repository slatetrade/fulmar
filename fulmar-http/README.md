<div align="center">

<h1>fulmar-http</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**One HTTP client and one HTTP server over HTTP/1.1, HTTP/2, and HTTP/3, with TLS, graceful drain, and bounded decompression.**

</div>

---

## Overview

`fulmar-http` provides one cloneable [`ClientHandle`] backed by a shared connection pool and one
unified [`ServerConnection`] / [`serve`] server API over every enabled HTTP version.

- **Exact wire preservation:** the request target and caller-supplied field lines go out in order,
  byte for byte, adding only the framing lines, optional default fields, optional `User-Agent`, and
  optional `Accept-Encoding`.
- **Safe retries only:** at most one automatic retry for failures that cannot have been carried out
  (or stale idle connections for requests marked idempotent), plus a single retry without
  `Expect: 100-continue` after a `417` for known bodies. Callers that never want automatic retries
  pass `Request::with_retry(false)`.
- **Opt-in redirects (default `0`):** automatic redirect following is disabled by default so a
  server cannot redirect a signed or credentialed request to another origin. Call
  `ClientOptions::with_redirects(most)` to follow `301`, `302`, `303`, `307`, and `308` responses
  per RFC 9110 §15.4 without downgrading `https` to `http` or leaking sensitive fields across
  origins, and read the final URI via `Response::redirected_to()`.
- **Bounded decompression (`decompress` feature):** streams `gzip` and `deflate` responses directly
  into caller buffers under `max_decoded_bytes` and `max_expansion` limits.
- **Unified pull server and `serve`:** accept sockets with [`ServerConnection::accept`] (applying
  TCP options, optional TLS via `TlsServer`, and ALPN), pull [`Exchange`]s with
  [`ServerConnection::next_request`], drive `!Send` handlers in place with
  [`ServerConnection::drive_with`], switch protocols to [`Upgraded`] (or upgrade directly to a
  `WebSocket` via `Responder::into_websocket` behind the `websocket` feature), or delegate
  accepting, per-address/total limits, and graceful drain to [`serve`].
- **HTTP/2 beside HTTP/1.1 (`h2` feature, opt-in):** adds HTTP/2 support without changing any
  client or server type signature. On `https` origins the client offers `[Version::H2,
  Version::Http11]` by ALPN (configurable with `ClientOptions::with_versions`); on plain `http`
  origins `ClientOptions::with_h2_prior_knowledge(true)` speaks HTTP/2 with prior knowledge
  (RFC 9113 §3.3). On the server, `TlsServer::from_config(config, &[Version::H2, Version::Http11])`
  selects the version by ALPN, and plain connections inspect the first bytes for the HTTP/2
  connection preface when `ServerOptions::h2_prior_knowledge()` is enabled (default `true`).
  HTTP/2-only tuning lives under the `h2` module (`Options`, `KeepAlive`, `Scheduling`,
  `tcp_options`). Without the `h2` feature, neither `fulmar-h2` nor `h2-proto` enters the
  dependency graph.
- **HTTP/3 beside both, for a client (`h3` feature, opt-in, with one of the TLS features):**
  `ClientOptions::with_http3(true)` discovers HTTP/3 from `Alt-Svc` response headers (RFC 7838,
  same-host `h3` alternatives on any port, up to 256 learned origins, bounded to 7 days), sending
  `Alt-Used` on discovered alternatives and retrying a first-answer `421` once over TCP for
  idempotent requests. `ClientOptions::with_http3_at` names `https` origins that speak HTTP/3
  without waiting for a first TCP answer. A connection to a known HTTP/3 origin is made over QUIC
  first, and over TCP beside it when that has failed, after 100 ms without a packet, or after
  200 ms (at once if the previous dial ended with its request), while TCP requests to a newly
  learned origin start at most one background QUIC attempt per minute. Transport failures back off
  exponentially from 300 s up to 2 days (`ClientHandle::network_changed` clears failures and
  non-persistent alternatives); explicit server refusals (`H3_VERSION_FALLBACK` or `421` on an
  alternative) hold for 2 days. Nothing goes over UDP to plain `http` origins or past a proxy.
  HTTP/3-only tuning lives under the `h3` module (`ClientOptions`, `Limits`).
- **HTTP/3 server beside HTTP/2 and HTTP/1.1 (`h3` + TLS features, opt-in):** serves all three
  versions through the same `ServerConnection`, `Exchange`, `Responder`, `BodyWriter`, and
  `Upgraded` types via `serve_with_http3` (or `ServerConnection::from(fulmar_h3::ServerConnection)`
  when accepting directly), sharing one handler, one `stop`, one connection count, and one `drain`,
  with `ServerOptions::with_alt_svc` advertising `alt-svc: h3=":<port>"; ma=<seconds>` on HTTP/1.1
  and HTTP/2 answers. Without the `h3` feature, neither `fulmar-h3` nor `quinn-proto` enters the
  dependency graph.
- **Runtime-agnostic:** works on `tokio` (default) and `smol`, with TLS over `aws-lc-rs` (`tls` /
  `tls-aws-lc-rs`) or `ring` (`tls-ring`), and optional `platform-roots`.
- **Blocking client (`blocking` feature):** one thread-safe `blocking::Client` backed by a shared
  pool over `std::net::TcpStream` with the same options, wire preservation, retry rules, and
  decompression, and no async runtime in the dependency graph.

## Client Example

```rust,no_run
#[cfg(feature = "tokio")]
async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar_http::{ClientOptions, Request, tokio::ClientHandle};
  use std::time::Duration;

  let client = ClientHandle::new(
    ClientOptions::new().with_total_timeout(Duration::from_secs(10)),
  )?;
  let request = Request::post("http://127.0.0.1:8080/items")?
    .with_field("content-type", "application/json")?
    .with_retry(false)
    .with_body(r#"{"ok":true}"#);

  let response = client.send_request(request).await?;
  let status = response.status();
  let body = response.into_body().collect(16 << 20).await?;
  let _ = (status, body);
  Ok(())
}
```

Without an async runtime (`default-features = false, features = ["blocking", "tls"]`):

```rust,no_run
#[cfg(feature = "blocking")]
fn run_blocking() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar_http::{ClientOptions, Request, blocking::Client};
  use std::time::Duration;

  let client = Client::new(
    ClientOptions::new().with_total_timeout(Duration::from_secs(10)),
  )?;
  let request = Request::post("http://127.0.0.1:8080/items")?
    .with_field("content-type", "application/json")?
    .with_retry(false)
    .with_body(r#"{"ok":true}"#);

  let response = client.send_request(request)?;
  let status = response.status();
  let body = response.into_body().collect(16 << 20)?;
  let _ = (status, body);
  Ok(())
}
```

## Server Example

Accepting connections and pulling exchanges directly (spawning each handler so the loop keeps
polling the connection):

```rust,no_run
# #[cfg(feature = "tokio")]
# async fn run_connection(
#   tcp: agnostic_net::tokio::TcpStream,
#   options: fulmar_http::tokio::ServerOptions,
# ) -> Result<(), fulmar_http::Error> {
#   async fn route(_req: fulmar_http::Request) -> fulmar_http::Response {
#     fulmar_http::Response::new(fulmar_http::StatusCode::OK)
#   }
let mut connection = fulmar_http::tokio::ServerConnection::accept(tcp, &options).await?;
while let Some(exchange) = connection.next_request().await? {
  tokio::spawn(async move {
    let (request, responder) = exchange.into_parts();
    let _ = responder.respond(route(request).await).await;
  });
}
#   Ok(())
# }
# fn main() {
#   #[cfg(feature = "tokio")]
#   let _ = run_connection;
# }
```

The same server with [`serve`], which handles accepting, connection limits, and graceful drain:

```rust,no_run
# #[cfg(feature = "tokio")]
# async fn run_serve(
#   listener: agnostic_net::tokio::TcpListener,
#   options: fulmar_http::tokio::ServeOptions,
#   stop: std::future::Pending<()>,
# ) -> usize {
#   async fn route(_req: fulmar_http::Request) -> fulmar_http::Response {
#     fulmar_http::Response::new(fulmar_http::StatusCode::OK)
#   }
let still_open = fulmar_http::serve::<agnostic_net::tokio::Net, _, _, _>(
  listener,
  options,
  |exchange| async move {
    let (request, responder) = exchange.into_parts();
    let _ = responder.respond(route(request).await).await;
  },
  stop,
)
.await;
#   still_open
# }
# fn main() {
#   #[cfg(feature = "tokio")]
#   let _ = run_serve;
# }
```

## HTTP and WebSocket on One Port

With the `websocket` feature enabled, a handler inspects a request as usual, checks its `Origin`
(or credentials), and either upgrades it in place with `Responder::into_websocket` or answers with
an ordinary HTTP status:

```rust,no_run
# #[cfg(all(feature = "tokio", feature = "websocket"))]
# async fn run_one_port(
#   listener: agnostic_net::tokio::TcpListener,
#   options: fulmar_http::tokio::ServeOptions,
#   stop: std::future::Pending<()>,
# ) -> usize {
use fulmar_http::{AcceptOptions, Response, StatusCode};

fulmar_http::serve::<agnostic_net::tokio::Net, _, _, _>(
  listener,
  options,
  |exchange| async move {
    let (request, responder) = exchange.into_parts();
    if request.head().path() == "/ws" {
      if request.head().fields().get("origin") != Some(b"https://example.com".as_slice()) {
        let _ = responder.respond(Response::new(StatusCode::FORBIDDEN)).await;
        return;
      }
      let mut ws = match responder.into_websocket(AcceptOptions::new()).await {
        Ok(ws) => ws,
        Err(err) => {
          let answer = err.suggested_response();
          if let Some(responder) = err.into_responder() {
            let _ = responder.respond(answer).await;
          }
          return;
        }
      };
      while let Some(Ok(message)) = ws.next().await {
        if ws.send(message).await.is_err() {
          break;
        }
      }
      return;
    }
    let _ = responder
      .respond(Response::new(StatusCode::OK).with_body("hello"))
      .await;
  },
  stop,
)
.await
# }
# fn main() {
#   #[cfg(all(feature = "tokio", feature = "websocket"))]
#   let _ = run_one_port;
# }
```

## What Stays Different Between HTTP/1.1 and HTTP/2

One client and one server API cover both versions. A small set of protocol differences remains
visible to applications:

| | HTTP/1.1 | HTTP/2 |
|---|---|---|
| Target host / authority | In `authority()`, and as a `host` line among the fields | In `authority()` alone — ask `authority()` |
| `content-length`, `transfer-encoding`, `connection` in incoming fields | As they came | Only `content-length` if it was sent; the others do not exist |
| Several `cookie` lines | As they came | One line, joined with `; ` (RFC 9113 §8.2.3) |
| An incoming request that nobody answers | `500`, and the connection closes | `500`, and the connection goes on |
| A second request while the first is under way | Another connection | The same connection |
| A request's `Body::channel`, while nobody reads the answer | Stands still | Moves by itself |
| A response whose `content-length` exceeds `max_body_bytes` | `send_request` returns `Ok(Response)` and reading the body fails | `send_request` returns `Err` carrying `Error::head()` |

## License

`fulmar-http` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-http?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-http?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-http
[docs-url]: https://docs.rs/fulmar-http
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
