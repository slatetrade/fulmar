<div align="center">

<h1>fulmar-http</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**One HTTP client and one HTTP server over HTTP/1.1 and HTTP/2, with TLS, connection pooling, graceful drain, bounded decompression, and one-port WebSocket upgrade.**

</div>

---

## Overview

`fulmar-http` provides a cloneable pooled HTTP client ([`ClientHandle`], plus a synchronous
`blocking::Client` with no async runtime) and a unified HTTP server ([`ServerConnection`] and
[`serve`]) that speak HTTP/1.1 and opt-in HTTP/2 (`h2` feature) through the same request, response,
body, and error types. It runs on `tokio` (default) or `smol`, preserves request targets and header
bytes verbatim on the wire, applies explicit per-phase timeouts and limits, and upgrades selected
routes to WebSocket in place (`websocket` feature).

Coming from another Rust HTTP stack? See the [Coming from hyper and reqwest][coming-from] guide and
the compiled examples in [`fulmar-http/examples/`][examples].

## What it does not do

- **Not published yet:** its TLS stands on `fulmar-net` and `fulmar-tls` (rustls 0.24 pre-release),
  so a crates.io release waits for rustls 0.24.0 to be stable.
- **No HTTP/3 in the first release.** First-release guides and examples cover HTTP/1.1 and HTTP/2.
- **No automatic redirects by default** (`redirects = 0`). Enable them explicitly with
  [`ClientOptions::with_redirects`]; when enabled, cross-origin sensitive fields are stripped and
  `https` is never downgraded to `http`.
- **No cookie jar, web router, middleware stack, or HTML/JSON framework.** Applications route on
  `request.head().method()` / `request.head().path()` directly or layer their own router on top.
- **No `br` (Brotli) or `zstd` decompression.** The optional `decompress` feature streams `gzip`
  and `deflate` under bounded size and expansion caps.
- **No automatic retries when the server may have acted.** Only failures classified as
  `RetryClass::Unprocessed` (or `RetryClass::IdleClosed` on requests marked idempotent) retry once;
  pass `Request::with_retry(false)` to disable all automatic retries.
- **No silent error-on-4xx/5xx.** Every HTTP response status (`2xx`, `4xx`, `5xx`) is returned as
  `Ok(Response)` so callers can read status, headers, and error bodies uniformly.

## From nothing to production

Add `fulmar-http` with the features you need:

```toml
# Async HTTP/1.1 + HTTP/2 client and server on tokio, with TLS, decompression, and WebSocket
fulmar-http = { version = "0.0.0", features = ["tokio", "h2", "tls", "decompress", "websocket"] }

# Blocking HTTP/1.1 client with TLS and zero async runtime in the dependency tree
fulmar-http = { version = "0.0.0", default-features = false, features = ["blocking", "tls"] }
```

### 1. Client (async and blocking)

Create one [`ClientHandle`] and clone it freely across tasks (all clones share one connection
pool). Always set a `total` timeout and pass a byte cap to `collect(limit)` when talking to peers
on a network:

```rust,no_run
#[cfg(feature = "tokio")]
async fn run_client() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar_http::{ClientOptions, Request, Timeouts, tokio::ClientHandle};
  use std::time::Duration;

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(10))))
      .with_https_only(true),
  )?;

  let request = Request::post("https://api.example.com/v1/orders")?
    .with_field("content-type", "application/json")?
    .with_retry(false) // never auto-retry a non-repeatable POST
    .with_body(r#"{"ok":true}"#);

  let response = client.send_request(request).await?;
  let status = response.status();
  let body = response.into_body().collect(4 * 1024 * 1024).await?;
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
  let request = Request::post("https://api.example.com/v1/orders")?
    .with_field("content-type", "application/json")?
    .with_retry(false)
    .with_body(r#"{"ok":true}"#);

  let response = client.send_request(request)?;
  let status = response.status();
  let body = response.into_body().collect(4 * 1024 * 1024)?;
  let _ = (status, body);
  Ok(())
}
```

Compiled examples: [`examples/http-client.rs`][ex-client],
[`examples/http-blocking-client.rs`][ex-blocking], [`examples/signed_api.rs`][ex-signed].

### 2. Server (`serve` and `ServerConnection`)

Use [`serve`] for the accept loop, total and per-address connection limits, and graceful drain on
shutdown. Each [`Exchange`] yields a [`Request`] and a linear [`Responder`]; dropping an unanswered
`Responder` sends `500 Internal Server Error` automatically:

```rust,no_run
# #[cfg(feature = "tokio")]
# async fn run_serve(
#   listener: agnostic_net::tokio::TcpListener,
#   stop: std::future::Pending<()>,
# ) -> Result<usize, fulmar_http::OptionsError> {
use fulmar_http::{
  AcceptorOptions, Limits, Response, StatusCode, Timeouts,
  tokio::{ServeOptions, ServerOptions},
};

let server = ServerOptions::new(AcceptorOptions::new())?
  .with_limits(Limits::server().with_max_body_bytes(Some(1024 * 1024)))
  .with_timeouts(Timeouts::server());

// Set `with_max_per_address` on direct internet-facing listeners (omit behind a reverse proxy).
let options = ServeOptions::new(server)
  .with_max_connections(4_096)
  .with_max_per_address(64);

let still_open = fulmar_http::serve::<agnostic_net::tokio::Net, _, _, _>(
  listener,
  options,
  |exchange| async move {
    let (request, responder) = exchange.into_parts();
    let answer = match (request.head().method().as_str(), request.head().path()) {
      ("GET", "/health") => Response::new(StatusCode::OK).with_body("ok"),
      _ => Response::new(StatusCode::NOT_FOUND),
    };
    let _ = responder.respond(answer).await;
  },
  stop,
)
.await;
#   Ok(still_open)
# }
# fn main() {
#   #[cfg(feature = "tokio")]
#   let _ = run_serve;
# }
```

When you manage the accept loop yourself, call [`ServerConnection::accept`] inside each
connection's own task (never inside the accept loop, because TLS and HTTP/2 preface detection read
from the socket) and pull exchanges with [`ServerConnection::next_request`] (or drive `!Send`
handlers inline with [`ServerConnection::drive_with`]).

Compiled examples: [`examples/http-server.rs`][ex-server], [`examples/http-serve.rs`][ex-http-serve].

### 3. TLS (client and server)

Enable `tls` (`aws-lc-rs`, default when both providers are enabled) or `tls-ring`.

- **Client:** `https://` origins work out of the box with Mozilla's roots (shared process-wide
  session cache). Pass `TlsClient::platform_roots()` (with `platform-roots`) to trust the OS store
  and `SSL_CERT_FILE`/`SSL_CERT_DIR`, or `TlsClient::from_config(arc_config)` for a custom rustls
  `ClientConfig`. When `h2` is enabled, the client offers `[Version::H2, Version::Http11]` via ALPN
  (override with `ClientOptions::with_versions`).
- **Server:** build a `TlsServer` from a rustls `ServerConfig` and the HTTP versions to advertise
  by ALPN, attach it to [`AcceptorOptions`], and bound the handshake with `with_tls_timeout`:

```rust,no_run
# #[cfg(all(feature = "tokio", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
# fn build_tls(
#   client_cfg: std::sync::Arc<fulmar_net::rustls::ClientConfig>,
#   server_cfg: fulmar_net::rustls::ServerConfig,
# ) -> Result<(fulmar_http::tokio::ClientHandle, fulmar_http::tokio::ServerOptions), fulmar_http::OptionsError> {
use fulmar_http::{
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
#   Ok((client, server))
# }
# fn main() {
#   #[cfg(all(feature = "tokio", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
#   let _ = build_tls;
# }
```

Compiled example: [`examples/http-tls.rs`][ex-tls].

### 4. Connection pool

Every [`ClientHandle`] wraps one connection pool shared across all its clones. Over HTTP/1.1, each
connection is exclusive (one in-flight exchange at a time); over HTTP/2 (`h2` feature),
`max_shared_per_origin` (default `1`) multiplexed connections carry concurrent streams to an
origin. Reserve slots for priority traffic with `urgent_reserve` + `Request::with_lane`, and
inspect live pool state with [`ClientHandle::stats`]:

```rust,no_run
#[cfg(feature = "tokio")]
async fn run_pooled() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar_http::{ClientOptions, Lane, PoolLimits, Request, tokio::ClientHandle};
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

  let urgent = Request::get("https://api.example.com/health")?.with_lane(Lane::Urgent);
  let _resp = client.send_request(urgent).await?;
  let stats = client.stats();
  let _ = (stats.busy(), stats.idle(), stats.shared(), stats.waiting());
  Ok(())
}
```

Compiled example: [`examples/http-pool.rs`][ex-pool].

### 5. Streaming bodies and trailers

Stream uploads with [`Body::channel`] (backpressured at `max_buffered` bytes), read response chunks
incrementally with `Body::data()` (then `Body::trailers()` after EOF — note `collect()` discards
trailers), and stream server responses with `Responder::start` + [`BodyWriter`]. Dropping an
unfinished `BodyWriter` closes or resets the exchange so no peer can mistake a truncated body for a
complete one:

```rust,no_run
#[cfg(feature = "tokio")]
async fn stream_client(
  client: &fulmar_http::tokio::ClientHandle,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use fulmar_http::{Body, Bytes, Request};

  let (mut tx, body) = Body::channel(64 * 1024);
  let req = Request::post("http://127.0.0.1:8080/upload")?.with_body(body);

  // Drive the upload alongside `send_request`. Over HTTP/1.1 the caller drives the connection,
  // so `send_request` and `tx.send` must be polled concurrently.
  let upload = async move {
    let _ = tx.send(Bytes::from(b"chunk-1\n".to_vec())).await;
    let _ = tx.send(Bytes::from(b"chunk-2\n".to_vec())).await;
    tx.finish(None);
  };
  let (response, ()) = futures_util::join!(client.send_request(req), upload);
  let mut resp_body = response?.into_body();
  while let Some(chunk) = resp_body.data().await {
    let bytes = chunk?;
    let _ = bytes.len();
  }
  let _trailers = resp_body.trailers();
  Ok(())
}
```

Server streaming response with trailers:

```rust,no_run
#[cfg(feature = "tokio")]
async fn stream_server(exchange: fulmar_http::tokio::Exchange) {
  use fulmar_http::{BodyLength, Fields, Response, StatusCode};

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

Compiled example: [`examples/http-streaming.rs`][ex-streaming].

### 6. WebSocket (one-port HTTP + WebSocket)

With the `websocket` feature, a server handler inspects headers (such as `Origin` or credentials)
and upgrades matching requests in place over HTTP/1.1 (`101`) or HTTP/2 Extended CONNECT (`200`,
RFC 8441) using `Responder::into_websocket`. On an established `WebSocket`, liveness, read, write,
and close deadlines are owned by the caller:

```rust,no_run
# #[cfg(all(feature = "tokio", feature = "websocket"))]
# async fn run_one_port(
#   listener: agnostic_net::tokio::TcpListener,
#   options: fulmar_http::tokio::ServeOptions,
#   stop: std::future::Pending<()>,
# ) -> usize {
use fulmar_http::{AcceptOptions, Response, StatusCode};
use std::time::Duration;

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
      let ws_opts = AcceptOptions::new().with_max_message_size(1024 * 1024);
      let mut ws = match responder.into_websocket(ws_opts).await {
        Ok(ws) => ws,
        Err(err) => {
          let answer = err.suggested_response();
          if let Some(responder) = err.into_responder() {
            let _ = responder.respond(answer).await;
          }
          return;
        }
      };
      while let Ok(Some(Ok(message))) = tokio::time::timeout(Duration::from_secs(60), ws.next()).await {
        if tokio::time::timeout(Duration::from_secs(10), ws.send(message)).await.is_err() {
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

Compiled examples: [`examples/http-websocket.rs`][ex-ws],
[`examples/http-autobahn-server.rs`][ex-autobahn].

## Before putting it onto the net: timeouts and limits

Every default below is taken directly from [`Timeouts`], [`Limits`], [`PoolLimits`],
[`ServeOptions`], [`AcceptorOptions`], [`DialOptions`], `h2::Options`, and `fulmar-reactor`.
Review the rows marked **Check before exposing** before putting a client or server on an untrusted
network.

### Exchange and transport timeouts (`Timeouts`, `AcceptorOptions`)

| Setting | Client default | Server default | What it bounds |
|---|---:|---:|---|
| `resolve` | `5 s` | — | DNS lookup from host to addresses |
| `connect` | `10 s` | — | TCP connect (Happy Eyeballs attempt spacing: `250 ms`) |
| `proxy` | `10 s` | — | HTTP `CONNECT` proxy handshake |
| `tls` / `AcceptorOptions::tls_timeout` | `10 s` | `10 s` | TLS handshake (server sets this on `AcceptorOptions`, not `Timeouts::tls`) |
| `pool_wait` | `30 s` | — | Waiting for a connection or HTTP/2 stream slot |
| `request_head` | — | `30 s` | First byte (or accept) to end of request head (server answers `408`) |
| `continue_wait` | `1 s` | — | Waiting for `100 Continue` before sending body anyway |
| `response_head` | `60 s` | — | End of request to final response head |
| `body` | `30 s` | `30 s` | Idle gap waiting for the next bytes of a body |
| `write` | `30 s` | `30 s` | Peer accepting zero outbound bytes (also flushes) |
| `idle` | `30 s` | `75 s` | Idle keep-alive gap between exchanges (clean close, not an error) |
| `linger` | `5 s` | `5 s` | Waiting for peer close after half-close (clean close, not an error) |
| `drain` | — | `30 s` | Graceful shutdown window after `stop` resolves |
| **`total`** | **`None`** | — | **Check before exposing:** whole-exchange wall clock (dial + retries + redirects + body); set via `ClientOptions::with_total_timeout` or `Request::with_total_timeout` |

### Message and body limits (`Limits`)

| Setting | Client default | Server default | Notes |
|---|---:|---:|---|
| `max_head_bytes` | `64 KiB` | `16 KiB` | HTTP/1.1 always enforces a hard `16 KiB` ceiling |
| `max_fields` | `256` | `100` | HTTP/1.1 always enforces a hard `64`-line ceiling |
| **`max_body_bytes`** | **`None`** | **`1 MiB`** | **Check before exposing:** client bodies are unbounded so streaming downloads work; always pass an explicit limit to `Body::collect(limit)` or set `with_max_body_bytes` |
| `max_decoded_bytes` | `None` | — | Uncompressed byte cap when `decompress` is enabled |
| `max_expansion` | `Some(100)` | — | Max decompressed-to-compressed ratio after the first `64 KiB` |
| `max_interim` | `16` | `8` | Max `1xx` interim responses received (client) / sent (server) |
| `max_drain_bytes` | `64 KiB` | `64 KiB` | Unread body bytes drained to reuse a connection before closing it |
| `send_high_water` | `64 KiB` | `64 KiB` | Buffered outbound bytes before `BodyWriter::send` backpressures |

### Pool, server accept loop, HTTP/2, and WebSocket bounds

| Component & setting | Default | Notes |
|---|---:|---|
| `PoolLimits::max_connections_per_origin` | `100` | Exclusive connections + active dials per origin |
| `PoolLimits::max_shared_per_origin` | `1` | Open multiplexed HTTP/2 connections per origin |
| `PoolLimits::max_draining_per_origin` | `16` | Draining HTTP/2 connections per origin before dials pause |
| `PoolLimits::urgent_reserve` | `0` | Per-origin places reserved for `Lane::Urgent` |
| `PoolLimits::max_waiters_per_origin` | `1,024` | Queued requests per origin before `ErrorKind::PoolFull` |
| `PoolLimits::max_connections` | `1,024` | Global connection cap (evicts oldest idle HTTP/1.1; idle HTTP/2 does not evict) |
| `PoolLimits::max_idle` | `256` | Global idle HTTP/1.1 connection cap |
| `ServeOptions::max_connections` | `10,000` | Total concurrent accepted connections in `serve` |
| **`ServeOptions::max_per_address`** | **`None`** | **Check before exposing:** set on direct internet-facing listeners (counts per IPv4 or IPv6 `/64`); leave unset behind a reverse proxy |
| `h2::Options::max_concurrent_streams` | `1,024` (client) / `128` (server) | Concurrent streams per HTTP/2 connection (`handshake`: `10 s`) |
| `h2::Options::connection_window` / `stream_window` | `8 MiB` / `1 MiB` (client); `2 MiB` / `65,535 B` (server) | Flow-control windows (`max_stream_window`: `4 MiB` client / `1 MiB` server) |
| `h2::Options::keep_alive` | `None` (client) / `60 s` + `20 s` timeout (server) | Set on client for long-lived streams; `while_idle(false)` by default |
| **WebSocket (`ClientOptions` / `AcceptOptions`)** | **`64 MiB` max message, no timers** | **Check before exposing:** lower `with_max_message_size` for untrusted peers and wrap `next()`, `send()`, and `close()` in timeouts |

## What stays different between HTTP/1.1 and HTTP/2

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

## What is left to the handler

`fulmar-http` enforces wire framing, message syntax, transport limits, and protocol state machines,
while leaving resource and application semantics to your handler. In the order a request moves
through a service, each item below lists what your handler is responsible for, its RFC 9110
section, and what the library already does by itself.

### Connection and TLS identity

- **Do not treat requests on the same connection as one user agent** unless the connection is
  secured and bound to that specific client (for example via client TLS authentication on an
  unshared link) (RFC 9110 §3.3). *Library:* serves multiple requests over persistent HTTP/1.1 and
  multiplexed HTTP/2 connections and exposes peer and TLS details on `ConnectInfo`, without
  attributing identity across exchanges.
- **Check the target authority against your TLS certificate and configured virtual hosts**, and
  decide whether to reject `https` requests that arrived over a plaintext socket when not behind a
  trusted TLS-terminating gateway (RFC 9110 §§4.3.4, 7.4). *Library:* completes the TLS handshake
  using your `ServerConfig`, validates `Host` / `:authority` syntax, and passes the parsed scheme
  and `authority()` to the handler.

### Routing, methods, and request handling

- **Support `GET` and `HEAD` on general-purpose services**, and return `405 Method Not Allowed`
  with an `Allow` header listing the target resource's supported methods whenever a method is
  refused (RFC 9110 §§9.1, 10.2.1, 15.5.6). *Library:* accepts any valid method token (up to 23
  bytes) in `RequestHead::method()` and omits response body octets automatically for `HEAD`.
- **Keep safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) free of unsafe side effects** (RFC 9110
  §9.2.1). *Library:* delivers every request to the handler without interpreting application state.
- **Choose the right status and validators for `PUT`**: answer `201 Created` when creating a new
  representation, `200 OK` or `204 No Content` when updating an existing one, an appropriate `3xx`
  when directing the client to apply the `PUT` to another URI, and include `ETag` or
  `Last-Modified` on success only if the representation was stored untransformed and the validator
  reflects what was stored (RFC 9110 §9.3.4). *Library:* frames and streams the request body and
  writes the status and headers your handler returns.
- **Treat request `Content-Location` as transitory context only**: do not store it as
  representation metadata and do not let it alter request semantics (RFC 9110 §8.7). *Library:*
  passes `content-location` through `RequestHead::fields()` verbatim.
- **Ask for request `Content-Type` via `Fields::get_single("content-type")` when reading a body by
  its type**, and answer `400 Bad Request` if it is repeated (RFC 9110 §§5.3, 8.3.1).
- **Ignore request `Content-Range` on methods that define no semantics for it** (RFC 9110 §14.4).
  *Library:* passes `content-range` untouched; `http-semantics::range::ContentRange::parse` parses
  values when called by the handler.
- **Interpret any application or extension headers you inspect per their definitions**, and keep
  your configured `Limits` at least as generous as protocol element lengths your service generates
  (RFC 9110 §§2.3, 2.4). *Library:* validates core HTTP framing, targets, and `Limits::server()`
  bounds, and exposes remaining fields raw in `Fields`.

### Authentication and content negotiation

- **Include a `WWW-Authenticate` header with at least one applicable challenge on every `401
  Unauthorized` response**, and write a challenge's `realm`, if it has one, as a quoted string
  (`realm="..."`) (RFC 9110 §§11.5, 11.6.1, 15.5.2). *Library:* writes the headers you attach to
  `401` responses without synthesizing challenges.
- **Omit `Accept-Encoding` on `415 Unsupported Media Type` responses** when the rejection is
  unrelated to content codings (RFC 9110 §12.5.3). *Library:* leaves `415` headers to the handler
  (`http-semantics::negotiation` provides `Accept-Encoding` matching when invoked).

### Preconditions and range requests

- **Evaluate conditional request headers (`If-Match`, `If-Unmodified-Since`, `If-None-Match`,
  `If-Modified-Since`, `If-Range`) after normal request checks** (routing, auth, input validation)
  and just before performing the action or generating response content — and ignore all
  preconditions if the unconditional response would not have been `2xx` or `412` (RFC 9110
  §13.2.1). *Library:* delivers conditional fields untouched;
  `http-semantics::conditional::Preconditions` implements the full RFC 9110 §13.2.2 precedence
  algorithm once your handler supplies the selected representation's validators.
- **Ignore `Range` on methods without defined range semantics or with range units you do not
  understand**, and **ignore `If-Range` on resources that do not support range requests** (RFC 9110
  §§13.1.5, 14.2). *Library:* passes `range` and `if-range` untouched;
  `http-semantics::conditional::Preconditions` and `http-semantics::range::RangesSpecifier`
  evaluate byte ranges for `GET` when your handler invokes them.

### Response validators, encodings, and status-specific metadata

- **Mark entity tags weak with the exact case-sensitive `W/` prefix** whenever the tag does not
  meet strong comparison guarantees (RFC 9110 §8.8.3). *Library:* sends whatever `etag` value you
  attach (`http-semantics::validator::EntityTag` parses and compares strong and weak tags).
- **Never generate a `Last-Modified` timestamp later than the response `Date`** (clamp future
  derived timestamps to `Date`), and **do not generate `Last-Modified` on a host without a clock**
  unless another clocked system assigned it (RFC 9110 §8.8.2.1). *Library:* stamps `Date`
  automatically from the system clock when absent (or omits it at the engine layer when no clock is
  configured) and leaves `last-modified` to the handler.
- **Send `Content-Encoding` listing every content coding your handler applied, in the order
  applied** (RFC 9110 §8.4). *Library:* streams server response bodies verbatim without
  compressing them or synthesizing `content-encoding`.
- **Only send `Content-Length` on a `HEAD` or `304 Not Modified` response when it equals the exact
  decimal octet length of the corresponding `GET` / `200` representation** (RFC 9110 §8.6).
  *Library:* suppresses response body octets on `HEAD` and `304` while writing `content-length`
  from the length or header your handler supplies.
- **On `304 Not Modified`, include `Content-Location`, `Date`, `ETag`, `Vary`, `Cache-Control`,
  and `Expires`** whenever they would have been sent in a `200 OK` response for the same request
  (RFC 9110 §15.4.5). *Library:* adds `Date` automatically if absent and omits any body, leaving
  the other five metadata fields to the handler.
- **On `206 Partial Content`, include `Date`, `Cache-Control`, `ETag`, `Expires`,
  `Content-Location`, and `Vary`** whenever a `200 OK` response would send them, and when the `206`
  is not answering a conditional `If-Range` request (or representation metadata may be unknown to
  the recipient), include all representation metadata headers that `200 OK` would send (RFC 9110
  §15.3.7). *Library:* adds `Date` automatically if absent and leaves the remaining metadata to the
  handler.
- **Frame single-range vs multi-range `206 Partial Content` responses accurately**: for a single
  range, send a `Content-Range` header describing the enclosed range and never use
  `multipart/byteranges`; for multiple ranges, send `Content-Type: multipart/byteranges;
  boundary=...` with matching multipart boundaries and do not put `Content-Range` in the outer HTTP
  header section (RFC 9110 §§15.3.7.1, 15.3.7.2). *Library:* frames the bytes you provide;
  `http-semantics::range::ContentRange` formats single-part headers and
  `http-semantics::range::multipart` formats per-part headers and final boundaries while leaving
  the outer `Content-Type` header to the handler.

### Protocol upgrades

- **Only switch protocols to a protocol the client offered** in `Upgrade` (HTTP/1.1) or `:protocol`
  (HTTP/2 Extended CONNECT), and **only when the new protocol can honor the received request's
  semantics** (RFC 9110 §7.8). *Library:* verifies on HTTP/1.1 that an upgrade offer was present
  and, for `Responder::into_websocket`, verifies `GET`, the `websocket` protocol token, and the
  WebSocket handshake headers; for generic `Responder::upgrade`, checking `RequestHead::protocol()`
  and method semantics is up to the handler.
- **Include an `Upgrade` header listing acceptable protocols in descending preference order on
  every `426 Upgrade Required` response** (RFC 9110 §§7.8, 15.5.22). *Library:* populates
  `Upgrade: websocket` in `UpgradeError::suggested_response()` for refused WebSocket handshakes and
  leaves `Upgrade` on hand-built `426` responses to the handler.

### Outbound header hygiene and connection options

- **Do not emit duplicate header lines with the same name** (other than `Set-Cookie`) unless that
  header's definition permits comma-separated list recombination (RFC 9110 §5.3). *Library:*
  prevents duplicate `Host` and `Content-Length` on the wire and provides `Fields::set` (replace)
  beside `Fields::append` (add), without enforcing per-header singleton rules for arbitrary names.
- **Over HTTP/1.1, list every custom hop-by-hop control header name in `Connection`**, and **never
  list end-to-end content or representation headers as `Connection` options** (RFC 9110 §7.6.1).
  *Library:* manages `Connection: close`, `keep-alive`, and `upgrade` on HTTP/1.1 and strips
  connection-specific headers on HTTP/2, without maintaining a registry of custom hop-by-hop versus
  end-to-end header names.

## License

`fulmar-http` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[coming-from]: https://github.com/slatetrade/fulmar/blob/main/guides/coming-from-hyper-and-reqwest.md
[examples]: https://github.com/slatetrade/fulmar/tree/main/fulmar-http/examples
[ex-client]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-client.rs
[ex-blocking]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-blocking-client.rs
[ex-signed]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/signed_api.rs
[ex-server]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-server.rs
[ex-http-serve]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-serve.rs
[ex-tls]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-tls.rs
[ex-pool]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-pool.rs
[ex-streaming]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-streaming.rs
[ex-ws]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-websocket.rs
[ex-autobahn]: https://github.com/slatetrade/fulmar/blob/main/fulmar-http/examples/http-autobahn-server.rs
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
