# Coming from `hyper` and `reqwest`

This guide maps `reqwest` and `hyper` 1.x concepts onto Fulmar's first release (HTTP/1.1, HTTP/2,
and WebSocket over `fulmar` / `fulmar-http` / `fulmar-reactor`) and explains the behaviors that are
different on purpose.

---

## What is called how

### Client

| `reqwest` / `hyper` | Fulmar (`fulmar::http` / `fulmar-http`) | Notes |
|---|---|---|
| `reqwest::Client` | `ClientHandle<N>` (`tokio::ClientHandle`, `smol::ClientHandle`) | Cheap `Arc` clone; shares one connection pool |
| `reqwest::blocking::Client` | `blocking::Client` (`blocking` feature) | Thread-safe pooled HTTP/1.1 client with zero async runtime in the dependency graph |
| `reqwest::ClientBuilder` | `ClientOptions` | Validated up front by `ClientHandle::new` / `blocking::Client::new` |
| `client.get(url)` / `client.post(url)` | `Request::get(uri)?` / `Request::post(uri)?` + `client.send_request(req).await` | Separate value construction from sending; `send_request` sends nothing before first poll |
| `HeaderMap` / `HeaderValue::set_sensitive` | `Fields` / `Fields::mark_sensitive(name)` | Preserves wire order and repeated lines; `Debug` redacts every field value by default |
| `http::Uri` / `url::Url` | `Origin` + `RequestHead` (or `uri-proto` directly) | Strict RFC 3986 (not WHATWG); path and query go out byte for byte |
| `reqwest::Body` / `http_body::Body` | `Body` (`Body::empty`, `Body::full`, `Body::full_with_trailers`, `Body::channel`, `Body::from_source`) | Same `Body` type on requests and responses; `fulmar-proto/http` bridges `http` / `http-body` |
| `resp.bytes().await` / `resp.text().await` | `resp.into_body().collect(limit).await` | Requires an explicit byte `limit` on every call; discards trailers |
| `resp.chunk().await` / `BodyExt::frame` | `body.data().await` then `body.trailers()` | Pull chunks incrementally, then read trailers after `None` |
| `ClientBuilder::timeout` | `ClientOptions::with_total_timeout` or `Timeouts::with_total` | `total` is `None` by default; per-phase timeouts live in `Timeouts` |
| `ClientBuilder::connect_timeout` | `Timeouts::with_connect` (`10 s` default) | Separate `resolve` (`5 s`), `proxy` (`10 s`), `tls` (`10 s`), `pool_wait` (`30 s`) |
| `ClientBuilder::redirect(Policy)` | `ClientOptions::with_redirects(max)` | Default is `0` (disabled); read final URL via `Response::redirected_to()` |
| `ClientBuilder::https_only(true)` | `ClientOptions::with_https_only(true)` | Rejects plain `http://` before DNS lookup |
| `ClientBuilder::pool_max_idle_per_host` | `PoolLimits` (`ClientOptions::with_pool`) | Explicit per-origin, global, idle, waiter, draining, and `urgent_reserve` caps |
| `ClientBuilder::proxy` | `DialOptions::with_proxy(ProxyOptions)` | HTTP `CONNECT` for `https` and forward proxy for `http` (no SOCKS) |
| `rustls-tls` / `rustls-tls-native-roots` | `tls` (`aws-lc-rs`) or `tls-ring`, plus optional `platform-roots` | Mozilla roots by default; `TlsClient::platform_roots()` or `TlsClient::from_config(...)` |
| `http2_prior_knowledge()` | `ClientOptions::with_h2_prior_knowledge(true)` (`h2` feature) | On `https`, ALPN offers `[Version::H2, Version::Http11]` by default (`with_versions`) |
| `http2_keep_alive_interval` | `h2::Options::client().with_keep_alive(Some(KeepAlive::new(...)))` | Passed via `ClientOptions::with_h2` |
| `resp.error_for_status()` | Inspect `resp.status()` directly | Every HTTP status (`2xx`–`5xx`) is `Ok(Response)` |

### Server

| `hyper` 1.x / `hyper-util` | Fulmar (`fulmar::http` / `fulmar-http`) | Notes |
|---|---|---|
| `hyper::server::conn::http1` + `http2` + `auto::Builder` | `ServerConnection::accept` or `fulmar_http::serve` | One API speaks HTTP/1.1 and HTTP/2 (ALPN on TLS; preface detection on plain TCP) |
| `hyper::service::Service` / `service_fn` | Async closure `\|exchange\| async move { ... }` | `exchange.into_parts()` yields `(Request, Responder)` |
| Returning `Response<Full<Bytes>>` | `responder.respond(Response::new(StatusCode::OK).with_body(...)).await` | Dropping an unanswered `Responder` sends `500` automatically |
| Streaming response (`StreamBody` / channel) | `responder.start(head, BodyLength::Unknown).await?` -> `BodyWriter` | `writer.send(chunk).await?` then `writer.finish(trailers).await?` |
| `GracefulShutdown` | `serve(listener, options, handler, stop)` + `Timeouts::with_drain` | Returns count of connections still open after `drain` (`0` = clean drain) |
| Connection concurrency / per-IP limit | `ServeOptions::with_max_connections` (`10,000`) & `with_max_per_address` | `max_per_address` defaults to `None` (set on direct internet-facing listeners) |
| `hyper::upgrade::on` | `responder.upgrade(head).await` -> `Upgraded` | Same API produces `101` over HTTP/1.1 and `200` over HTTP/2 Extended CONNECT |
| `tokio-tungstenite` beside `hyper` | `responder.into_websocket(AcceptOptions::new()).await` (`websocket` feature) | Upgrades selected routes on the same HTTP port; standalone WS lives in `fulmar-reactor` / `fulmar-compio` |
| `http` 1.x / `http-body` 1.x types | `fulmar-proto` with feature `http` (or `fulmar-http` feature `http`) | Explicit conversions when bridging middleware written against the `http` crate |

---

## Side-by-side examples

### Sending a JSON POST with timeouts and safe retry handling

In `reqwest`, redirects are followed by default, `timeout()` covers the request, and `bytes()`
reads an unbounded response body into memory unless the caller checks it:

```rust,ignore
// reqwest style
let client = reqwest::Client::builder()
  .timeout(Duration::from_secs(10))
  .build()?;
let resp = client.post(url).json(&payload).send().await?;
let body = resp.bytes().await?;
```

In `fulmar-http`, redirects are already off (`0`), retries on non-repeatable requests can be
disabled explicitly, and `collect` requires an explicit byte ceiling:

```rust,ignore
// fulmar-http
let client = ClientHandle::new(
  ClientOptions::new()
    .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(10))))
    .with_https_only(true),
)?;
let req = Request::post(url)?
  .with_field("content-type", "application/json")?
  .with_retry(false)
  .with_body(json_bytes);
let resp = client.send_request(req).await?;
let status = resp.status();
let body = resp.into_body().collect(4 * 1024 * 1024).await?;
```

### Serving HTTP/1.1 and HTTP/2 with graceful shutdown

Instead of wiring separate `hyper` builders, an accept loop, and a graceful-shutdown tracker,
`fulmar_http::serve` owns the accept loop, total and per-address limits, ALPN/preface version
selection, and drain timeout in one call:

```rust,ignore
let server = ServerOptions::new(AcceptorOptions::new())?
  .with_limits(Limits::server().with_max_body_bytes(Some(1024 * 1024)))
  .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(15))));
let options = ServeOptions::new(server)
  .with_max_connections(4_096)
  .with_max_per_address(64);

let still_open = fulmar_http::serve::<agnostic_net::tokio::Net, _, _, _>(
  listener,
  options,
  |exchange| async move {
    let (request, responder) = exchange.into_parts();
    let answer = Response::new(StatusCode::OK).with_body(request.head().path().to_owned());
    let _ = responder.respond(answer).await;
  },
  async { let _ = tokio::signal::ctrl_c().await; },
)
.await;
```

See the full compiled examples in [`fulmar-http/examples/`](../fulmar-http/examples) for client,
blocking client, server, TLS, pool, streaming, and WebSocket programs.

---

## What is different on purpose

### 1. Exact wire preservation

`Request` sends the path, query string, and caller-supplied header lines in order, byte for byte
(only an empty path becomes `/`). Fulmar does not normalize percent-encoding, reorder query
parameters, or rewrite user headers. Signed APIs (HMAC over path, query, and headers) therefore
sign the exact bytes that leave the socket.

### 2. Redirects are disabled by default

`ClientOptions::redirects()` defaults to `0`, whereas `reqwest` follows up to 10 redirects by
default. A redirect lets the remote server choose the next host and path; disabling it by default
prevents signed or credentialed requests from silently leaving their intended origin. When you opt
in via `ClientOptions::with_redirects(n)`, Fulmar refuses `https` -> `http` downgrades, strips
`authorization`, `proxy-authorization`, `cookie`, and any header marked with
`Fields::mark_sensitive` across origins, and records the final URL on `Response::redirected_to()`.

### 3. Safe retries only, with explicit `RetryClass`

Every transport or protocol `Error` carries a `RetryClass`:

- `RetryClass::Unprocessed`: no byte of the request can have been acted on by the server (for
  example, DNS failure, TCP connect failure, TLS failure, or HTTP/2 `REFUSED_STREAM`).
- `RetryClass::IdleClosed`: a previously idle pooled connection closed before any response arrived
  (safe to repeat only if the request is idempotent).
- `RetryClass::Unknown`: the server may have received and acted on the request.

`ClientHandle` performs at most one automatic retry for `Unprocessed` failures (and `IdleClosed`
when `Request::options().is_idempotent()` is true — safe RFC 9110 §9.2.1 methods by default, or
marked via `Request::with_idempotent(true)`), plus a single retry without `Expect: 100-continue`
after `417`. Call `Request::with_retry(false)` on financial or side-effecting calls when the
caller wants to own every retry decision itself.

### 4. Every HTTP status is `Ok(Response)`

A `400`, `404`, `429`, or `503` response is a completed HTTP exchange, not a transport error.
`send_request` returns `Ok(Response)` for every status code so callers always have uniform access
to status, headers (`Retry-After`, rate-limit headers), peer info, and error bodies.

### 5. Explicit timeouts and resource limits on every phase

Rather than one coarse timeout, `Timeouts` names every wait (`resolve`, `connect`, `proxy`, `tls`,
`pool_wait`, `request_head`, `continue_wait`, `response_head`, `body`, `write`, `idle`, `linger`,
`drain`, `total`), and `Limits` bounds heads, fields, bodies, decompression expansion, interim
`1xx` responses, drain bytes, and send buffers.

Four knobs are intentionally left open by default so long-lived streams and reverse-proxied servers
work without surprise, and **must be reviewed before exposing a program to untrusted networks**:

- `Timeouts::total` defaults to `None` (set `ClientOptions::with_total_timeout`).
- `Limits::client().max_body_bytes()` defaults to `None` (always pass a ceiling to `collect(limit)`
  or set `with_max_body_bytes`).
- `ServeOptions::max_per_address()` defaults to `None` (set on direct internet-facing listeners;
  leave unset behind a reverse proxy where every connection shares the proxy's address).
- WebSocket (`fulmar-reactor`) enforces no handshake, liveness, read, write, or close timeout
  (wrap `connect`, `next`, `send`, and `close` in your runtime's timeout and lower the `64 MiB`
  default `max_message_size` when peers are untrusted).

### 6. Linear ownership on the server (`Exchange`, `Responder`, `BodyWriter`)

A server handler receives an `Exchange` and splits it into `(Request, Responder)`:

- Dropping an unanswered `Responder` sends `500 Internal Server Error` (closing an HTTP/1.1
  connection; keeping an HTTP/2 connection open) so a panicking or early-returning handler never
  leaves a client hanging until timeout.
- Streaming responses return a `BodyWriter` from `Responder::start(head, length)`. Dropping it
  without calling `finish(...)` closes the HTTP/1.1 connection or resets the HTTP/2 stream with
  `INTERNAL_ERROR`, and sending more or fewer bytes than `BodyLength::Exact(n)` returns an error,
  so a peer can never mistake a truncated body for a complete response.

### 7. Caller-driven I/O where possible (and HTTP/1.1 vs HTTP/2 `Body::channel`)

`fulmar-h1` and `fulmar-reactor` spawn no hidden background connection task: polling the future
drives the socket. `fulmar-h2` uses a single multiplexed owner task because many streams share one
connection. One visible difference follows directly from this:

- Over HTTP/1.1, a request sent with `Body::channel` advances only while the caller polls
  `send_request` (or the response body), so poll `send_request` and `BodySender::send` concurrently
  (for example with `futures_util::join!`).
- Over HTTP/2, the connection task drains `Body::channel` independently.

### 8. Redacted `Debug` and `Display` by default

Across `fulmar-proto`, `fulmar-net`, `fulmar-http`, `uri-proto`, `fulmar-reactor`, and
`jsonrpc-proto`, `Debug` and `Display` print counts, lengths, status codes, methods, and socket
addresses — never header values, cookies, authorization tokens, hostnames, request paths, query
strings, or body payloads (the single deliberate exception is `Origin`'s `Display`, which prints
its scheme, host, and port). Logging a `Request`, `Response`, `ClientOptions`, or `Error` will not
leak credentials or peer bytes.

### 9. Strict RFC posture and clean Sans-I/O separation

Every protocol core (`h1-proto`, `h2-proto`, `websocket-proto`, `http-semantics`, `uri-proto`,
`formdata-proto`, `jsonrpc-proto`) owns no sockets, clocks, or async runtime, uses
`#![forbid(unsafe_code)]`, and rejects wire ambiguities (such as conflicting `Content-Length` /
`Transfer-Encoding`, bare CR/LF, folded header lines, or malformed URI bytes) instead of guessing.
HTTP/2 server push is disabled and `PUSH_PROMISE` frames are rejected.

### 10. Focused first-release scope

The first release deliberately omits features that belong either in application layers or later
releases:

- No cookie jar, web router, extractor/middleware system, or JSON/HTML serializer.
- Response decompression (`decompress` feature) supports `gzip` and `deflate` under bounded
  expansion limits (`br` and `zstd` are not included).
- Proxies support HTTP `CONNECT` and forward proxies (no SOCKS4/SOCKS5).
- HTTP/3 is not part of the first release.
