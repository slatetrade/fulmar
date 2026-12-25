<div align="center">

<h1>fulmar-http</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**One HTTP client over pooled connections for HTTP/1.1, with TLS and bounded decompression.**

</div>

---

## Overview

`fulmar-http` provides one cloneable [`ClientHandle`] backed by a shared connection pool. Every
clone shares the same pool, and all idle connections close when the last clone is dropped.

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
- **Runtime-agnostic:** works on `tokio` (default) and `smol`, with TLS over `aws-lc-rs` (`tls` /
  `tls-aws-lc-rs`) or `ring` (`tls-ring`), and optional `platform-roots`.
- **Blocking client (`blocking` feature):** one thread-safe `blocking::Client` backed by a shared
  pool over `std::net::TcpStream` with the same options, wire preservation, retry rules, and
  decompression, and no async runtime in the dependency graph.

## Example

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
