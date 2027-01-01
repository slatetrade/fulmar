<div align="center">

<h1>fulmar-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Shared HTTP message, error, limit, and timeout types for Fulmar's HTTP drivers.**

</div>

---

## What it is

`fulmar-proto` defines the version-independent HTTP types shared across Fulmar's HTTP drivers so
requests, responses, bodies, limits, timeouts, and retryable errors look the same over HTTP/1.1 and
HTTP/2. It owns no sockets, no clocks, no threads, and no async runtime, and has no async or TLS
dependencies.

| | |
|---|---|
| `Request`, `Response`, `Fields`, `Body` | what an application sends and gets |
| `Error`, `RetryClass`, `SendError` | what went wrong, and whether a repeat is safe |
| `Limits`, `Timeouts` | how much and how long, on a client and on a server |
| `Origin`, `ConnectInfo` | where a request goes, and what is known about its connection |
| `BodySource`, `BodySender` | where the bytes of a body come from, if they are not here yet |
| `HeadBuilder`, `buf`, `mux`, `date`, `pool` | building blocks for the drivers |

## What it does not do

- It performs no network I/O, DNS lookup, TLS handshake, or HTTP wire parsing/encoding (use
  `h1-proto` or `h2-proto` for wire formats, `fulmar-net` for transport, and `fulmar-http` for a
  ready client and server).
- It spawns no background tasks, holds no clocks, and depends on no async runtime.
- `pool::Pool` is a pure state machine: locking, timers, dialling, and connection eviction belong
  to the driver (`fulmar-net::ClientPool`).
- It requires `std` (it is not `no_std`).

```rust
use fulmar_proto::{Origin, Request};

let request = Request::post("https://API.example/orders?symbol=A%2FB")?
  .with_field("Content-Type", "application/json")?
  .with_body(r#"{"side":"buy"}"#);

// What goes in comes out: a target that was signed still has the same bytes.
assert_eq!(request.head().path_and_query(), "/orders?symbol=A%2FB");
assert_eq!(request.head().authority(), "API.example");
assert_eq!(request.head().origin(), Some(Origin::parse("https://api.example")?));

// Names of fields are in lower case, and every lookup takes any case.
assert_eq!(request.head().fields().get("CONTENT-TYPE"), Some(&b"application/json"[..]));

// A POST is not sent twice, unless its caller says that it may be.
assert!(!request.options().is_idempotent());
# Ok::<(), fulmar_proto::InvalidRequest>(())
```

`Debug` and `Display` print no value of a field, no host, no path and no body. Counts, lengths, a
method, a status and an address are what a log can get from them. The one exception is `Display` of
an `Origin`, which is its URI.

## Memory

`Fields`, `RequestHead`, `ResponseHead` and `HeadBuilder` take their memory from the global heap, or
from an allocator of yours:

```rust
use fulmar_proto::{Fields, HeadBuilder, Version};
use std::alloc::System;

let mut fields = Fields::with_capacity_in(1024, 16, System);
fields.append("accept", "*/*")?;

let mut builder = HeadBuilder::new_in(Version::H2, System).with_capacity(16 * 1024, 100);
builder.status(b"200");
builder.field(b"server", b"fulmar", false);
assert_eq!(builder.response()?.status().code(), 200);
# Ok::<(), Box<dyn std::error::Error>>(())
```

- A call that needs more memory than there is gives an error of the kind `NoMemory` and has changed
  nothing. Only `Clone` aborts, because it cannot answer.
- A builder that lends its heads keeps their memory. After the first few it asks for none.
- The other types belong to the asynchronous drivers and use the global heap.

## Features

| Feature | What it adds |
|---|---|
| `bytes` | a `Bytes` of the crate [`bytes`](https://docs.rs/bytes) becomes a body, and the `Bytes` of this crate becomes one of those, without a copy |
| `http` | conversions to and from the types of [`http`](https://docs.rs/http) and [`http-body`](https://docs.rs/http-body), and `bytes` with them |
| `tracing` | turns on [`tracing`](https://docs.rs/tracing) in `fulmar-trace` |

## License

`fulmar-proto` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-proto?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-proto
[docs-url]: https://docs.rs/fulmar-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
