<div align="center">

<h1>fulmar-jsonrpc</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**JSON-RPC 2.0 for Fulmar's async drivers.**

</div>

---

## What it is

`fulmar-jsonrpc` is the entry point for JSON-RPC 2.0 over Fulmar's async
drivers, built on the Sans-I/O `jsonrpc-proto` crate. In this release it
re-exports `jsonrpc-proto` as `fulmar_jsonrpc::proto` together with the core
vocabulary types `ErrorCode`, `ErrorCodeKind`, `IdAllocator`, and `RpcMethod`
at the crate root.

## What it does not do

- This release provides no async WebSocket or HTTP JSON-RPC session driver,
  request dispatcher, subscription router, or client retry loop yet; drive the
  `fulmar_jsonrpc::proto` encoders, classifiers, and batch correlator over your
  own `fulmar-reactor` or `fulmar-http` transport.
- It inherits all `jsonrpc-proto` boundaries (JSON-RPC 2.0 only, no automatic
  replies to inbound server requests, caller-bounded frames).

```rust
use fulmar_jsonrpc::proto::{ErrorCode, ErrorCodeKind};
use fulmar_jsonrpc::IdAllocator;

let mut ids = IdAllocator::new();
assert_eq!(ids.next(), Some(1));
assert_eq!(ids.next(), Some(2));
assert_eq!(ErrorCode::new(-32602).kind(), ErrorCodeKind::InvalidParams);
```

## License

`fulmar-jsonrpc` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-jsonrpc?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-jsonrpc?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-jsonrpc
[docs-url]: https://docs.rs/fulmar-jsonrpc
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
