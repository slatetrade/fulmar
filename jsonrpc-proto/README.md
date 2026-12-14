<div align="center">

<h1>jsonrpc-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O building blocks for JSON-RPC 2.0 clients.**

`no_std`-capable protocol types with no socket, thread, or clock.

</div>

---

## What it is

`jsonrpc-proto` is the Sans-I/O JSON-RPC 2.0 layer of fulmar. It owns no
socket, thread or clock. This version provides:

- `ErrorCode` and `ErrorCodeKind`: the integer in an error object, and the class
  of the specification's code space it falls in (the five predefined codes, the
  server range, the rest of the reserved range, or an application code);
- `IdAllocator`: outbound request ids that start at 1, never repeat and never
  wrap;
- `RpcMethod`: the trait that types a call, naming its method, whether it is
  safe to send twice, and its parameter and result types;
- `serde`, re-exported, so that params and outputs stay on the same version.

```rust
use jsonrpc_proto::{ErrorCode, ErrorCodeKind, IdAllocator, RpcMethod};

struct Status;

impl RpcMethod for Status {
  const METHOD: &'static str = "status";
  const IS_IDEMPOTENT: bool = true;
  type Params = ();
  type Output = u64;
}

assert_eq!(Status::METHOD, "status");
assert!(Status::IS_IDEMPOTENT);
assert_eq!(IdAllocator::new().next(), Some(1));
assert_eq!(ErrorCode::new(-32601).kind(), ErrorCodeKind::MethodNotFound);
assert_eq!(ErrorCode::new(-32050).kind(), ErrorCodeKind::Server);
```

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | yes | the standard library, and `serde/std` |
| `alloc` | | `serde/alloc`, without `std` |

The tiers are independent: `std` does not imply `alloc`. Built with
`--no-default-features`, the crate is `no_std` and needs no allocator.

## License

`jsonrpc-proto` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/jsonrpc-proto?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/jsonrpc-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/jsonrpc-proto
[docs-url]: https://docs.rs/jsonrpc-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
