<div align="center">
<h1>jsonrpc-proto</h1>
</div>
<div align="center">

Sans-I/O building blocks for JSON-RPC 2.0 clients.

`no_std`.

[<img alt="github" src="https://img.shields.io/badge/github-slatetrade/fulmar-8da0cb?style=for-the-badge&logo=Github" height="22">][Github-url]
[<img alt="Build" src="https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?logo=Github-Actions&style=for-the-badge" height="22">][CI-url]
[<img alt="docs.rs" src="https://img.shields.io/badge/docs.rs-jsonrpc--proto-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs" height="20">][doc-url]
[<img alt="crates.io" src="https://img.shields.io/crates/v/jsonrpc-proto?style=for-the-badge&logo=rust" height="22">][crates-url]
<img alt="license" src="https://img.shields.io/badge/License-Apache%202.0/MIT-blue.svg?style=for-the-badge" height="22">

</div>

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

[Github-url]: https://github.com/slatetrade/fulmar/
[CI-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[doc-url]: https://docs.rs/jsonrpc-proto
[crates-url]: https://crates.io/crates/jsonrpc-proto
