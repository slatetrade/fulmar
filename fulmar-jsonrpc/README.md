<div align="center">
<h1>fulmar-jsonrpc</h1>
</div>
<div align="center">

JSON-RPC 2.0 for fulmar's async drivers.

[<img alt="github" src="https://img.shields.io/badge/github-slatetrade/fulmar-8da0cb?style=for-the-badge&logo=Github" height="22">][Github-url]
[<img alt="Build" src="https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?logo=Github-Actions&style=for-the-badge" height="22">][CI-url]
[<img alt="docs.rs" src="https://img.shields.io/badge/docs.rs-fulmar--jsonrpc-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs" height="20">][doc-url]
[<img alt="crates.io" src="https://img.shields.io/crates/v/fulmar-jsonrpc?style=for-the-badge&logo=rust" height="22">][crates-url]
<img alt="license" src="https://img.shields.io/badge/License-Apache%202.0/MIT-blue.svg?style=for-the-badge" height="22">

</div>

## What it is

`fulmar-jsonrpc` is for running JSON-RPC 2.0 sessions over fulmar's drivers,
starting with WebSocket on `fulmar-reactor`. It builds on `jsonrpc-proto`, the
Sans-I/O layer that holds the protocol types.

This version provides those types, re-exported at the crate root and as
`fulmar_jsonrpc::proto`: `ErrorCode`, `ErrorCodeKind`, `IdAllocator` and
`RpcMethod`.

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

[Github-url]: https://github.com/slatetrade/fulmar/
[CI-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[doc-url]: https://docs.rs/fulmar-jsonrpc
[crates-url]: https://crates.io/crates/fulmar-jsonrpc
