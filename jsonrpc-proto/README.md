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
socket, thread or clock. JSON frames are read and written only with `alloc` (or
`std`).

### Zero-DOM envelope walking and payload codecs

`classify` walks inbound JSON-RPC 2.0 envelopes and batches directly over the
UTF-8 frame without building a `serde_json::Value` DOM tree, borrowing `RawStr`
and `RawJson` slices in place. Payloads (`params`, `result`, and `error.data`)
are encoded and decoded lazily through the `JsonCodec` trait — `SerdeJson` ships
as the default implementation, so callers can swap in another payload codec
without altering envelope validation or refusal rules.

### Feature tiers

The `std` and `alloc` features are independent (`std` does not imply `alloc`):

| Tier | Enables |
|------|---------|
| Bare (`--no-default-features`) | `no_std`, zero allocation: `ErrorCode`, `ErrorCodeKind`, `Id`, `IdNumber`, `IdAllocator`, `Limits`, `RpcMethod`, `RawStr`, `RawJson`, `StatusClass`, `classify_status`, and re-exported `serde` |
| `alloc` (`--no-default-features --features alloc`) | `no_std` + allocator (`serde_json/alloc`): `classify` (`Inbound`, `Message`, `Outcome`, `ErrorObject`, `Member`, `Refusal`), encoders (`encode_call`, `encode_notification`, `encode_error_response`), HTTP helpers (`decode_response`, `decode_http_response`, `decode_notification_reply`, `Reply`, `ResponseError`), batches (`BatchBuilder`, `Ticket`, `Correlator`, `Correlated`, `BatchError`, `BatchReplyError`, `CallError`), `JsonCodec`, `SerdeJson`, and `RawJsonBuf` |
| `std` (default) | `serde/std`, `serde_json/std`, `thiserror/std`, and writer-based encoding in `SerdeJson::encode` |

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

## Bounds, guarantees, and wire behavior

- **No link-time no-panic proof in v1:** Crate code avoids `.unwrap()`,
  `.expect()`, `panic!()`, unchecked indexing/slicing, and unchecked arithmetic
  via `#![deny(clippy::...)]`, however v1 carries no link-time `no-panic` proof
  and the no-panic intent does not cover `serde_json` or the allocator.
- **Bounds:** Frame byte size is bounded by the caller. `Limits` caps inbound
  batch elements (`max_batch`, default `128`, and the sent item count during
  `Correlator::correlate`), non-2xx HTTP error body inspection (`max_error_body`,
  default `64 KiB`), and unknown members (`reject_unknown_members`). Envelope
  classification imposes no envelope depth limit of its own and runs linearly in
  the frame, while `serde_json` enforces its default 128-level recursion limit
  when skipping nested values and during `SerdeJson` typed decodes; outbound
  encoding imposes no nesting bound beyond the caller-supplied value.
- **Server requests (`rpc.` and `-32601`):** `v1` classifies inbound
  `Message::Request` elements and never automatically replies to server
  requests; callers choosing to answer (for instance with `-32601` Method Not
  Found) call `encode_error_response`. The `rpc.` reserved method prefix from
  the JSON-RPC 2.0 specification is documented rather than enforced.
- **Diagnostics and redaction:** `Refusal::NotJson` line and column positions are
  diagnostics only (only leading UTF-8 BOM and invalid UTF-8 offset checks are
  pinned). Redacted `Debug` and `Display` implementations withhold peer bytes
  and decoded payloads across wire types.

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | yes | `std` support on `serde`, `serde_json`, `thiserror`, and writer-based encoding |
| `alloc` | | `no_std` + allocator (`serde/alloc`, `serde_json/alloc`) |

Built with `--no-default-features`, the crate is `no_std` and needs no allocator.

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
