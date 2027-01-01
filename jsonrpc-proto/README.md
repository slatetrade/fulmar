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

`jsonrpc-proto` is the Sans-I/O JSON-RPC 2.0 wire layer for Fulmar: it
classifies inbound JSON-RPC envelopes and batches, encodes calls, notifications,
and success or error responses, decodes HTTP JSON-RPC replies, and correlates
batches without building a `serde_json::Value` DOM tree. It owns no sockets,
threads, clocks, or async runtime, and its core vocabulary compiles on bare
`no_std` without an allocator.

## What it does not do

- It performs no network I/O, transport framing, retries, timeouts, or async
  session management.
- It does not parse streaming partial JSON chunks: the caller passes complete,
  size-bounded UTF-8 frames (and frames are read or written only with `alloc`
  or `std`).
- It does not automatically reply to inbound server requests (`Message::Request`)
  and does not enforce the reserved `rpc.` method prefix.
- It does not implement JSON-RPC 1.0.
- It carries no link-time `no-panic` proof in v1 (and cannot cover `serde_json`
  or the global allocator).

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
| `alloc` (`--no-default-features --features alloc`) | `no_std` + allocator (`serde_json/alloc`): `classify` (`Inbound`, `Message`, `Outcome`, `ErrorObject`, `Member`, `Refusal`), encoders (`encode_call`, `encode_notification`, `begin_success_response`, `SuccessResponse`, `encode_error_response`), HTTP helpers (`decode_response`, `decode_http_response`, `decode_notification_reply`, `Reply`, `ResponseError`), batches (`BatchBuilder`, `Ticket`, `Correlator`, `Correlated`, `BatchError`, `BatchReplyError`, `CallError`), `JsonCodec`, `SerdeJson`, and `RawJsonBuf` |
| `std` (default) | All `alloc`-tier APIs above (`classify`, encoders, HTTP helpers, batches, `JsonCodec`, `SerdeJson`, `RawJsonBuf`), plus `serde/std`, `serde_json/std`, `thiserror/std`, and writer-based encoding in `SerdeJson::encode` |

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
  default `64 KiB`), and unknown members (`reject_unknown_members`). The
  classifier does not bound nesting: time and `serde_json`'s skip scratch
  (one byte per level) are linear in the frame, so the caller's frame bound is
  the bound. Only typed decodes are depth-bounded, by the codec (`SerdeJson`:
  128); outbound encoding imposes no nesting bound beyond the caller-supplied
  value.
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
