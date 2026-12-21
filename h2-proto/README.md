<div align="center">

<h1>h2-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O HTTP/2 protocol core for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

`no_std`-capable (including bare zero-allocation and `no-atomic` targets), `#![forbid(unsafe_code)]`, panic-free (with fat-LTO `no-panic` link proofs), and owns no sockets, clocks, or async runtime. Implements RFC 9113 HTTP/2 framing, multiplexing, flow control, and semantic validation, RFC 7541 HPACK header compression, RFC 8441 Extended `CONNECT`, and RFC 9218 `PRIORITY_UPDATE`.

</div>

---

## Architecture

- **`frame`**: Zero-copy 9-octet frame headers, flags, `SETTINGS` validation, RFC 9113 §6 codecs (`DATA`, `HEADERS`, deprecated `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PUSH_PROMISE`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`), RFC 9218 `PRIORITY_UPDATE` (`0x10`), and RFC 9113 §4.1 unknown-frame passthrough.
- **`hpack`**: Complete RFC 7541 HPACK codec with 1-indexed 61-entry static table, 4-bit nibble DFA Huffman decoder and canonical MSB-first encoder, FIFO dynamic table supporting bare fixed buffers and heap storage, strict `max_header_list_size` enforcement, and RFC 7541 §4.2/§6.3 dynamic table size update verification.
- **`continuation` & `validate`**: Strict RFC 9113 §6.10 `CONTINUATION` frame-contiguity reassembler and RFC 9113 §8 / RFC 8441 inbound & outbound header semantic validator reusing [`http-semantics`].
- **`flow`, `stream`, & `stream_store`**: Exact signed 64-bit flow-control windows (handling temporary negative stream send windows per RFC 9113 §6.9.2), RFC 9113 §5.1 7-state stream lifecycle and `Content-Length` / `204` / `304` / `HEAD` / `CONNECT` framing FSM, stream-ID monotonicity, concurrency accounting, and sealed `StreamStore` (`ArrayStore` on bare `no_std`, `SlabStore` on heap tiers).
- **`priority` & `limits`**: RFC 9218 Extensible Priority parser/formatter and explicit resource/rate protection budgets (`Limits`: rapid-reset budget, `CONTINUATION` caps, `PING`/`SETTINGS` burst caps, consecutive empty-frame cap, and outbound control-response cap).
- **`connection` & `event`**: Compile-time typed `Connection<Ro, St>` (`Client` / `Server`), 24-octet client preface & prior-knowledge `h2c`, strict FIFO outbound framing with zero-copy vectored `DATA` TX and partial-write `consume_transmit`, arbitrary split-read `handle_bytes`, and two-phase graceful `GOAWAY` shutdown.

## Features

- `std` *(default)*: enables `std` support on `http-semantics` and `thiserror`, `bytes::Bytes` zero-copy `DATA` buffers, and `SlabStore`.
- `alloc`: `no_std` + `alloc` heap tier (`bytes::Bytes` + `SlabStore`).
- `no-atomic`: `no_std` heap tier for cores without native atomic CAS (`portable_atomic_util::Arc<[u8]>` + `SlabStore`).
- Bare `--no-default-features`: zero-allocation `no_std` tier using caller-supplied `BareBuffers` and `ArrayStore`.

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`http-semantics`]: https://crates.io/crates/http-semantics
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/h2-proto?style=flat-square&logo=rust&logoColor=38BDF8&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/h2-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/h2-proto
[docs-url]: https://docs.rs/h2-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
