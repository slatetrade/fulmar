<div align="center">

<h1>uri-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O RFC 3986 URI parsing, HTTP(S)/WS(S) endpoints and strict percent-encoding.**

`no_std`, no-alloc capable, zero-dependency, panic-free.

English | [简体中文][zh-cn-url]

</div>

---

## Status

**Early scaffold.** The crate manifest, portability tiers, and CI gates are in
place; the RFC 3986 URI and URI-reference parsers, HTTP(S)/WS(S) endpoint
profile, and percent-encoding/decoding APIs land in subsequent PRs.

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | ✅ | Standard library support and heap-tier helpers |
| `alloc` | | Heap-tier helpers without `std` |
| `no-atomic` | | Heap-tier helpers without `std` or native atomic CAS |

Built with `--no-default-features`, the crate is `no_std`, has zero dependencies,
and requires no allocator.

## License

`uri-proto` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/uri-proto?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/uri-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/uri-proto
[docs-url]: https://docs.rs/uri-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
[zh-cn-url]: https://github.com/slatetrade/fulmar/blob/main/uri-proto/README-zh_CN.md
