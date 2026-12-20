<div align="center">

<h1>iri-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O RFC 3987 IRI parsing, IRI/URI conversion, reference resolution, normalisation, and percent-encoding.**

`no_std`, no-alloc capable, panic-free.

</div>

---

## Status

Complete RFC 3987 core: §2.2 parsing (`Iri`, `IriRef`, `IriAuthority`,
`IriHost`), zero-reparse `From<uri_proto::*>` conversions, `validate::*`
component validators, bidi control detection, §3.1/§3.2 IRI/URI conversions
(`MappedToUri`, `to_uri_*`, `from_uri_*`), §6.5 / RFC 3986 §5.2 reference
resolution (`resolve_into`, `resolve_to_string`), §5.3 normalisation and
bufferless total `eq_normalized`, and bidi-safe IRI percent-encoding
(`iri_proto::pct`).

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | ✅ | Standard library support and heap-tier helpers |
| `alloc` | | Heap-tier helpers without `std` |
| `no-atomic` | | Heap-tier helpers without `std` or native atomic CAS |
| `cower` | | Optional `cower 0.1` policy-parameterised `Cow` helpers (`try_*_cower` on bare `no_std`, `*_cower` on heap tiers) |

Built with `--no-default-features`, the crate is `no_std`, depends only on
`uri-proto`, and requires no allocator. Enabling `cower` adds policy-backed
`cower::Cow` helpers (`try_to_uri_cower`, `try_from_uri_cower`,
`pct::try_encode_to_cower` on bare `no_std`, plus `to_uri_cower`,
`from_uri_cower`, `pct::encode_to_cower`, and `normalize_to_cower` on heap
tiers).

## License

`iri-proto` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE),
[LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/iri-proto?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/iri-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/iri-proto
[docs-url]: https://docs.rs/iri-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
