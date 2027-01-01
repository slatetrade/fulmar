<div align="center">

<h1>fulmar-trace</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Optional `tracing` facade for the Fulmar protocol family.**

</div>

---

## What it is

`fulmar-trace` wraps the [`tracing`] macros so Fulmar crates can emit spans and
events when the `tracing` feature is enabled and compile those call sites out
completely when it is not. When disabled, every macro still type-checks its
arguments without pulling `tracing` into the dependency graph and works under
`no_std`.

## What it does not do

- It does not install a subscriber, collector, or log formatter; the binary
  configures `tracing-subscriber` (or another subscriber) itself.
- It does not forward events to the `log` crate on its own, and with `tracing`
  disabled it emits nothing at runtime.
- It is not a general telemetry SDK (no metrics, no OTLP exporter).

[`tracing`]: https://docs.rs/tracing

#### License

`fulmar-trace` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for
details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/fulmar-trace?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/fulmar-trace?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/fulmar-trace
[docs-url]: https://docs.rs/fulmar-trace
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
