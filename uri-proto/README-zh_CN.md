<div align="center">

<h1>uri-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]][license-url]

**无 I/O 的 RFC 3986 URI 解析、HTTP(S)/WS(S) 端点配置与严格百分号编码。**

支持 `no_std` 与无分配环境、零依赖、无 panic。

[English][en-url] | 简体中文

</div>

---

## 状态

**初始脚手架。** crate 清单、可移植性层级与 CI 门禁已就绪；RFC 3986 URI 与 URI
引用解析器、HTTP(S)/WS(S) 端点配置及百分号编解码 API 将在后续 PR 中落地。

## Feature 标志

| Feature | 默认启用 | 说明 |
|---------|:-------:|------|
| `std` | ✅ | 启用标准库支持及堆分配层级辅助接口 |
| `alloc` | | 无 `std` 环境下的堆分配层级辅助接口 |
| `no-atomic` | | 无 `std` 且无原生原子 CAS 时的堆分配层级辅助接口 |

使用 `--no-default-features` 构建时，本 crate 为纯 `no_std`、零依赖且无需分配器。

## 许可证

`uri-proto` 采用 MIT 许可证与 Apache 许可证（版本 2.0）双重授权。

详情请参阅 [LICENSE-APACHE](https://github.com/slatetrade/fulmar/blob/main/LICENSE-APACHE)
与 [LICENSE-MIT](https://github.com/slatetrade/fulmar/blob/main/LICENSE-MIT)。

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
[license-url]: https://github.com/slatetrade/fulmar#license
[en-url]: https://github.com/slatetrade/fulmar/blob/main/uri-proto/README.md
