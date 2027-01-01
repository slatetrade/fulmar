<div align="center">

<h1>http-semantics</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Version-independent HTTP semantics for Rust.**

The rules RFC 9110 states once and every wire format inherits: field grammar, media types, content negotiation, dates, `Retry-After`, validators, conditional requests, range requests with `Accept-Ranges`, an incremental RFC 2046 multipart framer, authentication fields, the safe and idempotent method properties, which method and which fields follow a redirect, the `comment` of §5.6.5 and the `Max-Forwards` and `Via` an intermediary reads, the `TE` a sender may write, and the status vocabulary they answer in — `no_std`, no-alloc capable, panic-free.

</div>

---

## What it is

`http-semantics` holds the version-independent half of HTTP: the RFC 9110 rules
for field grammar, media types, content negotiation, dates, `Retry-After`,
validators, conditional and range requests, authentication syntax, redirect
rules, and status codes that every HTTP wire format inherits. It owns no
sockets, clocks, threads, or async runtime, and works on bare `no_std` without
an allocator.

This crate depends on no HTTP-version crate, which is the whole reason it exists:
`h1-proto`, `h2-proto` and other wire-format crates reach the same rules without
reaching through each other. A rule that is version-independent only until you
import a version-specific crate to reach it is not version-independent, and the
second wire format to need it would be made to depend on the first.

## What it does not do

- It does not parse or encode any HTTP wire format (`h1-proto` and `h2-proto` do
  that), nor does it own sockets, clocks, or an async runtime.
- It does not act as or enforce the prohibitions of an HTTP intermediary (see
  *Which HTTP roles it serves* below).
- Its optional `decompress` feature decodes `gzip` and `deflate` only; it does
  not decode `br` (Brotli) or `zstd`, and it does not compress.
- It does not verify credentials, store cache entries, pick a representation to
  serve, or perform URI resolution (use `uri-proto`).

### What belongs here

This section IS the crate root's documentation: `src/lib.rs` pulls this file in
with `#![doc = include_str!("../README.md")]`, which is what every library crate
in this workspace does. There is one copy of the membership rule, so an edit
here is an edit to what `docs.rs` shows, and the two cannot drift apart.

An item belongs here when BOTH hold:

- its rule comes from RFC 9110, or from a spec RFC 9110 builds on (RFC 3986
  for URI syntax, RFC 5234 for ABNF), rather than from any one version's wire
  format; and
- its answer is a function of the input bytes, or a derivation the RFC itself
  settles, with every other input arriving as an ARGUMENT rather than as
  state this crate holds.

An item satisfying neither is a defect here, not a judgement call.

An item satisfying exactly ONE of the two is neither admitted nor excluded by
that rule, and it stays only with the exception written at its own site. This
crate has four residents of that band. `Status::FieldsTooLarge` is one — RFC 6585
§5's rule, which RFC 9110 §19.2 lists as an informative reference rather than a
specification it builds on, while its answer is a function of the input like
every other member — and the `status` module doc and the variant both say so.
`status::reason_phrase` is another: beside the phrases of RFC 9110 §15 it has
those of RFC 6585, RFC 8297 and RFC 8470, and its own doc names them. The module
`huffman` is the third: RFC 7541's code, which RFC 9204 takes over, so two wire
formats have it, and what comes out is a function of the octets that go in. The
module `alt_svc` is the fourth: RFC 7838's `Alt-Svc` header field, shared across
HTTP/1.1, HTTP/2 and HTTP/3, and read purely from its input lines.
This is an exception class, not a third clause: an item in the band that names
no such exception is still a defect.

The second clause is where the boundary actually falls. Computing an
`Accept` weight belongs here because RFC 9110 §12.5.1 and §12.4.2 settle that
derivation between them; choosing which representation to send does not,
because only the caller knows which representations exist. Deciding whether a
range is satisfiable belongs here — §14.1.2 settles it and the length is an
argument; deciding whether credentials are valid does not, because RFC 9110
settles their syntax and nothing about their verification.

### Which HTTP roles it serves

**An origin server and a user agent. An intermediary is out of scope.** That is
a ruling and not a gap, and it settles the rules RFC 9110 writes for an
intermediary alone: they are STATED where a caller meets the value they govern,
so that a caller acting as one can obey them, and they are not enforced here.
RFC 9110 §12.5.5's "A proxy MUST NOT generate "*" in a Vary field value." is one
such rule, stated at `negotiation::VaryMember::Wildcard`. The one exception is
what an intermediary READS: `forwarding` serves one with readers of §7.6.2's
`Max-Forwards` and §7.6.3's `Via`, with §7.6.2's forwarding rule, and with the
answer to which fields §7.6.1's `Connection` keeps to one connection, which a
writer of HTTP/2 or HTTP/3 messages needs as well.

Enforcing one of them would mean shipping half an intermediary. This crate
writes no `Vary`, no `Via` and no `Max-Forwards`, and it strips no hop-by-hop
field a §7.6.1 `Connection` names; a crate that enforced a single prohibition
and left the rest unwritten would give an intermediary author a floor that is
not there. What it owes such a caller instead is the FACT each rule turns on —
`negotiation::VaryMember::Wildcard` is that fact for §12.5.5 — so obeying the
rule needs no second parse and no reading of the section at the call site.

This is a rule about ROLES, and it is not the membership rule above. An item
whose subject is version-independent and whose answer is a function of its input
still belongs here when only an intermediary would read it; what this rule
settles is whether a MUST that binds an intermediary is enforced, and it is not.

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | ✅ | `thiserror/default` and `uri-proto/std` |
| `alloc` | | `uri-proto/alloc` (heap tier without `std`) |
| `no-atomic` | | `uri-proto/no-atomic` (heap tier without `std` and without native atomic CAS) |
| `decompress` | | bounded `gzip` and `deflate` decoding, through `miniz_oxide`; turns on no tier |
| `memspan` | | SIMD scanning, through `memspan`; turns on no tier |

`thiserror` and `uri-proto` are this crate's only required dependencies:
`decompress` adds `miniz_oxide`, and `memspan` adds `memspan`. `std` enables
`thiserror`'s default `std` feature and `uri-proto/std`, while `alloc` and
`no-atomic` forward directly to `uri-proto` — the same tiers `h1-proto` and
`websocket-proto` publish, so a caller forwards one flag rather than
translating between two vocabularies. With `memspan` on, `std` and `alloc`
forward to it as well.
`no-atomic` names the heap tier for cores with **no native atomic CAS**
(Cortex-M0+ / `thumbv6m`, e.g. the RP2040) — it stands in for `alloc` on such a
core rather than accompanying it.

The bare `no_std`, no-`alloc` tier compiles with `--no-default-features`.

## MSRV

MSRV: **1.100**. The MSRV may be raised in a minor release.

## License

`http-semantics` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/http-semantics?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/http-semantics?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/http-semantics
[docs-url]: https://docs.rs/http-semantics
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
