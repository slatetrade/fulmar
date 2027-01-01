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

</div>

---

## Overview

`uri-proto` parses, validates, resolves, normalizes, and percent-encodes RFC 3986
URIs and HTTP(S)/WS(S) endpoints without owning sockets, DNS resolvers, clocks,
or an async runtime. It has zero runtime dependencies, `#![forbid(unsafe_code)]`,
works on bare `no_std` without allocation, checks destination buffer capacity up
front so `write_into` never partially writes on `BufferTooSmall`, and redacts
userinfo, host, path, query, and fragment bytes from `Debug` output (an
`Endpoint` prints only its `Scheme` and dial port).

**Status:** Pre-release. RFC 3986 URI/URI-reference parsing and validators,
HTTP(S)/WS(S) endpoints and prefix-preserving path joining, strict
percent-encoding/decoding, RFC 3986 §5.2 reference resolution
(`Uri::resolve_into`, `resolved_max_len`, `resolve_to_string`,
`Uri::without_fragment`), and RFC 3986 §6.2 / RFC 9110 §4.2.3 normalisation and
streaming equivalence (`NormalizeMode`, `Uri::normalize_into`,
`normalized_max_len`, `normalize_to_string`, `Uri::eq_normalized`,
`Endpoint::normalize_into`) are implemented and verified by CI; public API may
still change before 1.0.

## What it does not do

- It does not follow the WHATWG URL Standard (see *Not WHATWG* below): no
  whitespace/control stripping, no backslash rewriting, no lossy recovery, no
  IDNA/punycode host translation, no decimal/octal IPv4 shorthand, and no
  `file:` special cases.
- It performs no DNS resolution, socket I/O, or HTTP requests.
- `Endpoint` refuses userinfo (`user:pass@`) and fragments (`#...`) rather than
  carrying credentials or silently dropping fragments.
- It does not parse query parameters (`application/x-www-form-urlencoded`) or
  re-compress IPv6 addresses to RFC 5952 canonical form.

## Examples

All examples below use the bare `no_std`, no-alloc tier (`--no-default-features`).

### RFC 3986 URIs & request-target validators (R1)

Parse `Uri`, `UriRef`, and `Authority`, inspect typed `Host` variants
(`RegName`, `Ipv4`, `Ipv6`, `IpvFuture`), or run `validate::{origin_form, query, host_port}`:

```rust
use uri_proto::{Host, Uri};

# fn run() -> Result<(), uri_proto::UriError> {
let uri = Uri::parse("https://user@[2001:db8::1]:8443/v1/orders?limit=10#top")?;
assert_eq!(uri.scheme(), "https");

let auth = uri.authority();
assert!(auth.is_some());
if let Some(auth) = auth {
  assert_eq!(auth.userinfo(), Some("user"));
  assert!(matches!(auth.host(), Host::Ipv6(_)));
  assert_eq!(auth.host().as_str(), "2001:db8::1");
  assert_eq!(auth.port_str(), Some("8443"));
}

assert_eq!(uri.path(), "/v1/orders");
assert_eq!(uri.query(), Some("limit=10"));
assert_eq!(uri.fragment(), Some("top"));
# Ok(())
# }
# fn main() { assert!(run().is_ok()); }
```

### HTTP(S) / WS(S) endpoints & path joining (R2)

Parse dial-ready `http`, `https`, `ws`, and `wss` targets (`Endpoint`), format
`Host` headers under `DefaultPort::Keep` or `DefaultPort::Omit`, and join
relative paths with `BaseEndpoint::join` while keeping the base path prefix and
rejecting `//` network-path references, fragments, and dot segments:

```rust
use uri_proto::{BaseEndpoint, DefaultPort};

# fn run() -> Option<()> {
let base = BaseEndpoint::parse("https://api.example.com:443/v2").ok()?;
assert_eq!(base.endpoint().port(), 443);
assert_eq!(base.endpoint().host_header(DefaultPort::Omit), "api.example.com");
assert_eq!(base.endpoint().host_header(DefaultPort::Keep), "api.example.com:443");

let joined = base.join("orders/123?active=true").ok()?;

let mut uri_buf = [0u8; 64];
let n = joined.write_into(&mut uri_buf).ok()?;
assert_eq!(n, joined.rendered_len());
assert_eq!(&uri_buf[..n], b"https://api.example.com:443/v2/orders/123?active=true");

let target = joined.target();
let mut target_buf = [0u8; 32];
let m = target.write_into(&mut target_buf).ok()?;
assert_eq!(m, target.rendered_len());
assert_eq!(&target_buf[..m], b"/v2/orders/123?active=true");
# Some(())
# }
# fn main() { assert!(run().is_some()); }
```

### Percent-encoding & decoding (R3)

Encode bytes against precomputed RFC 3986 sets (`EncodeSet::UNRESERVED`,
`USERINFO`, `PCHAR`, `PATH`, `QUERY`) and decode or validate `%XX` escapes in
streaming or fixed-buffer form (`encode_into`, `decode_into`):

```rust
use uri_proto::pct::{EncodeSet, decode_into, encode_into};

# fn run() -> Option<()> {
let mut enc = [0u8; 16];
let enc_len = encode_into(b"hello world!", EncodeSet::UNRESERVED, &mut enc).ok()?;
assert_eq!(&enc[..enc_len], b"hello%20world%21");

let mut dec = [0u8; 16];
let dec_len = decode_into(&enc[..enc_len], &mut dec).ok()?;
assert_eq!(&dec[..dec_len], b"hello world!");
# Some(())
# }
# fn main() { assert!(run().is_some()); }
```

### RFC 3986 reference resolution

Resolve a `UriRef` against a base `Uri` per strict RFC 3986 §5.2 into a
caller-owned buffer (`Uri::resolve_into`), bounded in O(1) by
`Uri::resolved_max_len`:

```rust
use uri_proto::{Uri, UriRef};

# fn run() -> Option<()> {
let base = Uri::parse("https://api.example.com/v1/items?page=1#top").ok()?;
let reference = UriRef::parse("../orders?active=true").ok()?;

let mut buf = [0u8; 64];
let bound = base.resolved_max_len(reference);
let resolved = base.resolve_into(reference, &mut buf[..bound]).ok()?;
assert_eq!(resolved.as_str(), "https://api.example.com/orders?active=true");
# Some(())
# }
# fn main() { assert!(run().is_some()); }
```

### RFC 3986 & RFC 9110 normalisation & equivalence

Normalise a `Uri` under `NormalizeMode::Syntax` (RFC 3986 §6.2.2) or
`NormalizeMode::Scheme` (adding RFC 3986 §6.2.3 / RFC 9110 §4.2.3 / RFC 6455 §3
empty/default port elision and empty path `/` rules), normalise an `Endpoint`,
or compare two `Uri`s without allocating via `Uri::eq_normalized`:

```rust
use uri_proto::{NormalizeMode, Uri};

# fn run() -> Option<()> {
let a = Uri::parse("HTTP://EXAMPLE.com:0080/a/../~smith/%7e").ok()?;
let b = Uri::parse("http://example.com/~smith/~").ok()?;

assert!(a.eq_normalized(&b, NormalizeMode::Scheme));

let mut buf = [0u8; 64];
let bound = a.normalized_max_len(NormalizeMode::Scheme);
let norm = a.normalize_into(NormalizeMode::Scheme, &mut buf[..bound]).ok()?;
assert_eq!(norm.as_str(), "http://example.com/~smith/~");
# Some(())
# }
# fn main() { assert!(run().is_some()); }
```

## Portability tiers & feature flags

| Tier / feature | Default | `#![no_std]` | Allocator | What it enables |
|----------------|:-------:|:------------:|:---------:|-----------------|
| Bare (`--no-default-features`) | | yes | none | Zero dependencies; all parsers, validators, `write_into` / `resolve_into` / `normalize_into` / `eq_normalized` / `Display`, streaming `pct`, and `core::error::Error` |
| `alloc` | | yes | `alloc` | Adds `Uri::resolve_to_string`, `Uri::normalize_to_string`, `RequestTarget::to_cow`, `pct::encode_to_cow`, `pct::decode_to_vec`, and `pct::decode_utf8` |
| `no-atomic` | | yes | `alloc` | Enables the same heap convenience helpers without `std` on targets lacking native atomic CAS |
| `std` | ✅ | no | `std` | Enables `std` and the heap convenience helpers above |

`uri-proto` has zero runtime dependencies on all four tiers.

## Not WHATWG

`uri-proto` implements strict RFC 3986 together with the HTTP/WebSocket
endpoint profile (RFC 9110, RFC 9112, RFC 6455) rather than the WHATWG URL
Standard:

- No silent stripping of ASCII whitespace or control bytes (`\t`, `\r`, `\n` are rejected).
- No backslash-to-slash rewriting; `BaseEndpoint::join` rejects dot segments across `/` and encoded `%2F` / `%5C` / `;` boundaries rather than normalizing them away.
- No IDNA/punycode host translation, decimal/octal IPv4 shorthand expansion, or `file:` special cases.
- `Endpoint` rejects userinfo (`user:pass@`) and fragments (`#...`) instead of carrying credentials or silently dropping fragments.
- No lossy error recovery: malformed syntax fails at the first invalid byte offset with a typed error.
- Authorityless targets whose reduced path would start with `//` fail with `ResolveError::AuthoritylessDoubleSlash` or `NormalizeError::AuthoritylessDoubleSlash` rather than prepending `/.` or `./`.
- IPv6 normalisation lowercases ASCII hex digits only per RFC 3986 §6.2.2.1 (no RFC 5952 re-compression).

### `BaseEndpoint::join` vs `Uri::resolve_into`

| Entry point | Use case | Base last segment | `.` / `..` segments | `//` network-path | `#` fragment |
|---|---|---|---|---|---|
| `BaseEndpoint::join` | API path construction (`https://api.venue.com/v1` + `orders`) | **Kept** (`/v1/orders`) | **Refused** (`DotSegment`, incl. `%2e`, `%2f`/`%5c` splits, `;` params) | **Refused** (`NetworkPath`) | **Refused** (`Fragment`) |
| `Uri::resolve_into` | RFC 3986 §5.2 resolution (HTTP `Location`, links) | **Dropped** on merge (`/v1` -> `/orders`) | **Removed** per §5.2.4; `..` clamped at root | **Accepted** (replaces authority) | **Accepted** (`T.fragment = R.fragment`) |

`Endpoint` exposes no `resolve` method; callers resolving a peer-chosen
`Location` reference resolve against the URI of the request that was sent
(after a `BaseEndpoint::join`, the joined URI) via
`request_uri.resolve_into(loc_ref, &mut buf)?`, drop any fragment with
`resolved.without_fragment()` (RFC 9110 §10.2.2 permits fragments in
`Location`, such as `Location: /People.html#tim`), and pass the result through
`Endpoint::from_uri(resolved.without_fragment())?` before dialling.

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
