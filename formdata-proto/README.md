<div align="center">
<h1>formdata-proto</h1>
</div>
<div align="center">

Sans-I/O `multipart/form-data` reader (RFC 7578): an incremental, heap-free
stream of parts and their bytes, under limits the caller sets.

`no_std`, no-alloc capable, panic-free.

</div>

## What it is

`formdata-proto` reads a `multipart/form-data` body without owning a socket, a
thread or a buffer for the payload. It is built on the RFC 2046 framer in
`http-semantics`, adds RFC 7578's reading of each part head (`name`,
`filename`, `Content-Type`, `Content-Transfer-Encoding`), and stops with a typed
error at the first limit the caller's `Limits` sets: the number of parts, the
bytes of one part head, and the bytes of the whole body.

A part's payload is never copied: it comes out as the slices of the caller's
input that the framer yields.

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | yes | the standard library, and the heap-tier API |
| `alloc` | | the heap-tier API without `std` |
| `no-atomic` | | the heap tier for cores without native atomic CAS |

Each tier is forwarded to `http-semantics`. The bare tier, built with
`--no-default-features`, is `no_std` and needs no allocator. The heap tiers add
conveniences only.
