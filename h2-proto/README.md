# h2-proto

Sans-I/O HTTP/2 protocol core for the [Fulmar](https://github.com/slatetrade/fulmar) family.

`h2-proto` is `no_std`-capable (including bare no-alloc and `no-atomic` targets), forbids
`unsafe` code, and owns no sockets, clocks, or async runtime. It builds on [`http-semantics`]
for shared HTTP semantics and targets HTTP/2 framing, HPACK header compression, flow control,
and Extended-CONNECT upgrades (RFC 9113, RFC 7541, and RFC 8441).

## Status

**Early scaffold.** Core wire constants and `http-semantics` integration are in place; full
HTTP/2 frame, HPACK, and stream multiplexing state machines are under development.

## Features

- `std` *(default)*: enables `std` support on `http-semantics` and error types.
- `alloc`: `no_std` + `alloc` heap tier.
- `no-atomic`: `no_std` heap tier for targets without native atomic CAS.

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`http-semantics`]: https://crates.io/crates/http-semantics
