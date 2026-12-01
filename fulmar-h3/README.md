# fulmar-h3

Async HTTP/3 and RFC 9220 Extended-CONNECT driver crate for the
[Fulmar](https://github.com/slatetrade/fulmar) family, built over the Sans-I/O [`h3-proto`] core.

## Status

**Early scaffold.** Re-exports [`h3-proto`] and wires the zero-cost [`fulmar-trace`] shim;
async HTTP/3 over QUIC and Extended-CONNECT WebSocket tunneling drivers are under development.

## Features

- `tracing`: enables structured `tracing` instrumentation via [`fulmar-trace`].

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`h3-proto`]: https://crates.io/crates/h3-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
