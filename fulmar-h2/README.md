# fulmar-h2

Async HTTP/2 and RFC 8441 Extended-CONNECT driver crate for the
[Fulmar](https://github.com/slatetrade/fulmar) family, built over the Sans-I/O [`h2-proto`] core.

## Status

**Early scaffold.** Re-exports [`h2-proto`] and wires the zero-cost [`fulmar-trace`] shim;
async HTTP/2 transport and Extended-CONNECT WebSocket tunneling drivers are under development.

## Features

- `tracing`: enables structured `tracing` instrumentation via [`fulmar-trace`].

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`h2-proto`]: https://crates.io/crates/h2-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
