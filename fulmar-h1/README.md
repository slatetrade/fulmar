# fulmar-h1

Async HTTP/1.1 driver crate for the [Fulmar](https://github.com/slatetrade/fulmar) family, built over
the Sans-I/O [`h1-proto`] state machine.

## Status

**Early scaffold.** Re-exports [`h1-proto`] and wires the zero-cost [`fulmar-trace`] shim;
async connection, pooling, and streaming client/server drivers are under development.

## Features

- `tracing`: enables structured `tracing` instrumentation via [`fulmar-trace`].

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`h1-proto`]: https://crates.io/crates/h1-proto
[`fulmar-trace`]: https://crates.io/crates/fulmar-trace
