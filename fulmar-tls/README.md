# fulmar-tls

`fulmar-tls` is the Sans-I/O TLS 1.2 and 1.3 record layer of
[fulmar](https://github.com/slatetrade/fulmar), built on rustls 0.24.
`RecordIo` stands between a socket and a protocol core, opening received
records inside the caller's buffer and sealing plaintext into whole records
without owning sockets, clocks, or an async runtime.

In the steady state `RecordIo` does not allocate, and a record that the
protocol core consumes whole is never copied. A plaintext connection has the
same interface.

## What it does not do

- **Not published yet:** a crates.io release waits for rustls 0.24 to be stable.
- It performs no socket I/O, DNS lookup, or timer management; `fulmar-net`
  drives it over TCP.
- It refuses server configurations that enable TLS 1.3 early data (0-RTT),
  because rustls would drop that data silently.
- It performs no online certificate revocation checks (OCSP/CRL) beyond what
  the configured rustls verifier checks, and revoked certificates continue to
  work on resumed sessions unless resumption is disabled or bounded by verifier
  `expiry`.

## Receiving

The driver implements `RxBuf`, or uses `VecRx`, and keeps to three rules: it only appends to the
window, only `RecordIo` advances its front, and a move copies the whole window.

1. Append what the socket returned.
2. Call `process` until it answers `NeedInput`. Each call opens at most one record of application
   data.
3. On `Plaintext`, offer `plaintext_mut` to the protocol core and `consume` what it took. The rest
   stays, and the next record joins it.

After every call, also after one that failed, send what `out` gained. It always ends with a whole
record.

## Configurations

- `default_client_config` is for a client that has no wishes of its own: Mozilla's roots, TLS 1.2 and
  1.3, and one session store for the process.
- `platform_client_config` trusts the anchors of the system instead, or those in the file
  `SSL_CERT_FILE` and in the directories of `SSL_CERT_DIR`, if the environment names any.
- `server_config_builder` begins the configuration of a server. A server with many new connections
  should set a `ticketer`, which needs no store. One ticketer for each configuration, unless two of
  them have the same verifier and the same certificates.
- `quic_client_config` and `quic_server_config` make a copy for HTTP/3, which never shares a session
  store with its original.

Any other configuration of rustls will do as well. `default_provider` and `SystemClock` help to build
one.

## A server

`RecordIo::server` takes the caller's `rustls::ServerConfig`. Its documentation says who the client
is on a resumed session, and three things follow from that and from rustls:

- Configurations with different client verifiers, or with different certificates, never share a
  session store or a ticketer.
- A certificate that is revoked goes on working for a client that keeps resuming. Who cannot accept
  that turns resumption off, or lets the verifier give each identity an `expiry`.
- A configuration that allows early data is refused, because rustls would drop that data without a
  word.

## Features

| Feature | What it adds |
|---|---|
| `std` (default), `alloc` | `RecordIo` and `VecRx`. Without either, there are only the types of the receive side, the errors and the constants |
| `rustls` | TLS, with a configuration that the caller builds, and the re-export of `rustls`. With `std` also `SystemClock`, `quic_client_config` and `quic_server_config` |
| `tls-ring`, `tls-aws-lc-rs`, or its alias `tls` | that crypto provider, re-exported, `default_provider`, and with `std` the default configurations. aws-lc-rs wins if both are on |
| `platform-roots` | `platform_client_config`, with `std` and a provider |
| `tracing` | diagnostics. It leaves the trace of rustls off, which prints whole session tickets |
| `test-harness` | tests for crates that write their own receive window. No part of what the API promises |
