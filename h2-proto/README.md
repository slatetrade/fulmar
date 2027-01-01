<div align="center">

<h1>h2-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O HTTP/2 protocol core for the [Fulmar](https://github.com/slatetrade/fulmar) family.**

</div>

---

## What it is

`h2-proto` is a Sans-I/O HTTP/2 protocol core implementing RFC 9113 framing, multiplexing, flow
control, and header validation, RFC 7541 HPACK compression, RFC 8441 Extended `CONNECT`, and
RFC 9218 Extensible Priority. It is `no_std`-capable (including targets without atomics),
`#![forbid(unsafe_code)]`, and panic-free (with fat-LTO `no-panic` link proofs), and it owns no
sockets, clocks, threads, or async runtime.

## What it does not do

- It performs no network I/O, TLS, ALPN negotiation, DNS resolution, or timer scheduling; use
  `fulmar-h2` or `fulmar-http` for an async driver.
- It does not provide `Connection` on the bare no-`alloc` tier (`--no-default-features` exposes
  frame codecs, HPACK over caller buffers, and RFC 9218 priorities only).
- It does not support HTTP/2 server push (`SETTINGS_ENABLE_PUSH` is disabled and inbound
  `PUSH_PROMISE` frames are rejected as protocol errors).
- It does not implement deprecated RFC 7540 priority trees (RFC 9113 deprecates them; inbound
  `PRIORITY` frames are validated and ignored in favor of RFC 9218 `PRIORITY_UPDATE`).
- It does not buffer request/response body payloads, follow redirects, pool connections, or
  decompress HTTP content codings.

## Architecture

- **`frame`**: Zero-copy 9-octet frame headers, flags, `SETTINGS` / `SettingsUpdate` validation, RFC 9113 §6 codecs (`DATA`, `HEADERS`, deprecated `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PUSH_PROMISE`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`), RFC 9218 `PRIORITY_UPDATE` (`0x10`), and RFC 9113 §4.1 unknown-frame passthrough.
- **`hpack`**: Complete RFC 7541 HPACK codec with 1-indexed 61-entry static table, the Huffman code that `http-semantics` has for HPACK and QPACK, FIFO dynamic table supporting bare fixed buffers and heap storage, stream-scoped `max_header_list_size` enforcement that keeps the dynamic table synchronized, latched error invalidation, and RFC 7541 §4.2/§6.3 dynamic table size update verification.
- **`headers` & internal validation**: Repeatable [`Headers`] supplier preserving per-field `never_index` flags, strict RFC 9113 §6.10 `CONTINUATION` frame-contiguity reassembly, and RFC 9113 §8 / RFC 8441 inbound & outbound header semantic validation backed by [`http-semantics`] and `uri-proto`.
- **`priority` & `limits`**: RFC 9218 Extensible Priority parser/formatter and explicit resource budgets (`Limits::for_client` / `Limits::for_server`: concurrent streams held until reset events are drained, `CONTINUATION` caps derived from `max_header_list_size`, `max_pending_control_frames`, `max_peer_stream_errors`, `max_events`, `max_outbound_octets`, `max_local_streams`, `max_pending_pings`, independent `encoder_table_size`, and a 1 MiB default connection receive window).
- **`connection` & `event`**: Compile-time typed `Connection<Ro, A>` (`Client` / `Server`, and an allocator), which needs a heap, with read-only `StreamView` snapshots, 24-octet client preface & prior-knowledge `h2c`, prioritized `PING ACK` / `WINDOW_UPDATE` / `RST_STREAM` scheduling with partial-write `consume_transmit`, `start_data` for a body, whose payload the caller sends itself, arbitrary split-read `handle_bytes` that lends bodies as they arrive, `inbound_state`, `handle_eof`, `is_shutdown_complete`, and two-phase graceful `GOAWAY` shutdown.

## Driver Integration Notes

- **Drain `poll_transmit` after fatal errors:** a fatal protocol error queues a terminal `GOAWAY` frame; continue draining `poll_transmit` / `consume_transmit` until `is_shutdown_complete()` returns `true` before closing the transport.
- **Drain `poll_event` continuously:** the connection takes no further frame while `Limits::max_events` of them wait. Taking `Event::RstStream` or `Event::StreamError` frees the reset stream's concurrency slot and returns its unread bytes to the connection receive window (`release_data` on that stream is a no-op afterwards).
- **`handle_bytes` takes less than it was given** when no place is left for the events of the next frame: take the events, and call again with the rest. Never drop the rest.
- **`Error::WouldBlock` from a call that sends** means that nothing was queued and nothing has changed: send what `poll_transmit` offers, and call again.
- **Bodies go out through `start_data` alone:** it gives the header of a `DATA` frame, and the caller sends header and payload together, wherever the payload lies. The connection never holds an octet of it. It is refused while anything else waits to be sent.
- **Bodies arrive in pieces:** an `InboundItem::Data` is what one input holds of a `DATA` frame, and `place()` says where it lies there. The connection keeps none of it. `end_stream` comes with the last octet of the frame, if need be on an empty piece.
- **A body that nobody will read:** `discard_data` in place of `release_data`. The connection window comes back and the stream's does not, so the peer stops by itself.
- **A request head over the limit** arrives as `InboundItem::HeadersTooLarge`, and its stream waits for a 431 with `END_STREAM` and no body. If the request has not ended, reset the stream with `NO_ERROR` behind the answer.
- **Callback vs. event queue ordering:** `InboundItem` callbacks from `handle_bytes` and `Event` items from `poll_event` have no cross-channel total order. A rejected header block is reported on both (`InboundItem::HeadersRejected` and `Event::StreamError`), whereas a malformed body (`DATA` violating `Content-Length` or arriving after `END_STREAM`) is reported only via `Event::StreamError`.
- **Flow-control wakeups:** `Error::FlowControlBlocked` clears on `Event::WindowUpdate` (stream `0` or the blocked stream) or `Event::PeerSettings` (a higher `SETTINGS_INITIAL_WINDOW_SIZE`).
- **Idle stream priorities:** buffer `Event::PriorityUpdate` for idle streams until they open and discard entries for stream IDs skipped by a higher stream ID.
- **Transport EOF and closed streams:** call `handle_eof()` on transport EOF (detecting truncated prefaces, frames, or `CONTINUATION` sequences) and check `is_shutdown_complete()` for graceful shutdown completion. Send/reset calls on a stream closed or reset by the peer return `Error::Closed` rather than `Error::InvalidState`.

## Memory

- **All that a connection keeps comes from its allocator:** `Connection<Ro, A>`, with `Global` as the default. `Connection::new_in(limits, alloc)` takes nothing yet, and grows up to what `Limits` allows.
- **`Connection::with_reserved(limits, alloc)` takes everything at once.** No call asks for more after that, and nothing goes back before the connection is dropped. `Limits::max_memory::<Ro>()` says how much that is, in octets and in pieces.
- **Nothing panics when there is no memory.** A call that sends is `Error::NoMemory` and has changed nothing. A request of the peer that finds no place is refused with `REFUSED_STREAM`. A header block that cannot be decoded ends the connection with `COMPRESSION_ERROR`, and what else a frame needs with `INTERNAL_ERROR`. An encoder without memory sends without indexing.

## Features

- `std` *(default)*: enables `std` support on `http-semantics` and `thiserror`, and `Connection`.
- `alloc`: `no_std` + `alloc`, with `Connection`. It needs no atomics.
- None of them (`--no-default-features`): `no_std` without an allocator. The frame codecs, HPACK over slices and tables of the caller (`Encoder::from_buffers`, `Decoder::from_buffers`) and `priority` are there; `Connection` is not.

## License

Dual-licensed under [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).

[`http-semantics`]: https://crates.io/crates/http-semantics
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/h2-proto?style=flat-square&logo=rust&logoColor=38BDF8&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/h2-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/h2-proto
[docs-url]: https://docs.rs/h2-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
