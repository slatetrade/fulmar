<div align="center">

<h1>h3-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]](#license)

**Sans-I/O HTTP/3 state machine for Rust.**

HTTP/3 framing, QPACK (static on all tiers, optional dynamic table with a heap), general request/response streams, Extended-CONNECT tunnels, Server Push, `ORIGIN`, `PRIORITY_UPDATE`, HTTP Datagrams, Capsules, and MASQUE (`connect-udp` / `connect-ip`) — `no_std`, the codecs also without an allocator, panic-free codec leaves.

</div>

---

## What it is

`h3-proto` is a Sans-I/O HTTP/3 protocol core (RFC 9114 / RFC 9204 / RFC 9220
/ RFC 9218 / RFC 9297 / RFC 9298 / RFC 9412 / RFC 9484). It owns no sockets, no
threads, and no async runtime. Callers feed inbound QUIC stream bytes and
datagrams in, and shuttle the produced bytes, stream resets, and datagrams out
to their QUIC implementation (e.g. `quinn`).

A `Connection` needs a heap (`std`, `alloc` or `no-atomic`) and has two modes:

- `Connection<Role, Tunnel>` (the default `Connection<Role>`): single-stream
  HTTP/3 Extended-CONNECT tunnel mode (e.g. WebSocket over HTTP/3).
- `Connection<Role, General>`: multi-stream HTTP/3 requests, interim and final
  responses, trailers, `Content-Length` framing enforcement (RFC 9114 §4.1.2 /
  RFC 9110 §8.6, 62-bit QUIC varint lengths), Server Push, `ORIGIN`,
  `PRIORITY_UPDATE`, HTTP Datagrams, Capsules, and optional dynamic QPACK.

Key components:

- QUIC variable-length integer codec (RFC 9000 §16).
- HTTP/3 frame header codec — type + length varints (RFC 9114 §7.1).
- QPACK codec (RFC 9204): zero-alloc static-table encode/decode on all tiers
  (using the Huffman code that `http-semantics` shares with HPACK), plus
  optional dynamic table, encoder/decoder streams,
  never-indexed markings (including automatic never-indexed encoding for `authorization`,
  `proxy-authorization`, `cookie`, and `set-cookie`), and bounded blocked-stream
  support with a heap. Field values are raw `&[u8]` slices (`HeaderField` and
  `Pair`) so RFC 9110 §5.5 `obs-text` bytes (`0x80..=0xFF`) round-trip
  verbatim.
- HTTP/3 SETTINGS frame encode/decode (RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220
  §3, RFC 9297 §2.1.1).
- HTTP/3 extensions: Server Push (`MAX_PUSH_ID`, `PUSH_PROMISE`, `CANCEL_PUSH`,
  push streams), `ORIGIN` (RFC 9412), `PRIORITY_UPDATE` (RFC 9218), HTTP
  Datagrams and Capsules (RFC 9297), and MASQUE `connect-udp` (RFC 9298) /
  `connect-ip` (RFC 9484).

The core stays HTTP-status-agnostic: it reports the peer's HEADERS as
`Frame::Request` / `Frame::Response` and lets the driver validate `:status` /
`:protocol`. "Established" means the CONNECT HEADERS exchange completed.

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | ✅ | `thiserror/std`, `bytes`, `slab`, `hashbrown`, and `Connection` |
| `alloc` | | the same without `std` |
| `no-atomic` | | `no_std` + `alloc` tier for cores without native atomic CAS (`thumbv6m` / Cortex-M0+), using `portable-atomic` (`critical-section`) instead of `bytes`; mutually exclusive with `std` / `alloc` |

With none of them (`--no-default-features`) the crate is `no_std` without an
allocator: the codecs are there, over memory of the caller, and `Connection` is
not. Its external dependencies are then `http-semantics`, `thiserror` (with `std`
off), and `derive_more`.

## Storage model

`Connection::<Role>::new(limits)` makes a connection. It takes memory for what it
has to hold, and the value itself holds the handles:

- **Nothing that arrives whole is held.** `handle_stream` reads a field section where
  it lies in the input, and lends the pieces of a body. Of a section that comes in
  pieces the connection keeps what has arrived, not what its frame announces, and
  gives the memory back when the section has been read. So many can be held at once as
  `Limits::with_max_held_heads` says (16), and the next one waits.
- **What waits to be sent** lies in one queue of at most 8 transmits of up to 2,048
  octets, whose memory grows with what waits there at once. The payload of a body never
  comes there, and a driver that sends its heads with the `_into` calls leaves only
  small frames in it.
- **Events and aborts** have as many places as the `Limits` say, and take memory when
  they are used.
- **Streams** are kept in a store that grows as they come, with up to
  `Limits::with_max_streams` requests in it (100). HTTP/3 has no setting that tells the
  peer, so the driver must not allow it more with QUIC's `MAX_STREAMS`. One that comes
  all the same is turned away.

So an idle connection is about 2 KiB in all, on a 64-bit target.

`Limits` also say how large a field section may be, and whether there is a dynamic
QPACK table:

```rust,ignore
use h3_proto::{Connection, General, Limits, Server};

let limits = Limits::new()
  .with_max_field_section(16_384, 128)
  .with_qpack(4_096, 16, 4_096)
  .with_max_events(32);
let connection = Connection::<Server, General>::new(limits);
```

Each `Connection::handle_stream` call places an iterator on the stack (roughly 576
bytes, holding the 64-entry first-section QPACK decode cache). Account for this
stack frame when sizing embedded task stacks.

## Driver contract

A client MUST NOT send its `:protocol` CONNECT request before it has received the
peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL=1` (RFC 8441 §3 / RFC 9220). The client
flow is therefore two-phase: `start()` sends the control + QPACK setup streams,
and `open_with(...)` sends the CONNECT request **only after** the peer's SETTINGS
have arrived — at which point the opt-in and the peer's `MAX_FIELD_SECTION_SIZE`
are checked synchronously. The driver learns the peer's SETTINGS arrived by
polling `conn.peer_settings().is_some()` after `handle_stream` (there is no
separate event).

The driver loop — simplified:

```rust,ignore
use h3_proto::{Connection, Client, Error, Limits, event::{StreamId, StreamRole}};

let mut conn = Connection::<Client>::new(Limits::new());

// 1. start(): enqueue the control stream + the two QPACK streams.
conn.start()?;

// 2. Pump poll_transmit — the driver opens each new stream and writes bytes.
while let Some(tx) = conn.poll_transmit() {
    // tx.kind() says Open{Uni,Request}, Existing(id), ResetStream, or StopSending.
    // tx.bytes() are the octets to write.
    // tx.fin() says whether to FIN. If the QUIC write accepts only `n` bytes,
    // call `conn.consume_transmit(n)` before polling again.
    // Report each newly opened stream id back:
    // conn.provide_stream(role, StreamId::new(quinn_stream_id));
}

// 3. On each inbound QUIC stream data event:
//    `scratch` is transient Huffman-decode space only, so this buffer need NOT be
//    preserved across calls — a fresh (even stack-local) buffer per event is
//    fine. A field line that does not fit makes its section too large, and
//    `Limits::max_field_section_bytes` octets are always enough.
let mut scratch = [0u8; 4096]; // Huffman decode scratch
// Drain `frames` to receive all DATA / HEADERS in this call, and to learn whether a
// head has to wait. Every supplied request-stream byte is validated regardless —
// dropping the iterator early still checks the rest for protocol errors (a forbidden
// frame makes the connection terminal) — but unread DATA in a call you stop draining is
// discarded.
let mut frames = conn.handle_stream(stream_id, bytes, &mut scratch)?;
while let Some(frame) = frames.next()? {
    match frame {
        h3_proto::Frame::Response { headers, .. } => {
            // Check headers for :status 200 — tunnel established.
        }
        h3_proto::Frame::Data(piece) => {
            // Forward piece.payload() to the WebSocket layer, or keep `bytes` and
            // remember piece.place(): it is where the octets lie in `bytes`.
        }
        _ => {}
    }
}
// This can be fewer octets than were given: a head waits (see "Streams that wait"), or
// nobody polls the events of a server's control stream. Give the rest again.
let taken = frames.taken();

// 4. Once the peer's SETTINGS have arrived, send the CONNECT request. Call this
//    after each inbound pump until it no longer returns WouldBlock.
if conn.peer_settings().is_some() {
    match conn.open_with(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.com"),
    ]) {
        Ok(()) => { /* request enqueued — pump poll_transmit again */ }
        Err(Error::WouldBlock) => { /* peer SETTINGS not decoded yet; pump + retry */ }
        Err(Error::ExtendedConnectUnsupported) => { /* peer opted out; fall back */ }
        Err(Error::FieldSectionTooLarge) => { /* trim headers under the peer's limit */ }
        Err(Error::Closed) => { /* a prior close()/reset made the connection terminal */ }
        Err(e) => return Err(e),
    }
}

// 5. Drain events.
while let Some(event) = conn.poll_event() { /* ... */ }

// 6. Send tunnel payload: write start.header() on the tunnel's stream, and then the
//    payload, which stays with the driver. `WouldBlock` while a head waits in the
//    connection: pump poll_transmit first.
let start = conn.start_data(b"hello websocket".len())?;
conn.close();
```

The server is symmetric: `start()` to send setup, then `accept_with(response)`
**only after the peer's `Frame::Request` has been yielded by `handle_stream`**.
Registering the request stream id (`provide_stream`) is not enough — that happens
when the QUIC stream opens, before any HEADERS — so `accept_with` returns
`Error::WouldBlock` until the CONNECT request has actually been decoded. The
response is sent exactly once: a repeat `accept_with` after a successful one is a
no-op `Ok(())`.

Both send paths are terminal once the connection is closing: after `close()` or a
peer reset (`handle_stream_reset`), `open_with` / `accept_with` return
`Error::Closed` rather than sending. `start()` is likewise idempotent (a second
call is a no-op `Ok(())`, never a duplicate control stream) and terminal once
closing.

On an open `CONNECT` tunnel (classic or Extended CONNECT), HTTP/3 trailers are
forbidden (RFC 9114 §4.4): inbound `HEADERS` on an established tunnel fails
with `H3_FRAME_UNEXPECTED` and `send_trailers` is refused.

### Before the peer's SETTINGS

QUIC streams are unordered, and the packet that brings the peer's SETTINGS can be
late or lost. A head does not wait for them: until they are here every setting has
the value that it begins with (RFC 9114 §7.2.4.2), so there is no limit for a field
section, the QPACK encoder does not use its dynamic table, and no extension is on.
A limit that comes later holds for the next head, and changes nothing for one that
has gone.

Three things wait, because the peer has to allow them, and are `Error::WouldBlock`
until then: a request with `:protocol` (Extended CONNECT; also `open_with`), a
`PUSH_PROMISE`, and HTTP Datagrams. `peer_settings()` is `None` as long as the
SETTINGS are not here.

A server's own SETTINGS offer Extended CONNECT. `set_extended_connect(false)` before
`start()` takes the offer back, and then a request with `:protocol` is malformed
(`H3_MESSAGE_ERROR`).

### Two ways out

The heads of a `General` connection can go one of two ways, and both give the same
octets:

- **Through the connection:** `open_request`, `send_response`, `send_trailers` and
  `finish` queue transmits for `poll_transmit`. A head has to fit into 2,048 octets
  there.
- **Through the driver:** `open_request_into`, `send_response_into` and
  `send_trailers_into` put a HEADERS frame behind what a `Vec<u8>` of the driver
  holds, of any size that the peer allows, up to 1 MiB.

**The payload of a body never enters the connection.** `start_data(id, len, end)`, and
`start_data(len)` on a tunnel, gives the header of a DATA frame, and the driver sends the
payload behind it itself. With `end` the FIN follows, in place of `finish`.

With `start_data` and the calls of the second kind nothing is queued, so nothing waits
for `poll_transmit`; the driver owes the stream these octets in the order of the calls.
On one stream the two kinds can follow each other, but not overtake: `start_data` and the
second kind are `Error::WouldBlock` while something of their stream waits for
`poll_transmit`. What the connection sends by itself (SETTINGS, GOAWAY, QPACK, aborts)
always comes from `poll_transmit`.

### Stream IDs

A `StreamId` is the QUIC stream ID (RFC 9000 §2.1) the driver's QUIC stack
assigned, not an opaque handle: the core reads its two low bits. A request stream
must be client-initiated bidirectional (RFC 9114 §6.1), so
`provide_stream(StreamRole::Request, id)` with any other id fails the connection
with `H3_STREAM_CREATION_ERROR`, and `open_request` refuses it. An inbound id with
no request entry is routed by its type: a unidirectional id is a new or tracked
uni stream; a bidirectional id is a spent request stream (reset, retired, rejected,
or never provided) whose bytes are absorbed, so a request's bytes must follow its
`provide_stream`; and on a client a server-initiated bidirectional id is
`H3_STREAM_CREATION_ERROR`. The driver provides or opens each request stream once
per QUIC stream (RFC 9114 §4.1); the core does not detect an id reused after its
abort was polled.

### Ending one half of a stream

QUIC ends each half of a request stream by itself, and so does the core:

- **The peer asks us to stop** (a `STOP_SENDING` frame): call
  `handle_stop_sending(id)`, and send the `RESET_STREAM` that RFC 9000 §3.5
  demands. What was queued for the stream is dropped, later sends on it are
  refused, and what the peer sends still arrives.
- **We want no more of what the peer sends:** `stop_receiving(id, code)` queues a
  `STOP_SENDING` for `poll_transmit`, and our half goes on. What still arrives is
  taken unseen, so `handle_stream_fin(id)` is `Err(Error::Closed)`: nobody can say
  that the message was whole.
- **Both halves at once:** `reset_stream(id, code)`.

`provide_stream` answers what became of a stream: `Provided::Registered`,
`Provided::Rejected` (it came after our GOAWAY, there are as many as the limits allow, or
its abort is still pending), or `Provided::Failed` with the connection. The abort of a
stream that is turned away comes from `poll_transmit`, but not when too many others wait
there: if none comes, the driver ends both halves of the stream with
`H3_REQUEST_REJECTED` itself. `is_stream_blocked(id)` says whether `handle_stream` would
answer `Error::Blocked` for it now.

### Lifecycle

Internally the connection is a single explicit state machine, moving through the
phases `Created → Handshaking → Open`, plus the terminal `Closing` (graceful local
`close()` / clean peer reset) and `Failed` (a fatal protocol error, surfaced as an
`Event::ConnError`). Every operation's preconditions derive from the current
phase, so the driver-visible contract reduces to:

- **Created**: only configuration calls (`enable_h3_datagram`,
  `set_extended_connect`, `set_ignore_origin`) and `start()` are meaningful; the
  send paths return `Error::Closed` (setup must precede any request / response
  / DATA).
- **Handshaking**: the SETTINGS exchange and the CONNECT request/response run here.
  `open_with` / `accept_with` are gated as above (`WouldBlock` until ready); the
  tunnel is not yet open, so `start_data` returns `Error::Closed`.
- **Open**: the CONNECT exchange completed (`is_established()` is `true`);
  payload flows, and a repeat `open_with` / `accept_with` is a no-op `Ok(())`.
- **Closing / Failed**: terminal — every send path returns `Error::Closed`. A
  clean peer request-stream FIN at a frame boundary *after* the CONNECT HEADERS is
  a *half-close* (`Event::PeerClosed`) and does **not** make the connection
  terminal, so local sends may continue. A request-stream FIN *before* the
  mandatory CONNECT HEADERS is an incomplete message (`H3_REQUEST_INCOMPLETE` on a
  server; `H3_MESSAGE_ERROR` on a client, since RFC 9114 §8.1 defines the former for
  a client's stream), and one mid-frame is `H3_FRAME_ERROR` — both are
  connection-fatal (`Event::ConnError`, terminal), like every connection-fatal
  inbound error.

### Dynamic QPACK

Dynamic QPACK is disabled by default (`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`,
`SETTINGS_QPACK_BLOCKED_STREAMS = 0`). `Limits::with_qpack(table, blocked, encoder)`
enables it:

- `table` octets are for the peer's encoder and `encoder` octets for ours, each up to
  `qpack::MAX_DYNAMIC_TABLE_CAPACITY` (65,536).
- `blocked` streams may wait for an entry of the table, up to
  `qpack::MAX_QPACK_BLOCKED_STREAMS` (256).
- Sensitive headers (`authorization`, `proxy-authorization`, `cookie`,
  `set-cookie`) and any field marked via `HeaderField::never_indexed` are
  always encoded as never-indexed literals and never inserted into the dynamic table.

Always continue pumping `QpackEncIn` (`0x02`), `QpackDecIn` (`0x03`), and
`poll_transmit()` (`QpackEncOut` / `QpackDecOut`) while streams are blocked, so inserts
and acknowledgements keep advancing.

### Streams that wait

A field section (a head, trailers, a promise) can have to wait for two things, and the
driver treats both alike:

- **for the peer's QPACK encoder stream,** if it refers to entries of the dynamic table
  that have not come. The `handle_stream` call in which that happens takes the octets up
  to the section's end, and none behind it.
- **for a buffer,** if it does not lie in the input whole, or has to wait for the encoder
  stream, and `Limits::with_max_held_heads` others are held. The call takes the header of
  its frame, and none of the section's octets. The next one that is read gives its buffer
  to the stream that has waited longest.

**What the driver has to do:**

- **Read the frames of every call until `next()` says `Ok(None)`.** Then
  `Frames::taken()` says how many octets were taken, and `is_stream_blocked(stream_id)`
  whether the stream waits. The driver keeps the rest. If it drops the iterator before,
  nobody learns that a section waits for a buffer, and its stream ends: with
  `H3_REQUEST_REJECTED` if it is the head of a request, and with `H3_REQUEST_CANCELLED`
  if it is another section. The connection of a tunnel fails with `H3_INTERNAL_ERROR`.
- Every subsequent `handle_stream` or `handle_stream_fin` call on that blocked
  stream returns `Err(Error::Blocked)` and takes nothing (`handle_stream`
  consumes zero bytes; `handle_stream_fin` does not record the FIN). The driver
  MUST pause reading that QUIC stream (applying QUIC per-stream flow control)
  and retain any unconsumed bytes and any pending FIN until `poll_event()`
  yields `Event::StreamUnblocked(stream_id)`.
- Once `Event::StreamUnblocked(stream_id)` arrives, call `handle_stream` on
  `stream_id` with the octets that were not taken, and those that came since, or
  with `&[]` if there are none. The head that waited comes out first. Then
  call `handle_stream_fin(stream_id)` again if the stream ended (`Ok(())`
  confirms a whole message; `Err(...)` reports a refused or incomplete end).
- Give a head that does not come whole a time to live. It keeps its buffer, and what a
  waiting stream has sent keeps its part of the connection's flow control.

### Server Push

Server Push is opt-in and available on `General` connections whose limits allow it:
`Limits::with_max_pushes` says how many may be under way at once, up to 64, and none by
default.

- **Client**: call `set_max_push_id(max_push_id)` after `start()` to permit
  pushes `0..=max_push_id` (monotonic — values cannot decrease). Inbound
  `PUSH_PROMISE` frames on request streams surface as
  `Frame::PushPromise(PushPromise)` (`push_id()` and `headers()`). Inbound
  unidirectional push streams (`0x01`) surface as `Event::PushStream(stream_id)`
  (query `push_id_of(stream_id)` / `push_stream_of(push_id)`). Call
  `cancel_push(push_id)` to send `CANCEL_PUSH` and abort any matching inbound
  push stream. Push streams leave the table of unidirectional streams once their header
  has been parsed, and excess concurrent streams are refused with
  `H3_REQUEST_CANCELLED` rather than closing the connection.
- **Server**: watch `Event::MaxPushId(id)` / `peer_max_push_id()`, send
  promises on open client request streams via `send_push_promise`, open each
  promised unidirectional stream via `open_push_stream(stream_id, push_id)`,
  and write its response via `send_response` or `send_response_into`, and
  `start_data`. Watch
  `Event::CancelPush(id)` and avoid sending cancelled pushes.

### ORIGIN and PRIORITY_UPDATE

- **`ORIGIN` (RFC 9412)**: clients process server-sent `ORIGIN` frames on the
  control stream after `SETTINGS` (unless opted out via `set_ignore_origin(true)`).
  Each frame raises `Event::Origin(OriginInfo)` and merges valid origins into
  `peer_origins()`. Entries that exceed local storage bounds or lie beyond the
  1,024-byte per-frame cap are skipped rather than closing the connection, and
  `OriginInfo::is_complete()` reports `false` when any entry was skipped.
  Per RFC 8336 §2.3, the driver MUST combine `peer_origins()` with the
  connection's initial origin (scheme `https`, SNI host, remote port) to form
  the complete Origin Set, and call `remove_peer_origin(origin)` on HTTP 421
  (Misdirected Request). Servers call `send_origin(...)` to advertise origins.
- **`PRIORITY_UPDATE` (RFC 9218)**: clients call
  `send_priority_update(target, priority)`. Servers receive
  `Event::PriorityUpdate(PriorityUpdate)` and can query the latest priority of a
  request via `stream_priority(stream_id)`. An update can overtake its request, so a
  `General` server keeps the last priority for each of 32 requests that are not here
  yet, and the oldest gives up its place (RFC 9218 §7). A driver that asks when a
  request arrives need not keep any. Per RFC 9218 §7.2, updates may name closed,
  never-opened, or far-future request stream IDs; the driver MUST bound any state
  that it does keep for them. No event is lost:
  when `Limits::with_max_events` places are taken, the connection stops in front of
  the next one, and `Frames::taken()` is less than what was given. Poll the events,
  and give the rest again.

### HTTP Datagrams, Capsules, and MASQUE

- Call `enable_h3_datagram(local_max_datagram_size)` before `start()` and report
  the peer's QUIC transport parameter via `set_peer_max_datagram_size(...)`.
  Route inbound QUIC datagrams through `handle_datagram(...)`. For an outbound one
  `start_datagram(stream_id, len)` checks that it may go, and gives the 1 to 8 octets
  that the driver sends in front of the payload, in one QUIC datagram. The payload
  never comes to the connection, and nothing is queued.
- `CapsuleDecoder` parses RFC 9297 capsule streams incrementally from HTTP/3
  `DATA` chunks and yields `CapsuleItem::Capsule` or
  `CapsuleItem::OversizedDatagram(len)` (oversized DATAGRAM capsules are skipped
  without aborting the stream). `CapsuleItems` is `#[must_use]` — always drain
  it completely so buffered capsules are not discarded.
- `connect_udp` and `connect_ip` provide URI/header validation, Context ID `0`
  payload framing, and whole-payload-validated MASQUE address/route capsule
  codecs (`RequestedAddress`, `AssignedAddress`, `IpAddressRange`).

### Field-section size

The peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` bounds the *decoded* field-section
size of outbound HEADERS: the sum over every field of its name length + value
length + 32 bytes of per-field overhead (RFC 9114 §4.2.2). The core enforces it
synchronously at send time — `open_with`, `open_request`, `accept_with`,
`send_response`, `send_trailers`, and `send_push_promise` return
`Error::FieldSectionTooLarge` when the section exceeds the peer's advertised
limit. A head or trailers that do not fit into one of the 8 places of `poll_transmit`,
2,048 octets each, are too large for it as well; the `_into` calls have no such bound.

`Limits::with_max_field_section(bytes, lines)` bounds what we take, 65,536 octets and
512 lines unless told otherwise. `bytes` is what we advertise and what we enforce,
on the frame header already: a HEADERS frame that announces more is refused before a
single octet of it is held.

What happens to a section that is too large:

- **A request, or a response, on a `General` connection** surfaces as
  `Frame::HeadersTooLarge`, and the connection goes on. Nothing more is read of the
  stream, and the driver ends the other half: a server can answer with a 431 first
  (`send_response_into`, `start_data(id, 0, true)`, `stop_receiving`).
- **Anything else** (trailers, a promise, a pushed response, or a head that the driver
  dropped unread) resets its stream with `H3_EXCESSIVE_LOAD`, and on a `Tunnel`
  connection fails the connection with it.

### Control-stream frame handling

After the mandatory SETTINGS frame, the peer's control stream is parsed with a
role-aware policy (RFC 9114 §7.2):

- `DATA` / `HEADERS` / `PUSH_PROMISE` / HTTP/2-reserved types / a second
  `SETTINGS` → `H3_FRAME_UNEXPECTED`.
- `CANCEL_PUSH` → processed on `General` connections (surface
  `Event::CancelPush` and abort matching push state); `H3_ID_ERROR` when no
  matching push space exists or on push-disabled `Tunnel` connections.
- `MAX_PUSH_ID` → `H3_FRAME_UNEXPECTED` for a client (client→server only);
  updates `peer_max_push_id()` and surfaces `Event::MaxPushId` on a `General`
  server (accepted-and-skipped on a `Tunnel` server).
- `ORIGIN` → decoded on a client (unless `ignore_origin()` is set); skipped on
  a server.
- `PRIORITY_UPDATE` → `H3_FRAME_UNEXPECTED` on a client; validated and surfaced
  as `Event::PriorityUpdate` on a server.
- `GOAWAY` → the peer's graceful shutdown (RFC 9114 §5.2). The payload must be
  exactly one varint (`H3_FRAME_ERROR` otherwise); a client also rejects an
  identifier that is not a client-initiated bidirectional stream ID, and either
  role rejects one larger than the last (`H3_ID_ERROR`). The identifier surfaces as
  `Event::GoAway` and `peer_goaway()`, and a client opens no new request
  afterwards (`Error::GoingAway`); a CONNECT request it queued but never handed
  to the driver is withdrawn. `goaway()` sends our own: a server's carries the
  stream ID just above every request it accepted (none is sent once a request used
  the last stream ID), and later requests at or above it are never registered and
  get `RESET_STREAM` and `STOP_SENDING` with `H3_REQUEST_REJECTED`. Those aborts
  are best effort (RFC 9114 §5.2 asks for them with a SHOULD): one that finds every
  place for aborts taken (`Limits::with_max_aborts`, 4 by default) is dropped rather
  than fail the shutdown, and a queued one gives up its place to a required abort. A
  client's carries the next unused push ID (`0` when push is disabled).

  That frame alone turns down the requests that were on their way when it left. A server
  that wants to lose none calls `announce_goaway()` first: this GOAWAY carries the largest
  identifier there is, so the client opens nothing new, and what still arrives is
  accepted. `goaway()` then draws the line, a round trip later at least.
- GREASE / unknown extension frames → skipped (RFC 9114 §9).

The peer's SETTINGS payload is buffered before it is decoded, up to 1,024 bytes.
That is generous enough to hold many settings plus unknown/GREASE extension
settings (RFC 9114 §7.2.4.1), so a conforming peer is never rejected for carrying
GREASE. A SETTINGS payload that exceeds the bound is rejected with
`H3_EXCESSIVE_LOAD` (an excessive-load policy — "this SETTINGS frame is too big"), never `H3_FRAME_ERROR`
("malformed") and never a panic.

## Tiers

| Cargo features | Heap | What is there | Target example |
|---|---|---|---|
| `default` (`std`) | yes | all | any std platform |
| `alloc` | yes (no `std`) | all | WASM, embedded with allocator |
| `no-atomic` | yes (no `std`, `critical-section`) | all | `thumbv6m-none-eabi` with allocator |
| _(none)_ | **no** | the codecs, no `Connection` | `thumbv6m-none-eabi`, `thumbv7em-none-eabihf` |

## Conformance

A [`no-panic`] link-time test (`tests/no_panic.rs`) proves that core leaf
decoders (`varint::decode`, `frame::decode_header`, `GOAWAY`, `ORIGIN`,
`PRIORITY_UPDATE`, `CANCEL_PUSH`, `MAX_PUSH_ID`, `PUSH_PROMISE`, HTTP Datagram,
Capsule header, and MASQUE payload decoders) compile to panic-free code in
release — they are `#[inline]`, so they fully inline into their shims where
`no-panic` can verify the whole body at link time. QPACK field-section decode
is covered by the crate-wide clippy panic-freedom lint wall (`unwrap_used` /
`indexing_slicing` / `arithmetic_side_effects` / …) and fuzzing rather than the
link-time check, because its call-tree depth prevents full inlining into a
single shim across the crate boundary.

Every argument at every call site goes through `core::hint::black_box`, and CI
asserts a must-fail `test-no-panic-lie` build on top. Both are what keep the
proof from being empty rather than true: before the opaque inputs, a reachable
panic injected into `frame::decode_header`'s guarded re-slice linked clean and
the test reported `ok`.

Six fuzz targets under `fuzz/fuzz_targets/` (`varint_decode`, `frame_decode`,
`qpack_decode`, `qpack_dynamic`, `connection_handle`, and `validate_section`)
cover the same paths plus the full `Connection` receive machine and dynamic
QPACK encoder/decoder loop with arbitrary byte streams.

## MSRV

MSRV: **1.100**. The MSRV may be raised in a minor release.

## License

`h3-proto` is under the terms of both the MIT license and the Apache
License (Version 2.0).

See [LICENSE-APACHE](../LICENSE-APACHE), [LICENSE-MIT](../LICENSE-MIT) for details.

Copyright (c) 2026 SlateTrade Authors.

[`no-panic`]: https://docs.rs/no-panic
[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/h3-proto?style=flat-square&logo=rust&logoColor=38BDF8&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/h3-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/h3-proto
[docs-url]: https://docs.rs/h3-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
