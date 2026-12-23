//! Bare-tier smoke test: proves `h3-proto` builds and runs with
//! `--no-default-features` (no `std`, no `alloc`) and that the core contract
//! — `Connection::with_buffers`, `start`, `open_with`, `poll_transmit`,
//! `handle_stream`, `poll_event` — works without a heap.
//!
//! Run as:
//! ```sh
//! cargo test -p h3-proto --no-default-features --test tiers
//! ```

use h3_proto::{
  BorrowedConnection, Client, Connection, UniSlot,
  connection::{CTRL_CAP, EVENT_QUEUE_CAP, TX_BYTES_CAP, UNI_TRACKING_CAP},
  event::{StreamId, StreamRole},
  stream::{HDR_CAP, RequestStream},
};
// `Server` (the bare multi-stream smoke) and `General` (the bare general-API tests) are
// used only on the bare tier; on the heap tiers (where `--all-features --all-targets` also
// compiles this file) those tests are cfg'd out, so gate the imports to match and avoid an
// unused-import warning under `-D warnings`.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
use h3_proto::{General, Server};
// The bare-tier stream store is caller-provided slots; this slot type is exported
// only on the bare tier (heap tiers grow the store internally). `--all-features
// --all-targets` also compiles this test under `std`, where `BorrowedConnection`
// uses the heap store, so the slot type and its `with_buffers` arg are bare-only.
// `H3Error` / `StreamKind` back the bare capacity-overflow reset assertion, and
// `Error` / `Event` the bare GOAWAY one.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
use h3_proto::{Error, Event, H3Error, StreamKind, StreamSlot};

type StaticConnection<Ro> = Connection<'static, 'static, 'static, 'static, 'static, Ro>;

/// A minimal `Headers` impl backed by a static slice: the bare tier cannot use
/// `Vec`, so the `[(&str, &str)]` blanket impl on a fixed-size array is the
/// right approach.
static REQUEST_HEADERS: &[(&str, &str)] = &[
  (":method", "CONNECT"),
  (":protocol", "websocket"),
  (":scheme", "https"),
  (":path", "/"),
  (":authority", "example.com"),
];

#[test]
fn bare_tier_open_and_drain() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  // The bare-tier stream store is a caller-provided fixed-capacity slice; the CONNECT
  // tunnel needs one slot. (Under `std`/`alloc`/`no-atomic` the store grows
  // internally, so `with_buffers` takes no slots there.)
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  let mut conn = BorrowedConnection::<Client>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  let mut conn = BorrowedConnection::<Client>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
  );

  // start() enqueues the control stream and two QPACK streams. The CONNECT request
  // is sent later with open_with, only after the peer's SETTINGS arrive (RFC 8441
  // §3). All of this must work without any allocator.
  conn.start().expect("start failed");

  // Drain the transmit queue into a stack scratch buffer.
  let sink = [0u8; 1024];
  let mut tx_count = 0usize;
  while let Some(t) = conn.poll_transmit() {
    // Verify the transmit carries some bytes.
    let n = t.bytes().len();
    assert!(n > 0, "expected non-empty transmit");
    // Copy into sink to prove no panic on the indexing.
    let _ = sink.get(..n); // bounds check only; we don't need the data
    tx_count = tx_count.saturating_add(1);
  }
  // We expect exactly 3 setup transmits from start: control stream open, QPACK
  // enc open, QPACK dec open. The request HEADERS are sent later via open_with.
  assert_eq!(tx_count, 3, "expected 3 setup transmits, got {tx_count}");

  // Before the peer's SETTINGS arrive, open_with is WouldBlock (no opt-in yet).
  assert!(
    conn.open_with(REQUEST_HEADERS).is_err(),
    "open_with before peer SETTINGS must error (WouldBlock)"
  );

  // Register a fake request stream id and feed the peer's control SETTINGS.
  conn.provide_stream(StreamRole::Request, StreamId::new(0));
  let mut scratch = [0u8; 512];
  // The peer control stream (a new unknown id, 3: server-initiated unidirectional):
  // type byte 0x00, then a SETTINGS frame (type=0x04, length=2) advertising
  // ENABLE_CONNECT_PROTOCOL=1 (id=0x08, value=0x01). The connection routes it to
  // classify_uni then handle_control, which decodes and stores the peer's settings.
  let ctrl_bytes: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(3), ctrl_bytes, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }

  // The peer's SETTINGS opting in have arrived, so open_with now sends the request.
  conn
    .open_with(REQUEST_HEADERS)
    .expect("open_with after peer opt-in failed");
  let req = conn
    .poll_transmit()
    .expect("request enqueued after peer opts in");
  assert!(!req.bytes().is_empty());

  // No error events on this (conformant) opt-in path.
  assert!(conn.poll_event().is_none());
}

/// Multi-slot stream storage on the bare tier: two request streams registered
/// over caller-provided `StreamSlot`s are tracked independently, and a partial
/// read on one does not panic or disturb the other.
///
/// This is a **partial-read smoke**, not a full second-stream GET. On the bare
/// tier only the single seeded tunnel stream owns a real HEADERS buffer; every
/// ADDITIONAL request stream gets an empty (`&mut []`) HEADERS buffer, so it can
/// hold multi-slot state and tolerate a partial read, but it cannot accept a
/// *full* HEADERS section (that would graceful-`FrameError` on the empty buffer).
/// Full bare multi-stream therefore needs caller-supplied per-stream HEADERS
/// buffers — a future enhancement beyond Phase 0; the CONNECT tunnel (one stream,
/// seeded buffer) is the fully-driven bare path (see `bare_tier_open_and_drain`).
/// The slab/heap tiers grow real per-stream buffers internally, so they drive
/// concurrent streams to completion (covered by `connection::tests`).
///
/// We feed only `&[0x01, 0x03]` — a HEADERS frame header (type `0x01`, length 3)
/// with no payload — so the recv FSM parses the frame header and waits for the
/// body without ever touching the empty HEADERS buffer.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_two_streams_independent() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  // Caller-provided stream storage: 2 slots (the multi-stream store capacity).
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY; 2];
  let mut conn = BorrowedConnection::<Server>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  conn.start().expect("start failed");
  // Two independent inbound request streams (server-side ids 0 and 4).
  conn.provide_stream(StreamRole::Request, StreamId::new(0));
  conn.provide_stream(StreamRole::Request, StreamId::new(4));

  // A partial HEADERS read on each: the frame header parses, the body is awaited;
  // neither call panics and neither disturbs the other's tracked slot.
  let mut scratch = [0u8; 1024];
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(0), &[0x01, 0x03], &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(4), &[0x01, 0x03], &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  // No frame completed and no connection-scoped event fired (a partial leading
  // section yields nothing; general streams never push `Event::Established`).
  assert!(conn.poll_event().is_none());
}

/// An at-capacity request stream is reset with `H3_REQUEST_REJECTED` and the
/// connection survives. A 1-slot stream store is filled by the first request stream, so a
/// SECOND `provide_stream(Request, ..)` overflows the store (`insert` fails). That
/// overflow stream's `StreamEntry` is never inserted, so the reset cannot go through
/// `reset_stream` (its `streams.remove` would no-op); the connection emits a `RESET_STREAM`
/// transmit DIRECTLY via `enqueue_stream_reset` so the peer learns the request was
/// rejected.
///
/// The bare tier is the natural home: its store is a caller-provided fixed-capacity slice
/// (here length 1), whereas the heap tiers' `SlabStore` is unbounded and cannot overflow.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_capacity_overflow_resets_with_request_rejected() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  // A ONE-slot stream store: the first request stream fills it, the next overflows.
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut conn = BorrowedConnection::<Server>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  conn.start().expect("start failed");
  // Drain the setup transmits so the next `poll_transmit` returns only the reset.
  while conn.poll_transmit().is_some() {}
  // First request stream (id 0): takes the single store slot (and the seeded buffer).
  conn.provide_stream(StreamRole::Request, StreamId::new(0));
  // Second request stream (id 4): the store is full, so the insert overflows. The
  // overflow stream must be reset with H3_REQUEST_REJECTED (a RESET_STREAM transmit).
  let overflow = StreamId::new(4);
  conn.provide_stream(StreamRole::Request, overflow);
  // The reset IS emitted (not silently dropped): a RESET_STREAM(RequestRejected) for the
  // overflow id, carrying no bytes. Copy the transmit's facts out so its borrow of `conn`
  // ends before the `poll_event` read below.
  let (kind, empty, no_fin) = {
    let t = conn
      .poll_transmit()
      .expect("the overflow stream is reset with a RESET_STREAM transmit");
    (t.kind(), t.bytes().is_empty(), !t.fin())
  };
  assert!(
    matches!(kind, StreamKind::ResetStream { id, code }
      if id == overflow && code == H3Error::RequestRejected.code()),
    "the overflow stream is reset with H3_REQUEST_REJECTED",
  );
  assert!(empty, "a RESET_STREAM carries no bytes");
  assert!(no_fin, "a RESET_STREAM is not a FIN");
  // The connection survives: overflow is NOT connection-fatal, so no terminal `ConnError`
  // is queued (a failed connection would surface one here) and the reset emits no
  // connection-scoped event (it is stream-scoped). `poll_event` draining empty proves
  // both — `is_failed` is a test-only accessor unavailable on the bare tier.
  assert!(
    conn.poll_event().is_none(),
    "overflow is not connection-fatal: no ConnError, no event"
  );
}

/// A CLIENT `open_request` at stream-store capacity returns `Err` and enqueues NO request
/// HEADERS for the over-capacity id (it does not both reset and write on an untracked id).
/// The connection survives, and the over-capacity stream is reset with
/// `H3_REQUEST_REJECTED`.
///
/// Bare tier: a 1-slot store, so the first `open_request` fills it (taking the seeded
/// HEADERS buffer) and the second overflows.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_open_request_at_capacity_errs_without_headers() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  // A ONE-slot stream store: the first request stream fills it, the next overflows.
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut conn = BorrowedConnection::<Client, General>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  conn.start().expect("start failed");
  // Feed the peer's control SETTINGS so `open_request` is past its readiness gate.
  let mut scratch = [0u8; 512];
  let ctrl_bytes: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(3), ctrl_bytes, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  // Drain the setup transmits so the only later transmit is the overflow reset.
  while conn.poll_transmit().is_some() {}

  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  // First `open_request` takes the single store slot (and the seeded buffer) and succeeds.
  let id0 = StreamId::new(0);
  conn
    .open_request(id0, get)
    .expect("first open_request fits");
  // Its request HEADERS are enqueued on id0. Copy the facts out so the borrow ends.
  let (first_kind, first_nonempty) = {
    let first = conn
      .poll_transmit()
      .expect("first request HEADERS enqueued");
    (first.kind(), !first.bytes().is_empty())
  };
  assert!(matches!(first_kind, StreamKind::Existing(eid) if eid == id0));
  assert!(first_nonempty, "the request HEADERS carry bytes");

  // Second `open_request` overflows the 1-slot store: it must return Err and enqueue NO
  // HEADERS for the over-capacity id. RFC 9114 §4.1.1 reserves H3_REQUEST_REJECTED for
  // servers; a client cancelling its own overflow stream uses H3_REQUEST_CANCELLED.
  let overflow = StreamId::new(4);
  let err = conn
    .open_request(overflow, get)
    .expect_err("at-capacity open_request must error");
  assert!(
    matches!(err, h3_proto::Error::Protocol(H3Error::RequestCancelled)),
    "the over-capacity client open is RequestCancelled, got {err:?}"
  );
  // The ONLY transmit for the over-capacity id is its RESET_STREAM(RequestCancelled) —
  // never request HEADERS (no `Existing(overflow)`). Copy each transmit's facts out so
  // the borrow ends before the next poll.
  let mut saw_reset = false;
  loop {
    let next = {
      match conn.poll_transmit() {
        None => break,
        Some(t) => (t.kind(), t.bytes().is_empty()),
      }
    };
    let (kind, empty) = next;
    match kind {
      StreamKind::ResetStream { id, code } => {
        assert_eq!(id, overflow, "the reset targets the over-capacity id");
        assert_eq!(
          code,
          H3Error::RequestCancelled.code(),
          "H3_REQUEST_CANCELLED"
        );
        assert!(empty, "a RESET_STREAM carries no bytes");
        saw_reset = true;
      }
      StreamKind::Existing(eid) => {
        assert_ne!(eid, overflow, "NO request HEADERS for the over-capacity id");
      }
      _ => {}
    }
  }
  assert!(
    saw_reset,
    "the over-capacity client stream is reset with H3_REQUEST_CANCELLED"
  );
  // The connection survives: overflow is not connection-fatal, so no terminal ConnError.
  assert!(
    conn.poll_event().is_none(),
    "an at-capacity open is not connection-fatal: no ConnError"
  );
  // The rejected id is not tracked, so a send on it reads as closed (no lingering entry).
  assert!(
    matches!(
      conn.send_data_on(overflow, &b"x"[..]),
      Err(h3_proto::Error::Closed)
    ),
    "the rejected stream is untracked: a body on it is rejected (no body-before-HEADERS)"
  );
}

/// A MALFORMED `open_request` (rejected at the encode/validate step) does NOT consume the
/// construction-time recv-buffer seed, so a subsequent VALID `open_request` still gets the
/// seeded HEADERS buffer and can decode a full response section.
///
/// The bare tier is the only place this is observable: only the single SEEDED stream owns a
/// real HEADERS buffer (additional streams get `ReqBufAlloc::fresh()` == `&mut []`, which
/// graceful-`FrameError`s on a full section). `open_request` encodes+validates into the
/// preflighted tx slot BEFORE registering the stream, so a rejected open leaves the seed
/// intact for the next request.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_malformed_open_request_preserves_seed_for_next_open() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  // A single store slot: the seeded HEADERS buffer backs whichever stream registers first.
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut conn = BorrowedConnection::<Client, General>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  conn.start().expect("start failed");
  // Feed the peer's control SETTINGS so `open_request` is past its readiness gate.
  let mut scratch = [0u8; 512];
  let ctrl_bytes: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(3), ctrl_bytes, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  while conn.poll_transmit().is_some() {}

  let id = StreamId::new(0);
  // A MALFORMED request: a forbidden connection-specific field (`connection`) fails the
  // single-pass `validate(MessageKind::Request)` with `MessageError` — the encode/validate
  // rejection path that must NOT consume the seed.
  let malformed: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
    ("connection", "keep-alive"),
  ];
  let err = conn
    .open_request(id, malformed)
    .expect_err("a malformed open_request must be rejected");
  assert!(
    matches!(err, h3_proto::Error::Protocol(H3Error::MessageError)),
    "the malformed request is MessageError, got {err:?}"
  );
  // The rejection enqueued nothing and registered no entry (the id is free to reuse).
  assert!(
    conn.poll_transmit().is_none(),
    "a rejected open_request enqueues no HEADERS"
  );
  // A malformed open_request is a caller refusal, not connection-fatal: no terminal ConnError.
  assert!(
    !matches!(conn.poll_event(), Some(h3_proto::Event::ConnError(_))),
    "a malformed open_request is a caller refusal, not connection-fatal"
  );

  // A VALID request on the SAME id succeeds — and, crucially, takes the SEEDED buffer
  // (the malformed open did not consume it).
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  conn
    .open_request(id, get)
    .expect("a valid open_request after a rejected one must succeed");
  // Drain its request HEADERS.
  while conn.poll_transmit().is_some() {}

  // The PROOF the seed survived: feed a full response HEADERS section (`:status: 200`,
  // QPACK static index 25) and require it to DECODE into a final `Frame::Response`. Without
  // the seeded buffer the stream would hold `&mut []` and this section would
  // graceful-`FrameError`.
  let response: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];
  let mut decoded_final_response = false;
  let mut decode_err = None;
  {
    match conn.handle_stream(id, response, &mut scratch) {
      Ok(mut frames) => loop {
        match frames.next() {
          Ok(Some(h3_proto::Frame::Response { interim: false, .. })) => {
            decoded_final_response = true;
          }
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(e) => {
            decode_err = Some(h3_proto::Error::from(e));
            break;
          }
        }
      },
      Err(e) => decode_err = Some(e),
    }
  }
  assert!(
    decode_err.is_none(),
    "the response HEADERS must decode (seed survived); got error {decode_err:?}"
  );
  assert!(
    decoded_final_response,
    "the seeded buffer decoded the final response — the malformed open did not consume the seed"
  );
  // The exchange left the connection live: no terminal ConnError.
  assert!(
    !matches!(conn.poll_event(), Some(h3_proto::Event::ConnError(_))),
    "the exchange left the connection live"
  );
}

/// A capacity-rejection reset is NOT lost under transmit backpressure. With the transmit
/// ring FULL at the moment a request stream overflows the store, the
/// `RESET_STREAM(RequestRejected)` cannot be enqueued directly; instead it is recorded in
/// the bounded pending-reset retry queue and materializes on a later `poll_transmit` once
/// the ring drains.
///
/// The ring is sized for EXACTLY the three setup transmits, so it is full right after
/// `start()`; the overflow reset must survive in the retry queue until the ring drains.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_capacity_reset_survives_full_tx_ring() {
  use h3_proto::connection::TX_SLOT_CAP;
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  // Exactly three transmit slots: full immediately after the three setup transmits.
  let mut tx_bytes = [0u8; TX_SLOT_CAP * 3];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut conn = BorrowedConnection::<Server>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  conn.start().expect("start failed");
  // The ring now holds the three setup transmits and is FULL — do NOT drain it.
  // First request stream fills the 1-slot store.
  conn.provide_stream(StreamRole::Request, StreamId::new(0));
  // Second request stream overflows the store. Its RESET_STREAM(RequestRejected) cannot be
  // enqueued (ring full), so it is recorded in the retry queue rather than dropped.
  let overflow = StreamId::new(4);
  conn.provide_stream(StreamRole::Request, overflow);

  // Drain every transmit, collecting whether the deferred reset materializes. The first
  // polls yield the setup transmits; as the ring drains, the queued reset is re-enqueued at
  // the head of `poll_transmit` and surfaces — it is NOT lost.
  let mut saw_reset = false;
  let mut total = 0usize;
  loop {
    let captured = match conn.poll_transmit() {
      None => break,
      Some(t) => (t.kind(), t.bytes().is_empty()),
    };
    total = total.saturating_add(1);
    if let (StreamKind::ResetStream { id, code }, empty) = captured {
      assert_eq!(
        id, overflow,
        "the deferred reset targets the over-capacity id"
      );
      assert_eq!(code, H3Error::RequestRejected.code(), "H3_REQUEST_REJECTED");
      assert!(empty, "a RESET_STREAM carries no bytes");
      saw_reset = true;
    }
    // Guard against a non-terminating loop if the retry logic regressed.
    assert!(total < 16, "transmit drain should terminate");
  }
  assert!(
    saw_reset,
    "the backpressured RequestRejected reset materializes once the ring drains (not lost)"
  );
  // The connection survives: a capacity rejection under backpressure is not fatal.
  assert!(
    conn.poll_event().is_none(),
    "a backpressured capacity rejection is not connection-fatal"
  );
}

/// Resetting a stream PURGES its already-queued `Existing(id)` DATA/FIN from the transmit
/// ring, so the `RESET_STREAM` supersedes — does not queue behind — the stale bytes. On the
/// bare tier the DATA payload lives entirely in the byte ring (no refcounted body), so the
/// tombstone-and-skip purge is what drops it: after the reset, `poll_transmit` yields the
/// abort with NO `Existing(id)` transmit preceding it, and nothing after.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_reset_purges_queued_same_stream_data() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut conn = BorrowedConnection::<Client, General>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  conn.start().expect("start failed");
  // Feed the peer's control SETTINGS so `open_request` is past its readiness gate.
  let mut scratch = [0u8; 512];
  let ctrl_bytes: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(3), ctrl_bytes, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  conn.open_request(id, get).expect("open_request fits");
  // Drain the setup transmits AND the request HEADERS, so the ring holds only the DATA we
  // queue next (isolating the purge assertion).
  while conn.poll_transmit().is_some() {}
  // Queue request-body DATA on `id` (a client may send body before any response). On bare
  // these bytes live in the ring.
  for _ in 0..3 {
    conn
      .send_data_on(id, &b"stale-body"[..])
      .expect("queue request body");
  }
  // Condemn the stream: purge its queued DATA and enqueue the RESET_STREAM.
  conn.reset_stream(id, H3Error::RequestRejected.code());
  // The FIRST (and only) transmit is the RESET_STREAM — NO `Existing(id)` DATA precedes it.
  let first = {
    let t = conn.poll_transmit().expect("a transmit after reset");
    (t.kind(), t.bytes().is_empty())
  };
  assert!(
    matches!(first.0, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::RequestRejected.code()),
    "the reset supersedes the queued DATA (first transmit), got {:?}",
    first.0
  );
  assert!(first.1, "a RESET_STREAM carries no bytes");
  assert_eq!(
    conn.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id,
      code: H3Error::RequestRejected.code()
    }),
    "reset_stream stops the peer's open sending half too (RFC 9114 §4.1.1)"
  );
  assert!(
    conn.poll_transmit().is_none(),
    "the purged same-stream DATA is gone (only the stream abort remained)"
  );
}

/// GOAWAY both ways with no heap. A server's GOAWAY goes out on its control stream
/// carrying the stream ID above its tunnel, and a request stream arriving at that ID
/// is rejected in both directions; a client that receives a GOAWAY raises
/// `Event::GoAway` and opens no request.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_goaway_both_ways() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY; 2];
  let mut server = BorrowedConnection::<Server>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  server.start().expect("start failed");
  while server.poll_transmit().is_some() {}
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  server.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(
    server.goaway(),
    Ok(Some(4)),
    "the stream ID above the tunnel's"
  );
  server.provide_stream(StreamRole::Request, StreamId::new(4));
  // The rejection goes out first — RESET_STREAM, then STOP_SENDING — then the GOAWAY
  // on the control stream.
  let reset = server.poll_transmit().expect("the rejection").kind();
  assert!(
    matches!(reset, StreamKind::ResetStream { id, code }
      if id == StreamId::new(4) && code == H3Error::RequestRejected.code()),
    "a request at the GOAWAY's ID is rejected, got {reset:?}"
  );
  let stop = server.poll_transmit().expect("the stop").kind();
  assert!(
    matches!(stop, StreamKind::StopSending { id, code }
      if id == StreamId::new(4) && code == H3Error::RequestRejected.code()),
    "and told to stop sending, got {stop:?}"
  );
  let goaway_on_control = {
    let t = server.poll_transmit().expect("the GOAWAY");
    t.kind() == StreamKind::Existing(StreamId::new(3)) && t.bytes() == [0x07, 0x01, 0x04]
  };
  assert!(goaway_on_control, "GOAWAY(4) on the control stream");
  assert!(server.poll_event().is_none(), "no failure, no event");

  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut client = BorrowedConnection::<Client>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  client.start().expect("start failed");
  while client.poll_transmit().is_some() {}
  // The server's control stream: its type byte, an empty SETTINGS, then GOAWAY(4).
  let mut scratch = [0u8; 64];
  let control: &[u8] = &[0x00, 0x04, 0x00, 0x07, 0x01, 0x04];
  if let Ok(mut frames) = client.handle_stream(StreamId::new(3), control, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  assert_eq!(client.peer_goaway(), Some(4));
  assert_eq!(client.poll_event(), Some(Event::GoAway(4)));
  assert_eq!(client.open_with(REQUEST_HEADERS), Err(Error::GoingAway));
}

/// Rejections after a GOAWAY keep no per-stream state, so on the bare tier no fixed table
/// can fill however many come. Each rejected stream's FIN arrives before its abort is
/// polled, six times over — more than `RESET_CAP` — and the connection never fails.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_goaway_rejections_never_fail_the_connection() {
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut server = BorrowedConnection::<Server>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  server.start().expect("start failed");
  while server.poll_transmit().is_some() {}
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  server.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(server.goaway(), Ok(Some(4)));
  while server.poll_transmit().is_some() {}
  for n in 1..=6u64 {
    let id = StreamId::new(4 * n);
    server.provide_stream(StreamRole::Request, id);
    let _ = server.handle_stream_fin(id);
    while server.poll_transmit().is_some() {}
  }
  assert!(
    server.poll_event().is_none(),
    "six rejections closed before their abort is polled: no ConnError"
  );
}

/// GOAWAY scheduling and cleanup on the bare (`no_std`, no-alloc) tier:
/// 1. zero-progress polled `OpenRequest` is withdrawn on peer GOAWAY;
/// 2. flow-controlled response DATA does not delay GOAWAY;
/// 3. `consume_transmit(0)` on an empty rejection signal does not duplicate
///    implicitly-acknowledged DATA;
/// 4. peer `RESET_STREAM` clears pending `StopSending` while retaining unpolled
///    `ResetStream`;
/// 5. continuous best-effort rejections do not starve accepted response DATA.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_goaway_scheduling_and_cleanup() {
  // ── 1) Bare client: zero-progress polled OpenRequest withdrawn on GOAWAY ────
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    client.open_with(REQUEST_HEADERS).expect("open_with");
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::OpenRequest)
    );
    client.consume_transmit(0);
    let goaway: &[u8] = &[0x07, 0x01, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), goaway, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    assert!(
      client.poll_transmit().is_none(),
      "zero-progress unallocated OpenRequest withdrawn on bare tier"
    );
    assert_eq!(client.open_with(REQUEST_HEADERS), Err(Error::GoingAway));
  }

  // Build a valid GET request HEADERS frame with a stack-only client.
  let mut req_wire = [0u8; 256];
  let req_len = {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut c = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    c.start().expect("start");
    while c.poll_transmit().is_some() {}
    let mut scratch = [0u8; 256];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = c.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    c.open_request(StreamId::new(0), get).expect("open_request");
    let t = c.poll_transmit().expect("request HEADERS");
    let n = t.bytes().len();
    req_wire[..n].copy_from_slice(t.bytes());
    n
  };

  // ── 2–5) Bare server: GOAWAY scheduling, consume isolation, stop cleanup ────
  let mut request_headers = [0u8; HDR_CAP];
  let mut control_payload = [0u8; CTRL_CAP];
  let mut tx_bytes = [0u8; TX_BYTES_CAP];
  let mut event_slots = [None; EVENT_QUEUE_CAP];
  let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut server = BorrowedConnection::<Server, General>::with_buffers(
    &mut request_headers[..],
    &mut control_payload[..],
    &mut tx_bytes[..],
    &mut event_slots[..],
    &mut uni_slots[..],
    &mut stream_slots[..],
  );
  server.start().expect("start failed");
  while server.poll_transmit().is_some() {}
  let control = StreamId::new(3);
  let accepted = StreamId::new(0);
  server.provide_stream(StreamRole::ControlOut, control);
  let mut scratch = [0u8; 512];
  let settings: &[u8] = &[0x00, 0x04, 0x00];
  if let Ok(mut frames) = server.handle_stream(StreamId::new(2), settings, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  server.provide_stream(StreamRole::Request, accepted);
  if let Ok(mut frames) = server.handle_stream(accepted, &req_wire[..req_len], &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let response: &[(&str, &str)] = &[(":status", "200")];
  server
    .send_response(accepted, response, true)
    .expect("send_response");
  while server.poll_transmit().is_some() {}

  // Flow-controlled DATA does not delay GOAWAY.
  server
    .send_data_on(accepted, &b"blocked"[..])
    .expect("queue DATA");
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(accepted))
  );
  server.consume_transmit(0);
  assert_eq!(server.goaway(), Ok(Some(4)));
  let goaway_ok = {
    let t = server
      .poll_transmit()
      .expect("GOAWAY preempts flow-controlled DATA");
    t.kind() == StreamKind::Existing(control) && t.bytes() == [0x07, 0x01, 0x04]
  };
  assert!(goaway_ok);
  // Blocked DATA resumes next and is implicitly acknowledged.
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(accepted))
  );

  // Rejection + consume_transmit(0) does not duplicate DATA.
  let rejected = H3Error::RequestRejected.code();
  let r1 = StreamId::new(4);
  server.provide_stream(StreamRole::Request, r1);
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r1,
      code: rejected
    })
  );
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: r1,
      code: rejected
    })
  );
  server.consume_transmit(0);
  assert!(
    server.poll_transmit().is_none(),
    "DATA was reclaimed before rejection signals"
  );

  // Peer reset clears pending StopSending while keeping ResetStream.
  let r2 = StreamId::new(8);
  server.provide_stream(StreamRole::Request, r2);
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r2,
      code: rejected
    })
  );
  server.handle_stream_reset(r2, 0x010c);
  assert!(server.poll_transmit().is_none());

  let r3 = StreamId::new(12);
  server.provide_stream(StreamRole::Request, r3);
  server.handle_stream_reset(r3, 0x010c);
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r3,
      code: rejected
    })
  );
  assert!(server.poll_transmit().is_none());

  // Ongoing rejections yield a turn to accepted DATA.
  server
    .send_data_on(accepted, &b"progress"[..])
    .expect("queue accepted DATA");
  server.provide_stream(StreamRole::Request, StreamId::new(16));
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: StreamId::new(16),
      code: rejected
    })
  );
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: StreamId::new(16),
      code: rejected
    })
  );
  server.provide_stream(StreamRole::Request, StreamId::new(20));
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(accepted)),
    "accepted DATA gets a turn after the bounded rejection burst"
  );

  // Bare client: cancelled partially written CONNECT emits no HEADERS after RESET_STREAM.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    client.open_with(REQUEST_HEADERS).expect("open_with");
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::OpenRequest)
    );
    let req_id = StreamId::new(0);
    client.provide_stream(StreamRole::Request, req_id);
    client.consume_transmit(1);
    let goaway: &[u8] = &[0x07, 0x01, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), goaway, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    client.reset_stream(req_id, 0x010c);
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: req_id,
        code: 0x010c
      })
    );
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: req_id,
        code: 0x010c
      })
    );
    assert!(
      client.poll_transmit().is_none(),
      "purged CONNECT HEADERS suffix must not follow the stream abort on bare tier"
    );
  }

  // Bare client: local goaway() withdraws queued unstarted OpenRequest.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let control = StreamId::new(2);
    client.provide_stream(StreamRole::ControlOut, control);
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    client.open_with(REQUEST_HEADERS).expect("open_with");
    assert_eq!(client.goaway(), Ok(Some(0)));
    let goaway_ok = {
      let t = client.poll_transmit().expect("GOAWAY emitted");
      t.kind() == StreamKind::Existing(control) && t.bytes() == [0x07, 0x01, 0x00]
    };
    assert!(goaway_ok);
    assert!(
      client.poll_transmit().is_none(),
      "unstarted OpenRequest withdrawn on local GOAWAY on bare tier"
    );
  }

  // Bare General client: misplaced GOAWAY on a request stream fails the connection on drop.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    let req = StreamId::new(0);
    client.open_request(req, get).expect("open_request");
    while client.poll_transmit().is_some() {}
    let goaway: &[u8] = &[0x07, 0x01, 0x00];
    {
      let _frames = client
        .handle_stream(req, goaway, &mut scratch)
        .expect("iterator built");
    }
    assert_eq!(
      client.poll_event(),
      Some(Event::ConnError(H3Error::FrameUnexpected))
    );
    assert!(client.poll_transmit().is_none());
    assert_eq!(
      client.open_request(StreamId::new(4), get),
      Err(Error::Closed)
    );
  }

  // Bare client with zero request slots: rejected CONNECT registration purges the
  // partially written HEADERS suffix and aborts both directions with H3_REQUEST_CANCELLED.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 0] = [];
    let mut client = BorrowedConnection::<Client>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    client.open_with(REQUEST_HEADERS).expect("open_with");
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::OpenRequest)
    );
    client.consume_transmit(1);
    let req_id = StreamId::new(0);
    client.provide_stream(StreamRole::Request, req_id);
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: req_id,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: req_id,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert!(
      client.poll_transmit().is_none(),
      "capacity-rejected CONNECT leaves no HEADERS suffix queued on bare tier"
    );

    // Sibling: peer FIN before polling suppresses StopSending while keeping ResetStream.
    let req_id2 = StreamId::new(4);
    client.provide_stream(StreamRole::Request, req_id2);
    let _ = client.handle_stream_fin(req_id2);
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: req_id2,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert!(client.poll_transmit().is_none());
  }

  // Bare client: partial SETTINGS write resumes on Existing(control) before GOAWAY.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    let settings_len = {
      let t = client.poll_transmit().expect("control SETTINGS");
      assert_eq!(t.kind(), StreamKind::OpenUni(StreamRole::ControlOut));
      t.len()
    };
    let control = StreamId::new(2);
    client.provide_stream(StreamRole::ControlOut, control);
    client.consume_transmit(1);
    assert_eq!(client.goaway(), Ok(Some(0)));
    {
      let t = client
        .poll_transmit()
        .expect("SETTINGS remainder on Existing(control)");
      assert_eq!(t.kind(), StreamKind::Existing(control));
      assert_eq!(t.len(), settings_len - 1);
    }
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::OpenUni(StreamRole::QpackEncOut))
    );
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::OpenUni(StreamRole::QpackDecOut))
    );
    let goaway_ok = {
      let t = client.poll_transmit().expect("GOAWAY follows SETTINGS");
      t.kind() == StreamKind::Existing(control) && t.bytes() == [0x07, 0x01, 0x00]
    };
    assert!(goaway_ok);
    assert!(client.poll_transmit().is_none());
  }

  // Bare General client: mid-frame FIN fails the connection with FrameError.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    let req = StreamId::new(0);
    client.open_request(req, get).expect("open_request");
    while client.poll_transmit().is_some() {}
    if let Ok(mut frames) = client.handle_stream(req, &[0x01, 0x05, 0x00], &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let _ = client.handle_stream_fin(req);
    assert_eq!(
      client.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
    assert!(client.poll_transmit().is_none());
    assert_eq!(
      client.open_request(StreamId::new(4), get),
      Err(Error::Closed)
    );
  }

  // Bare 2-slot General server: second stream gets an empty accumulator (`&mut []`);
  // receiving valid HEADERS on it resets ONLY that stream (H3_EXCESSIVE_LOAD) while
  // keeping the connection and the first stream alive. Repeating 6 times — more than
  // `RESET_CAP` — with peer FIN/RESET before polling the required reset never fails the
  // connection.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY, StreamSlot::EMPTY];
    let mut server = BorrowedConnection::<Server, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    server.start().expect("start failed");
    while server.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let s0 = StreamId::new(0);
    server.provide_stream(StreamRole::Request, s0);
    for i in 1..=6u64 {
      let sid = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, sid);
      // Stream `sid` has an empty borrowed accumulator; valid HEADERS stay stream-scoped.
      {
        let mut frames = server
          .handle_stream(sid, &req_wire[..req_len], &mut scratch)
          .expect("iterator built");
        assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
      }
      if i.is_multiple_of(2) {
        let _ = server.handle_stream_fin(sid);
      } else {
        server.handle_stream_reset(sid, 0x010c);
      }
      assert_eq!(
        server.poll_event(),
        None,
        "repeated peer-close-before-reset-poll must not fail the connection"
      );
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: sid,
          code: H3Error::ExcessiveLoad.code()
        })
      );
      assert!(server.poll_transmit().is_none());
    }
    // Sequential FIN-triggered `RequestIncomplete` resets never fail it either.
    for i in 7..=12u64 {
      let sid = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, sid);
      let _ = server.handle_stream_fin(sid);
      assert_eq!(server.poll_event(), None);
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: sid,
          code: H3Error::RequestIncomplete.code()
        })
      );
      assert!(server.poll_transmit().is_none());
    }
    // Stream 0 (which owns the seeded accumulator) still decodes its request cleanly,
    // and resetting it AFTER clean peer FIN emits only its `RESET_STREAM`.
    let mut saw_request = false;
    {
      let mut frames = server
        .handle_stream(s0, &req_wire[..req_len], &mut scratch)
        .expect("stream 0 still live");
      while let Ok(Some(frame)) = frames.next() {
        if matches!(frame, h3_proto::Frame::Request(_)) {
          saw_request = true;
        }
      }
    }
    assert!(saw_request, "sibling stream 0 unaffected");
    let _ = server.handle_stream_fin(s0);
    server.reset_stream(s0, H3Error::RequestCancelled.code());
    assert_eq!(server.poll_event(), None);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s0,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert!(server.poll_transmit().is_none());
  }

  // Bare 0-slot General client: every `open_request` is a capacity rejection
  // (`RequestCancelled`, both halves aborted). Drained between opens, the rejections never
  // fail the connection, however many come: they keep no per-stream state. Left
  // undrained, `RESET_CAP` required aborts fill the reset channel and the next one fails
  // the connection with `ConnError(H3Error::ExcessiveLoad)` (`open_request` then returns
  // `Error::Closed`): that bound frees only on the driver's own `poll_transmit`.
  for drain_between in [false, true] {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 0] = [];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    for i in 0..4u64 {
      let id = StreamId::new(i * 4);
      assert_eq!(
        client.open_request(id, get),
        Err(Error::Protocol(H3Error::RequestCancelled))
      );
      if drain_between {
        assert_eq!(
          client.poll_transmit().map(|t| t.kind()),
          Some(StreamKind::ResetStream {
            id,
            code: H3Error::RequestCancelled.code()
          })
        );
        assert_eq!(
          client.poll_transmit().map(|t| t.kind()),
          Some(StreamKind::StopSending {
            id,
            code: H3Error::RequestCancelled.code()
          })
        );
        assert!(client.poll_transmit().is_none());
      }
    }
    let fifth = StreamId::new(16);
    if drain_between {
      assert_eq!(
        client.open_request(fifth, get),
        Err(Error::Protocol(H3Error::RequestCancelled))
      );
      assert_eq!(
        client.poll_event(),
        None,
        "drained capacity rejections never fail the connection"
      );
      assert_eq!(
        client.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: fifth,
          code: H3Error::RequestCancelled.code()
        })
      );
      assert_eq!(
        client.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::StopSending {
          id: fifth,
          code: H3Error::RequestCancelled.code()
        })
      );
    } else {
      assert_eq!(client.open_request(fifth, get), Err(Error::Closed));
      assert_eq!(
        client.poll_event(),
        Some(Event::ConnError(H3Error::ExcessiveLoad))
      );
    }
    assert!(client.poll_transmit().is_none());
  }

  // Bare 2-slot General server with four reset-but-unclosed request ids: peer FIN/RESET
  // arriving before an unreconciled deferred reset is polled never fails the connection
  // — neither when the closing stream IS the deferred-reset stream nor when it is one of
  // the four reset ids.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY, StreamSlot::EMPTY];
    let mut server = BorrowedConnection::<Server, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    server.start().expect("start failed");
    while server.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    // Hold one live stream owning the seeded HEADERS buffer so subsequent streams in
    // the 2nd slot receive the empty borrowed slice and hit `H3_EXCESSIVE_LOAD` on
    // nonempty HEADERS (deferred carrier reset), while verifying removing unseeded
    // streams never clobbers `req_seed`.
    let s_live = StreamId::new(100);
    server.provide_stream(StreamRole::Request, s_live);
    // Reset four request ids (without ever closing them).
    for i in 0..4u64 {
      let tid = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, tid);
      server.reset_stream(tid, H3Error::RequestCancelled.code());
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: tid,
          code: H3Error::RequestCancelled.code()
        })
      );
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::StopSending {
          id: tid,
          code: H3Error::RequestCancelled.code()
        })
      );
      assert!(server.poll_transmit().is_none());
    }
    // Case A: closing stream IS the unreconciled deferred-reset stream (stream 16).
    let s16 = StreamId::new(16);
    server.provide_stream(StreamRole::Request, s16);
    {
      let mut frames = server
        .handle_stream(s16, &req_wire[..req_len], &mut scratch)
        .expect("iterator");
      assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
    }
    let _ = server.handle_stream_fin(s16);
    assert_eq!(server.poll_event(), None);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s16,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert!(server.poll_transmit().is_none());

    // Case B: closing stream IS one of the four reset ids (stream 0), while stream 20's
    // deferred reset is unreconciled.
    let s20 = StreamId::new(20);
    server.provide_stream(StreamRole::Request, s20);
    {
      let mut frames = server
        .handle_stream(s20, &req_wire[..req_len], &mut scratch)
        .expect("iterator");
      assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
    }
    server.handle_stream_reset(StreamId::new(0), 0x010c);
    assert_eq!(server.poll_event(), None);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s20,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: s20,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert!(server.poll_transmit().is_none());

    // Case C: `s24` is accepted and `late` (`104`) is rejected by GOAWAY, then `s24` hits
    // an unreconciled deferred reset. The peer close callbacks on `late` reconcile `s24`
    // on the way and fail nothing; `s24` drains with its original code ahead of `late`'s
    // best-effort `ResetStream`, whose `StopSending` the peer close dropped.
    let s24 = StreamId::new(24);
    server.provide_stream(StreamRole::Request, s24);
    assert_eq!(server.goaway(), Ok(Some(104)));
    let late = StreamId::new(104);
    server.provide_stream(StreamRole::Request, late);
    {
      let mut frames = server
        .handle_stream(s24, &req_wire[..req_len], &mut scratch)
        .expect("iterator");
      assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
    }
    server.handle_stream_reset(late, 0x010c);
    let _ = server.handle_stream_fin(late);
    assert_eq!(
      server.poll_event(),
      None,
      "peer close callbacks on a GOAWAY-rejected id must not fail the connection"
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s24,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: s24,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: late,
        code: H3Error::RequestRejected.code()
      })
    );
    assert!(server.poll_transmit().is_none());
    assert_eq!(server.poll_event(), None);
  }

  // Bare General server with four reset-but-unclosed request ids and an unreconciled
  // deferred reset for stream A: (1) an incomplete FIN before HEADERS on stream B,
  // (2) a clean FIN on an abandoned idle request stream B, and (3) an explicit
  // `reset_stream` after clean peer FIN on observed stream B each reconcile stream A on
  // the way without failing the connection, and both resets drain with their original
  // codes.
  for mode in [0u8, 1, 2] {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 3] =
      [StreamSlot::EMPTY, StreamSlot::EMPTY, StreamSlot::EMPTY];
    let mut server = BorrowedConnection::<Server, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    server.start().expect("start failed");
    while server.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    for i in 0..4u64 {
      let tid = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, tid);
      server.reset_stream(tid, H3Error::RequestCancelled.code());
      while server.poll_transmit().is_some() {}
    }
    let s_a = StreamId::new(16);
    let s_b = StreamId::new(20);
    let expected_b_code = match mode {
      0 => {
        // Incomplete FIN before HEADERS on `s_b`: hold `req_seed` on `s_live` so `s_a`
        // gets the empty slice and hits deferred `ExcessiveLoad`.
        server.provide_stream(StreamRole::Request, StreamId::new(100));
        server.provide_stream(StreamRole::Request, s_a);
        server.provide_stream(StreamRole::Request, s_b);
        {
          let mut frames = server
            .handle_stream(s_a, &req_wire[..req_len], &mut scratch)
            .expect("iterator");
          assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
        }
        let _ = server.handle_stream_fin(s_b);
        H3Error::RequestIncomplete.code()
      }
      1 => {
        // Clean FIN on abandoned idle server request `s_b` (`s_b` owns `req_seed`).
        server.provide_stream(StreamRole::Request, s_b);
        server.provide_stream(StreamRole::Request, s_a);
        {
          let _frames = server
            .handle_stream(s_b, &req_wire[..req_len], &mut scratch)
            .expect("abandoned iterator");
        }
        {
          let mut frames = server
            .handle_stream(s_a, &req_wire[..req_len], &mut scratch)
            .expect("iterator");
          assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
        }
        let _ = server.handle_stream_fin(s_b);
        H3Error::RequestRejected.code()
      }
      _ => {
        // Explicit `reset_stream` after clean peer FIN on observed `s_b`.
        server.provide_stream(StreamRole::Request, s_b);
        server.provide_stream(StreamRole::Request, s_a);
        {
          let mut frames = server
            .handle_stream(s_b, &req_wire[..req_len], &mut scratch)
            .expect("observed iterator");
          while let Ok(Some(_)) = frames.next() {}
        }
        let _ = server.handle_stream_fin(s_b);
        {
          let mut frames = server
            .handle_stream(s_a, &req_wire[..req_len], &mut scratch)
            .expect("iterator");
          assert_eq!(frames.next().err(), Some(H3Error::ExcessiveLoad));
        }
        server.reset_stream(s_b, H3Error::RequestCancelled.code());
        H3Error::RequestCancelled.code()
      }
    };
    assert_eq!(
      server.poll_event(),
      None,
      "peer-closed reset must not fail the connection (mode={mode})"
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s_a,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: s_a,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s_b,
        code: expected_b_code
      })
    );
    assert!(server.poll_transmit().is_none());
    assert_eq!(server.poll_event(), None);
  }

  // Bare 1-slot General client: dropping `Frames` on a valid bodyless 200 response
  // after `finish` + clean peer FIN retires the slot so the next `open_request` succeeds.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    let s0 = StreamId::new(0);
    client.open_request(s0, get).expect("open s0");
    client.finish(s0).expect("finish s0");
    while client.poll_transmit().is_some() {}
    // HEADERS frame (type 0x01, len 3): QPACK prefix 0x00 0x00 + `:status: 200` (0xd9).
    let resp_200: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];
    {
      let _frames = client
        .handle_stream(s0, resp_200, &mut scratch)
        .expect("iterator");
    }
    let _ = client.handle_stream_fin(s0);
    assert_eq!(client.poll_event(), None);
    assert!(client.poll_transmit().is_none());
    // The 1-slot store retired `s0` AND recycled `req_seed`, so opening `s4` and
    // decoding its response HEADERS succeeds cleanly on the bare tier.
    let s4 = StreamId::new(4);
    assert_eq!(client.open_request(s4, get), Ok(()));
    let mut saw_resp = false;
    {
      let mut frames = client
        .handle_stream(s4, resp_200, &mut scratch)
        .expect("iterator");
      while let Ok(Some(frame)) = frames.next() {
        if matches!(frame, h3_proto::Frame::Response { interim: false, .. }) {
          saw_resp = true;
        }
      }
    }
    assert!(
      saw_resp,
      "recycled req_seed decodes sequential bare response"
    );
  }

  // Bare 1-slot General server: abandoned unobserved request releases its slot and
  // recycles `req_seed` on clean peer FIN (emitting only `ResetStream(RequestRejected)`),
  // subsequent sequential requests decode cleanly (including after peer reset), AND
  // valid split QPACK `Stream Cancellation` on the peer decoder stream survives GOAWAY.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut server = BorrowedConnection::<Server, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    server.start().expect("start failed");
    while server.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let s0 = StreamId::new(0);
    server.provide_stream(StreamRole::Request, s0);
    {
      let _frames = server
        .handle_stream(s0, &req_wire[..req_len], &mut scratch)
        .expect("iterator");
    }
    let _ = server.handle_stream_fin(s0);
    assert_eq!(server.poll_event(), None);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s0,
        code: H3Error::RequestRejected.code()
      })
    );
    assert!(server.poll_transmit().is_none());
    // Slot AND `req_seed` were recovered: stream 4 decodes a valid request cleanly.
    let s4 = StreamId::new(4);
    server.provide_stream(StreamRole::Request, s4);
    assert!(server.poll_transmit().is_none());
    let mut saw_req4 = false;
    {
      let mut frames = server
        .handle_stream(s4, &req_wire[..req_len], &mut scratch)
        .expect("stream 4 iterator");
      while let Ok(Some(frame)) = frames.next() {
        if matches!(frame, h3_proto::Frame::Request(_)) {
          saw_req4 = true;
        }
      }
    }
    assert!(
      saw_req4,
      "bare server must decode next request after abandoned retire"
    );
    // Peer reset recycles `req_seed` and parks `RESET_STREAM(H3_REQUEST_CANCELLED)`;
    // once that cancellation drains, the single bare slot is free for stream 8.
    server.handle_stream_reset(s4, 0x010c);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s4,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert!(server.poll_transmit().is_none());
    let s8 = StreamId::new(8);
    server.provide_stream(StreamRole::Request, s8);
    let mut saw_req8 = false;
    {
      let mut frames = server
        .handle_stream(s8, &req_wire[..req_len], &mut scratch)
        .expect("stream 8 iterator");
      while let Ok(Some(frame)) = frames.next() {
        if matches!(frame, h3_proto::Frame::Request(_)) {
          saw_req8 = true;
        }
      }
    }
    assert!(
      saw_req8,
      "bare server must decode next request after peer reset"
    );
    // Split QPACK Stream Cancellation (`0x03`, `0x7f` then `0x01`) stays healthy.
    {
      let mut frames = server
        .handle_stream(StreamId::new(10), &[0x03, 0x7f], &mut scratch)
        .expect("qpack dec stream");
      assert!(frames.next().expect("no frames").is_none());
    }
    {
      let mut frames = server
        .handle_stream(StreamId::new(10), &[0x01], &mut scratch)
        .expect("qpack dec continuation");
      assert!(frames.next().expect("no frames").is_none());
    }
    assert_eq!(server.poll_event(), None);
  }

  // Bare 2-slot General client: server `RESET_STREAM(H3_REQUEST_REJECTED)` on an
  // unfinished upload purges queued upload DATA, emits `RESET_STREAM(RequestCancelled)`
  // without blocking the sibling stream.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY, StreamSlot::EMPTY];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    let s0 = StreamId::new(0);
    let s4 = StreamId::new(4);
    client.open_request(s0, get).expect("open s0");
    client.open_request(s4, get).expect("open s4");
    while client.poll_transmit().is_some() {}
    client
      .send_data_on(s4, &b"rejected-body"[..])
      .expect("queue s4 body");
    client
      .send_data_on(s0, &b"sibling-body"[..])
      .expect("queue s0 body");
    client.handle_stream_reset(s4, H3Error::RequestRejected.code());
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s4,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert_eq!(
      client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::Existing(s0))
    );
    assert!(client.poll_transmit().is_none());
  }

  // Bare 6-slot General client: 4 unseeded streams fill `PendingResets`, then the 5th
  // peer reset hits `s0` (which owns `req_seed`) and parks `s0` in `CancelPending`.
  // `req_seed` must return immediately so a new request `s20` opened BEFORE draining
  // `poll_transmit` receives the supplied HEADERS buffer and decodes 200 OK cleanly,
  // while `poll_transmit` drains all 5 `RESET_STREAM(RequestCancelled)` aborts + `s20`.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 6] = [
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
    ];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    let ids = [
      StreamId::new(0),
      StreamId::new(4),
      StreamId::new(8),
      StreamId::new(12),
      StreamId::new(16),
    ];
    for id in ids {
      client.open_request(id, get).expect("open");
      while client.poll_transmit().is_some() {}
    }
    // Reset the 4 unseeded streams first, then `s0` (holds `req_seed`).
    for id in [ids[1], ids[2], ids[3], ids[4], ids[0]] {
      client.handle_stream_reset(id, H3Error::RequestRejected.code());
    }
    // Duplicate reset / FIN / send on `CancelPending` `s0` must stay closed/inert.
    client.handle_stream_reset(ids[0], H3Error::RequestRejected.code());
    let _ = client.handle_stream_fin(ids[0]);
    assert_eq!(
      client.send_data_on(ids[0], &b"late"[..]),
      Err(Error::Closed)
    );
    assert_eq!(client.finish(ids[0]), Err(Error::Closed));
    // Open `s20` BEFORE draining `poll_transmit`: it must acquire the recycled `req_seed`.
    let s20 = StreamId::new(20);
    client.open_request(s20, get).expect("open s20");
    // Feed a 200 OK HEADERS frame (type 1, length 3, RIC 0, delta base 0, static index 25).
    let ok_headers: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];
    {
      let mut frames = client
        .handle_stream(s20, ok_headers, &mut scratch)
        .expect("s20 frames");
      assert!(
        matches!(
          frames.next(),
          Ok(Some(h3_proto::Frame::Response { interim: false, .. }))
        ),
        "s20 must decode response HEADERS using recycled req_seed"
      );
      assert!(matches!(frames.next(), Ok(None)));
    }
    let mut reset_mask = 0u8;
    let mut s20_headers_seen = false;
    while let Some(t) = client.poll_transmit() {
      match t.kind() {
        StreamKind::ResetStream { id, code } => {
          assert_eq!(code, H3Error::RequestCancelled.code());
          let bit = match id.get() {
            0 => 1 << 0,
            4 => 1 << 1,
            8 => 1 << 2,
            12 => 1 << 3,
            16 => 1 << 4,
            other => panic!("unexpected reset stream {other}"),
          };
          assert_eq!(reset_mask & bit, 0, "duplicate reset for {}", id.get());
          reset_mask |= bit;
        }
        StreamKind::Existing(id) if id == s20 => s20_headers_seen = true,
        other => panic!("unexpected transmit: {other:?}"),
      }
    }
    assert_eq!(reset_mask, 0b1_1111, "all 5 resets must emit");
    assert!(s20_headers_seen, "s20 HEADERS must transmit");
    assert_eq!(client.poll_event(), None);
  }

  // Bare 6-slot General client: both callback orders for 4 peer cancellations + 1
  // application `reset_stream` survive without failing closed, and steady new peer
  // cancellations drain in strict FIFO order without starving older entries.
  for peer_first in [true, false] {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 6] = [
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
      StreamSlot::EMPTY,
    ];
    let mut client = BorrowedConnection::<Client, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    client.start().expect("start failed");
    while client.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "example.com"),
    ];
    let app_id = StreamId::new(0);
    let peer_ids = [
      StreamId::new(4),
      StreamId::new(8),
      StreamId::new(12),
      StreamId::new(16),
    ];
    let late_id = StreamId::new(20);
    for id in [
      app_id,
      peer_ids[0],
      peer_ids[1],
      peer_ids[2],
      peer_ids[3],
      late_id,
    ] {
      client.open_request(id, get).expect("open");
      while client.poll_transmit().is_some() {}
    }
    if peer_first {
      for id in peer_ids {
        client.handle_stream_reset(id, H3Error::RequestRejected.code());
      }
      client.reset_stream(app_id, H3Error::ExcessiveLoad.code());
    } else {
      client.reset_stream(app_id, H3Error::ExcessiveLoad.code());
      for id in peer_ids {
        client.handle_stream_reset(id, H3Error::RequestRejected.code());
      }
    }
    assert_eq!(client.poll_event(), None, "no ConnError on either order");
    // Poll once, then arrive `late_id` peer cancellation — older peer_ids must still
    // drain strictly ahead of `late_id` in FIFO order.
    let mut peer_order = [StreamId::new(0); 5];
    let mut peer_n = 0usize;
    let mut app_reset_seen = false;
    let mut app_stop_seen = false;
    let mut late_injected = false;
    while let Some(t) = client.poll_transmit() {
      match t.kind() {
        StreamKind::ResetStream { id, code } if id == app_id => {
          assert_eq!(code, H3Error::ExcessiveLoad.code());
          app_reset_seen = true;
        }
        StreamKind::StopSending { id, code } if id == app_id => {
          assert_eq!(code, H3Error::ExcessiveLoad.code());
          app_stop_seen = true;
        }
        StreamKind::ResetStream { id, code } => {
          assert_eq!(code, H3Error::RequestCancelled.code());
          peer_order[peer_n] = id;
          peer_n += 1;
        }
        other => panic!("unexpected transmit: {other:?}"),
      }
      if !late_injected {
        late_injected = true;
        client.handle_stream_reset(late_id, H3Error::RequestRejected.code());
      }
    }
    assert!(app_reset_seen && app_stop_seen);
    assert_eq!(peer_n, 5);
    assert_eq!(
      peer_order,
      [peer_ids[0], peer_ids[1], peer_ids[2], peer_ids[3], late_id]
    );
    assert_eq!(client.poll_event(), None);
  }

  // Bare 1-slot General server: 8 sequential explicit `reset_stream` cancellations, 8
  // deferred carrier-error resets, and 8 capacity cancellations — each more than
  // `RESET_CAP` — absorb late control-lookalike bytes on every spent id without hitting
  // `H3_EXCESSIVE_LOAD`, leaving a live sibling request intact.
  {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
    let mut server = BorrowedConnection::<Server, General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    server.start().expect("start failed");
    while server.poll_transmit().is_some() {}
    let mut scratch = [0u8; 512];
    let settings: &[u8] = &[0x00, 0x04, 0x00];
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), settings, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let malformed_req: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];
    // Phase 1: 8 sequential explicit `reset_stream` calls (> RESET_CAP = 4).
    for i in 0..8u64 {
      let sid = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, sid);
      server.reset_stream(sid, H3Error::RequestCancelled.code());
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: sid,
          code: H3Error::RequestCancelled.code()
        })
      );
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::StopSending {
          id: sid,
          code: H3Error::RequestCancelled.code()
        })
      );
      assert!(server.poll_transmit().is_none());
      if let Ok(mut frames) = server.handle_stream(sid, settings, &mut scratch) {
        assert!(frames.next().expect("late bytes absorbed").is_none());
      } else {
        panic!("a reset id must absorb late control-lookalike bytes");
      }
      assert_eq!(server.poll_event(), None);
    }
    // Phase 2: 8 sequential deferred carrier-error resets (> RESET_CAP = 4).
    for i in 8..16u64 {
      let sid = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, sid);
      {
        let _frames = server
          .handle_stream(sid, malformed_req, &mut scratch)
          .expect("iterator");
      }
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: sid,
          code: H3Error::MessageError.code()
        })
      );
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::StopSending {
          id: sid,
          code: H3Error::MessageError.code()
        })
      );
      assert!(server.poll_transmit().is_none());
      if let Ok(mut frames) = server.handle_stream(sid, settings, &mut scratch) {
        assert!(frames.next().expect("late bytes absorbed").is_none());
      } else {
        panic!("a deferred-reset id must absorb late control-lookalike bytes");
      }
      assert_eq!(server.poll_event(), None);
    }
    // Phase 3: occupy the single bare slot with `live`, then run 8 sequential capacity
    // cancellations (> RESET_CAP = 4).
    let live = StreamId::new(64);
    server.provide_stream(StreamRole::Request, live);
    for i in 17..25u64 {
      let overflow = StreamId::new(i * 4);
      server.provide_stream(StreamRole::Request, overflow);
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: overflow,
          code: H3Error::RequestRejected.code()
        })
      );
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::StopSending {
          id: overflow,
          code: H3Error::RequestRejected.code()
        })
      );
      assert!(server.poll_transmit().is_none());
      if let Ok(mut frames) = server.handle_stream(overflow, settings, &mut scratch) {
        assert!(frames.next().expect("late bytes absorbed").is_none());
      } else {
        panic!("a capacity-rejected id must absorb late control-lookalike bytes");
      }
      assert_eq!(server.poll_event(), None);
    }
    // Live slot `live` still decodes its request cleanly.
    let mut saw_live = false;
    {
      let mut frames = server
        .handle_stream(live, &req_wire[..req_len], &mut scratch)
        .expect("live request stream");
      while let Ok(Some(frame)) = frames.next() {
        if matches!(frame, h3_proto::Frame::Request(_)) {
          saw_live = true;
        }
      }
    }
    assert!(
      saw_live,
      "live bare stream must survive sequential cancellations"
    );
    assert_eq!(server.poll_event(), None);
  }
}

#[test]
fn bare_tier_default_connection_type_is_small() {
  let connection_size = core::mem::size_of::<StaticConnection<Client>>();
  let request_stream_size = core::mem::size_of::<RequestStream<'static>>();
  // On the bare tier the transmit ring holds no refcounted DATA body, so the
  // connection stays under 1 KiB. `--all-features --all-targets` also compiles
  // this test on the heap tiers, where the ring additionally holds one optional
  // `DataBuf` handle per slot (for vectored zero-copy DATA), widening it; allow
  // that larger ceiling there.
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  let max_connection_size = 1024;
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  let max_connection_size = 1320;
  assert!(
    connection_size < max_connection_size,
    "default Connection should store buffer handles, got {connection_size}"
  );
  assert!(
    request_stream_size < 128,
    "bare default RequestStream should store a borrowed buffer handle, got {request_stream_size}"
  );
}

#[test]
fn bare_tier_varint_roundtrip() {
  // Verify the varint codec on stack data only (no heap).
  let cases: &[(u64, &[u8])] = &[
    (0, &[0x00]),
    (63, &[0x3f]),
    (64, &[0x40, 0x40]),
    (16383, &[0x7f, 0xff]),
  ];
  for &(expected_val, wire) in cases {
    let (consumed, decoded) = h3_proto::varint::decode(wire).expect("decode");
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded, expected_val);
    let mut buf = [0u8; 8];
    let n = h3_proto::varint::encode(decoded, &mut buf).expect("encode");
    assert_eq!(&buf[..n], wire);
  }
}

#[test]
fn bare_tier_frame_decode() {
  // DATA frame: type=0x00 (1 byte), length=10 (1 byte).
  let wire: &[u8] = &[0x00, 0x0a];
  let (consumed, hdr) = h3_proto::frame::decode_header(wire).expect("decode_header");
  assert_eq!(consumed, 2);
  assert_eq!(hdr.length(), 10);
  assert!(matches!(hdr.kind(), h3_proto::frame::FrameKind::Data));
}

#[test]
fn bare_tier_qpack_decode_into() {
  // Valid 2-byte prefix (RIC=0, base=0) + indexed static entry 17 = ":method: GET".
  let field_section: &[u8] = &[0x00, 0x00, 0xd1];
  let mut scratch = [0u8; 256];
  let mut lines = h3_proto::qpack::decode_field_section_into(field_section, &mut scratch)
    .expect("decode_field_section_into");
  let pair = lines.next().expect("next Ok").expect("some pair");
  assert_eq!(pair.name(), ":method");
  assert_eq!(pair.value(), b"GET");
  assert!(lines.next().expect("next Ok").is_none());
}

// ── An id with no request entry is routed by its QUIC type, on every tier ───────────
//
// These run on the bare tier and on the heap tiers alike: only the request store's
// storage differs (caller-provided slots on the bare tier, a growing store elsewhere), and
// only the bare tier can reject a request for capacity.

// Declares `$conn`, a fresh `General` `BorrowedConnection` in role `$role` over stack
// buffers that live in the caller's scope. On the bare tier the caller provides the
// request store too, three slots; the heap tiers' store grows on its own.
macro_rules! general_connection {
  ($conn:ident, $role:ty) => {
    let mut request_headers = [0u8; HDR_CAP];
    let mut control_payload = [0u8; CTRL_CAP];
    let mut tx_bytes = [0u8; TX_BYTES_CAP];
    let mut event_slots = [None; EVENT_QUEUE_CAP];
    let mut uni_slots = [UniSlot::EMPTY; UNI_TRACKING_CAP];
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let mut stream_slots: [StreamSlot<'_, &mut [u8]>; 3] =
      [StreamSlot::EMPTY, StreamSlot::EMPTY, StreamSlot::EMPTY];
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let mut $conn = BorrowedConnection::<$role, h3_proto::General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
      &mut stream_slots[..],
    );
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let mut $conn = BorrowedConnection::<$role, h3_proto::General>::with_buffers(
      &mut request_headers[..],
      &mut control_payload[..],
      &mut tx_bytes[..],
      &mut event_slots[..],
      &mut uni_slots[..],
    );
  };
}

/// The peer's control stream: its type byte, then an empty SETTINGS frame. Delivered
/// before any late bytes, so a late DATA frame misrouted as a new uni stream would be a
/// second control stream — H3_STREAM_CREATION_ERROR — rather than quietly become the first.
const PEER_CONTROL: &[u8] = &[0x00, 0x04, 0x00];

/// A late DATA frame. Its type byte, `0x00`, is the control stream type.
const LATE_DATA: &[u8] = &[0x00, 0x04, b'l', b'a', b't', b'e'];

/// A request HEADERS frame carrying only `:status 200` (static index 25): a malformed
/// request, so the `Frames` carrier resets its stream — with H3_MESSAGE_ERROR, or with
/// H3_EXCESSIVE_LOAD on a stream with no HEADERS buffer of its own.
const MALFORMED_REQUEST: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];

/// A valid GET request HEADERS frame, as a `General` client encodes it.
fn valid_request_wire() -> ([u8; 256], usize) {
  let mut wire = [0u8; 256];
  general_connection!(client, h3_proto::Client);
  client.start().expect("start");
  while client.poll_transmit().is_some() {}
  let mut scratch = [0u8; 256];
  if let Ok(mut frames) = client.handle_stream(StreamId::new(3), PEER_CONTROL, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  client
    .open_request(StreamId::new(0), get)
    .expect("open_request");
  let t = client.poll_transmit().expect("request HEADERS");
  let n = t.bytes().len();
  wire[..n].copy_from_slice(t.bytes());
  (wire, n)
}

#[test]
fn reset_ids_absorb_late_bytes_past_any_fixed_table() {
  // A sequence past any fixed table: a server resets 64 request streams
  // one after another and never gets a close callback for any of them. Then, while a
  // further carrier-deferred reset `A` is pending, late bytes arrive on every reset id.
  // No connection error; each id's RESET_STREAM goes out exactly once, with its original
  // code; and A's reset drains with its own. 64 is more than any fixed per-id table could
  // hold, and none exists: an id with no request entry is routed by its type.
  general_connection!(server, h3_proto::Server);
  server.start().expect("start");
  while server.poll_transmit().is_some() {}
  let mut scratch = [0u8; 256];
  if let Ok(mut frames) = server.handle_stream(StreamId::new(2), PEER_CONTROL, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  const RESETS: u64 = 64;
  for n in 1..=RESETS {
    let id = StreamId::new(4 * n);
    let code = if n % 2 == 0 {
      h3_proto::H3Error::RequestCancelled.code()
    } else {
      h3_proto::H3Error::RequestRejected.code()
    };
    server.provide_stream(StreamRole::Request, id);
    server.reset_stream(id, code);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(h3_proto::StreamKind::ResetStream { id, code })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(h3_proto::StreamKind::StopSending { id, code })
    );
    assert!(server.poll_transmit().is_none());
  }
  let a = StreamId::new(0);
  server.provide_stream(StreamRole::Request, a);
  let a_code = {
    let mut frames = server
      .handle_stream(a, MALFORMED_REQUEST, &mut scratch)
      .expect("iterator");
    match frames.next() {
      Err(e) => e.code(),
      Ok(_) => panic!("a malformed request is a stream error"),
    }
  };
  for n in 1..=RESETS {
    let mut frames = server
      .handle_stream(StreamId::new(4 * n), LATE_DATA, &mut scratch)
      .expect("late bytes on a reset id are absorbed");
    assert!(
      matches!(frames.next(), Ok(None)),
      "no frame on reset id {}",
      4 * n
    );
  }
  assert_eq!(server.poll_event(), None, "no connection error");
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(h3_proto::StreamKind::ResetStream {
      id: a,
      code: a_code
    })
  );
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(h3_proto::StreamKind::StopSending {
      id: a,
      code: a_code
    })
  );
  assert!(
    server.poll_transmit().is_none(),
    "no reset id is reset twice"
  );
  assert_eq!(server.poll_event(), None);
}

#[test]
fn peer_fin_with_three_unrelated_aborts_pending_resets_its_stream() {
  // Three unrelated required aborts are pending and
  // undrained — two explicit resets and a carrier-deferred reset `A` — when stream `B`
  // ends with an incomplete FIN, or with a clean FIN after being abandoned while idle.
  // No connection error, and B gets the reset it is owed: all four drain once each, in
  // the order recorded, B's without STOP_SENDING (its peer half ended with the FIN).
  let (wire, wire_len) = valid_request_wire();
  for abandoned_idle in [false, true] {
    general_connection!(server, h3_proto::Server);
    server.start().expect("start");
    while server.poll_transmit().is_some() {}
    let mut scratch = [0u8; 256];
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), PEER_CONTROL, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
    let cancelled = h3_proto::H3Error::RequestCancelled.code();
    let explicit = [StreamId::new(4), StreamId::new(8)];
    for id in explicit {
      server.provide_stream(StreamRole::Request, id);
      server.reset_stream(id, cancelled);
    }
    let a = StreamId::new(12);
    server.provide_stream(StreamRole::Request, a);
    let a_code = {
      let mut frames = server
        .handle_stream(a, MALFORMED_REQUEST, &mut scratch)
        .expect("iterator");
      match frames.next() {
        Err(e) => e.code(),
        Ok(_) => panic!("a malformed request is a stream error"),
      }
    };
    let b = StreamId::new(16);
    server.provide_stream(StreamRole::Request, b);
    let b_code = if abandoned_idle {
      {
        // Decoded on the drop path and never observed: B is abandoned while idle.
        let _frames = server
          .handle_stream(b, &wire[..wire_len], &mut scratch)
          .expect("iterator");
      }
      let _ = server.handle_stream_fin(b);
      h3_proto::H3Error::RequestRejected.code()
    } else {
      // A FIN before any HEADERS: an incomplete request.
      let _ = server.handle_stream_fin(b);
      h3_proto::H3Error::RequestIncomplete.code()
    };
    assert_eq!(
      server.poll_event(),
      None,
      "no connection error (abandoned_idle={abandoned_idle})"
    );
    let expected = [
      h3_proto::StreamKind::ResetStream {
        id: explicit[0],
        code: cancelled,
      },
      h3_proto::StreamKind::StopSending {
        id: explicit[0],
        code: cancelled,
      },
      h3_proto::StreamKind::ResetStream {
        id: explicit[1],
        code: cancelled,
      },
      h3_proto::StreamKind::StopSending {
        id: explicit[1],
        code: cancelled,
      },
      h3_proto::StreamKind::ResetStream {
        id: a,
        code: a_code,
      },
      h3_proto::StreamKind::StopSending {
        id: a,
        code: a_code,
      },
      h3_proto::StreamKind::ResetStream {
        id: b,
        code: b_code,
      },
    ];
    for want in expected {
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(want),
        "abandoned_idle={abandoned_idle}"
      );
    }
    assert!(server.poll_transmit().is_none());
    assert_eq!(server.poll_event(), None);
  }
}

/// How `spent_ids_in_every_order_never_fail_and_reset_once` ends one of its two
/// request streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kill {
  /// The driver's `reset_stream`.
  Explicit,
  /// A malformed request, reset by the `Frames` carrier and reconciled later.
  Carrier,
  /// A request at or above our GOAWAY identifier: a best-effort rejection.
  Goaway,
  /// A request arriving at a full store. Bare tier only: the heap store grows instead.
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  Capacity,
}

/// How the peer in `spent_ids_in_every_order_never_fail_and_reset_once` ends its
/// sending half of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Close {
  Fin,
  Reset,
}

#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
const ORDER_KILLS: [Kill; 4] = [Kill::Explicit, Kill::Carrier, Kill::Goaway, Kill::Capacity];
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const ORDER_KILLS: [Kill; 3] = [Kill::Explicit, Kill::Carrier, Kill::Goaway];

/// The size of `spent_ids_in_every_order_never_fail_and_reset_once`: every pair of
/// kills and of closes, every order of the two streams' three steps that keeps each
/// stream's own order (20), and both drain cadences. On the heap tiers, which miri runs,
/// 3² × 2² × 20 × 2 = 1440. On the bare tier, 4² pairs of kills, of which the four pairing
/// a capacity rejection with an accepted stream keep only the 10 orders where the
/// rejection comes first: (12 × 20 + 4 × 10) × 2² × 2 = 2240.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
const ORDER_RUNS: u32 = 2240;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const ORDER_RUNS: u32 = 1440;

/// The code the explicit kills of `spent_ids_in_every_order_never_fail_and_reset_once`
/// reset with.
const EXPLICIT_CODE: u64 = h3_proto::H3Error::RequestCancelled.code();
/// The code the unrelated abort `Z` of `spent_ids_in_every_order_never_fail_and_reset_once`
/// resets with.
const Z_CODE: u64 = h3_proto::H3Error::GeneralProtocol.code();
/// The code the peer of `spent_ids_in_every_order_never_fail_and_reset_once` resets
/// with.
const PEER_CODE: u64 = h3_proto::H3Error::RequestCancelled.code();

/// What one run of `spent_ids_in_every_order_never_fail_and_reset_once` saw leave the
/// connection. Per stream (A, B, then the unrelated Z): the number of `RESET_STREAM`s and
/// the last one's code. And the signals that broke a rule: a `STOP_SENDING` after the
/// stream's peer half had closed, or a signal for any other stream.
#[derive(Default)]
struct OrderSeen {
  resets: [u32; 3],
  codes: [u64; 3],
  stop_after_close: u32,
  stray: u32,
}

/// Polls every queued transmit, tallying the abort signals of
/// `spent_ids_in_every_order_never_fail_and_reset_once` into `seen`. `streams` are A, B
/// and Z; `closed[i]` says whether `streams[i]`'s peer half has closed.
fn order_drain(
  server: &mut BorrowedConnection<'_, '_, '_, '_, '_, h3_proto::Server, h3_proto::General>,
  streams: [StreamId; 3],
  closed: [bool; 3],
  seen: &mut OrderSeen,
) {
  while let Some(t) = server.poll_transmit() {
    match t.kind() {
      h3_proto::StreamKind::ResetStream { id, code } => {
        match streams.iter().position(|&s| s == id) {
          Some(i) => {
            seen.resets[i] += 1;
            seen.codes[i] = code;
          }
          None => seen.stray += 1,
        }
      }
      h3_proto::StreamKind::StopSending { id, .. } => match streams.iter().position(|&s| s == id) {
        Some(i) if closed[i] => seen.stop_after_close += 1,
        Some(_) => {}
        None => seen.stray += 1,
      },
      _ => {}
    }
  }
}

/// Kills stream `id` the `kill` way; returns the code its `RESET_STREAM` must carry.
fn order_kill(
  server: &mut BorrowedConnection<'_, '_, '_, '_, '_, h3_proto::Server, h3_proto::General>,
  kill: Kill,
  id: StreamId,
  scratch: &mut [u8],
) -> u64 {
  match kill {
    Kill::Explicit => {
      server.reset_stream(id, EXPLICIT_CODE);
      EXPLICIT_CODE
    }
    Kill::Carrier => {
      let mut frames = server
        .handle_stream(id, MALFORMED_REQUEST, scratch)
        .expect("iterator");
      match frames.next() {
        Err(e) => e.code(),
        Ok(_) => panic!("a malformed request is a stream error"),
      }
    }
    Kill::Goaway => {
      server.provide_stream(StreamRole::Request, id);
      h3_proto::H3Error::RequestRejected.code()
    }
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    Kill::Capacity => {
      server.provide_stream(StreamRole::Request, id);
      h3_proto::H3Error::RequestRejected.code()
    }
  }
}

/// Whether `spent_ids_in_every_order_never_fail_and_reset_once` can run `kills` in the
/// step order `mask`. On the bare tier a capacity rejection must come before its partner's
/// kill when the partner is an accepted stream: that kill frees a store slot, which would
/// let the rejected request in.
fn order_possible(kills: [Kill; 2], mask: u8) -> bool {
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  {
    let accepted = |k: Kill| matches!(k, Kill::Explicit | Kill::Carrier);
    // Each stream's first step is its kill, so A kills first exactly when step 0 is A's.
    let a_first = (mask & 1) != 0;
    if kills[0] == Kill::Capacity && accepted(kills[1]) && !a_first {
      return false;
    }
    if kills[1] == Kill::Capacity && accepted(kills[0]) && a_first {
      return false;
    }
  }
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  let _ = (kills, mask);
  true
}

/// One run of `spent_ids_in_every_order_never_fail_and_reset_once`. `kills` and `closes`
/// are A's and B's; step `pos` (of six) is A's when bit `pos` of `mask` is set, else B's.
/// Each stream's own steps run in order: its kill, late
/// bytes, then the peer's close. `eager` drains every transmit after each step; otherwise
/// only at the end, when the reset channel holds up to three required aborts (Z's, and
/// A's and B's).
fn order_run(kills: [Kill; 2], closes: [Close; 2], mask: u8, eager: bool) {
  let case = format!("kills={kills:?} closes={closes:?} mask={mask:06b} eager={eager}");
  general_connection!(server, h3_proto::Server);
  server.start().expect("start");
  while server.poll_transmit().is_some() {}
  let mut scratch = [0u8; 256];
  if let Ok(mut frames) = server.handle_stream(StreamId::new(2), PEER_CONTROL, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  // Z: an unrelated required abort, undrained until the driver polls.
  let z = StreamId::new(0);
  server.provide_stream(StreamRole::Request, z);
  server.reset_stream(z, Z_CODE);
  // Accepted streams take 12, 16, …; capacity rejections the holes 4 and 8 below them, so
  // below any GOAWAY identifier too; GOAWAY rejections the identifier and above.
  let mut ids = [StreamId::new(0); 2];
  let mut next = 12u64;
  for (id, kill) in ids.iter_mut().zip(kills) {
    if matches!(kill, Kill::Explicit | Kill::Carrier) {
      *id = StreamId::new(next);
      next += 4;
      server.provide_stream(StreamRole::Request, *id);
    }
  }
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  if kills.contains(&Kill::Capacity) {
    // Fill the store's three slots, so a capacity rejection stays one.
    while next < 12 + 4 * 3 {
      server.provide_stream(StreamRole::Request, StreamId::new(next));
      next += 4;
    }
    let mut hole = 4u64;
    for (id, kill) in ids.iter_mut().zip(kills) {
      if kill == Kill::Capacity {
        *id = StreamId::new(hole);
        hole += 4;
      }
    }
  }
  if kills.contains(&Kill::Goaway) {
    let mut at = server
      .goaway()
      .expect("goaway")
      .expect("a GOAWAY identifier");
    for (id, kill) in ids.iter_mut().zip(kills) {
      if kill == Kill::Goaway {
        *id = StreamId::new(at);
        at += 4;
      }
    }
  }
  let streams = [ids[0], ids[1], z];
  let mut expected = [0u64, 0, Z_CODE];
  let mut closed = [false; 3];
  let mut steps = [0u8; 2];
  let mut seen = OrderSeen::default();
  for pos in 0..6u8 {
    let x = usize::from((mask & (1 << pos)) == 0);
    let id = ids[x];
    match steps[x] {
      0 => expected[x] = order_kill(&mut server, kills[x], id, &mut scratch),
      1 => {
        let mut frames = server
          .handle_stream(id, LATE_DATA, &mut scratch)
          .expect("late bytes on a spent id are absorbed");
        assert!(
          matches!(frames.next(), Ok(None)),
          "late bytes yield nothing: {case}"
        );
      }
      _ => {
        match closes[x] {
          Close::Fin => {
            let _ = server.handle_stream_fin(id);
          }
          Close::Reset => server.handle_stream_reset(id, PEER_CODE),
        }
        closed[x] = true;
      }
    }
    steps[x] += 1;
    if eager {
      order_drain(&mut server, streams, closed, &mut seen);
    }
  }
  order_drain(&mut server, streams, closed, &mut seen);
  assert_eq!(server.poll_event(), None, "no connection error: {case}");
  assert_eq!(
    seen.resets,
    [1, 1, 1],
    "one RESET_STREAM per stream: {case}"
  );
  assert_eq!(seen.codes, expected, "each with its original code: {case}");
  assert_eq!(
    seen.stop_after_close, 0,
    "no STOP_SENDING once the peer half closed: {case}"
  );
  assert_eq!(seen.stray, 0, "no signal for any other stream: {case}");
}

#[test]
fn spent_ids_in_every_order_never_fail_and_reset_once() {
  // Spent-id sequences in every order of a small set. Two request streams, A and
  // B, are each killed one of the `ORDER_KILLS` ways, then get late bytes, then their peer's
  // FIN or RESET_STREAM. The six steps run in every interleaving that keeps each stream's
  // own order, with the driver draining its transmits after every step or only at the end
  // — when an unrelated required abort, Z, is pending too, so the reset channel holds up
  // to three. Every run: no connection error, exactly one RESET_STREAM per stream with
  // its original code, and STOP_SENDING only while the stream's peer half is open, for a
  // driver that provides each id once. `ORDER_RUNS` states the size.
  let mut runs = 0u32;
  for ka in ORDER_KILLS {
    for kb in ORDER_KILLS {
      for ca in [Close::Fin, Close::Reset] {
        for cb in [Close::Fin, Close::Reset] {
          for mask in 0u8..64 {
            if mask.count_ones() != 3 || !order_possible([ka, kb], mask) {
              continue;
            }
            order_run([ka, kb], [ca, cb], mask, false);
            order_run([ka, kb], [ca, cb], mask, true);
            runs += 2;
          }
        }
      }
    }
  }
  assert_eq!(runs, ORDER_RUNS);
}

#[test]
fn spent_request_ids_never_take_a_uni_slot() {
  // Uni isolation, proven by behaviour (the bare tier's table cannot be inspected):
  // after many deliveries on spent client-initiated bidirectional ids, with first bytes
  // `0x00` (the control type), `0x01` (push), `0x21` (GREASE) and `0x40` (half a varint),
  // the inbound-uni table has exactly the slots the peer's control stream left —
  // `UNI_TRACKING_CAP - 1` distinct new uni streams fit and the next is
  // H3_EXCESSIVE_LOAD — and the peer's SETTINGS are as delivered.
  general_connection!(server, h3_proto::Server);
  server.start().expect("start");
  while server.poll_transmit().is_some() {}
  let mut scratch = [0u8; 256];
  let control: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];
  if let Ok(mut frames) = server.handle_stream(StreamId::new(2), control, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  // Spent ids: the even ones reset by us, the odd ones never provided.
  for n in 0..8u64 {
    let id = StreamId::new(4 * n);
    if n % 2 == 0 {
      server.provide_stream(StreamRole::Request, id);
      server.reset_stream(id, h3_proto::H3Error::RequestCancelled.code());
      while server.poll_transmit().is_some() {}
    }
    for first in [0x00u8, 0x01, 0x21, 0x40] {
      let late = [first, 0x04, 0x00];
      let mut frames = server
        .handle_stream(id, &late, &mut scratch)
        .expect("bytes on a spent request id are absorbed");
      assert!(
        matches!(frames.next(), Ok(None)),
        "no frame on spent id {}",
        4 * n
      );
    }
  }
  assert_eq!(server.poll_event(), None, "no connection error");
  assert!(
    server
      .peer_settings()
      .is_some_and(|settings| settings.enable_connect_protocol()),
    "the peer's SETTINGS are as delivered"
  );
  let free = (UNI_TRACKING_CAP - 1) as u64;
  for k in 0..free {
    let mut frames = server
      .handle_stream(StreamId::new(6 + 4 * k), &[0x21], &mut scratch)
      .expect("a new GREASE stream fits");
    assert!(matches!(frames.next(), Ok(None)));
  }
  assert_eq!(
    server
      .handle_stream(StreamId::new(6 + 4 * free), &[0x21], &mut scratch)
      .err(),
    Some(h3_proto::Error::Protocol(h3_proto::H3Error::ExcessiveLoad)),
    "the next uni stream overflows the table"
  );
}

/// RFC 9412 `ORIGIN` and RFC 9218 `PRIORITY_UPDATE` on the bare (`no_std`,
/// zero-allocation) tier: server sends `ORIGIN`, client receives and iterates
/// `peer_origins()`; client sends `PRIORITY_UPDATE`, server receives
/// `Event::PriorityUpdate`.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_origin_and_priority_update() {
  use h3_proto::{OriginInfo, Priority, PriorityTarget, PriorityUpdate};

  general_connection!(server, h3_proto::Server);
  general_connection!(client, h3_proto::Client);

  server.start().expect("server start");
  client.start().expect("client start");

  // Bind outbound control streams and wire setup transmits between peers.
  let mut scratch = [0u8; 256];
  let mut wire = [0u8; 256];

  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  client.provide_stream(StreamRole::ControlOut, StreamId::new(2));

  // Pump server setup (control SETTINGS + QPACK uni) -> client.
  let mut idx = 0usize;
  while let Some(tx) = server.poll_transmit() {
    let n = tx.bytes().len();
    wire[..n].copy_from_slice(tx.bytes());
    if idx == 0 {
      if let Ok(mut f) = client.handle_stream(StreamId::new(3), &wire[..n], &mut scratch) {
        while let Ok(Some(_)) = f.next() {}
      }
    }
    idx += 1;
  }

  // Pump client setup (control SETTINGS + QPACK uni) -> server.
  idx = 0;
  while let Some(tx) = client.poll_transmit() {
    let n = tx.bytes().len();
    wire[..n].copy_from_slice(tx.bytes());
    if idx == 0 {
      if let Ok(mut f) = server.handle_stream(StreamId::new(2), &wire[..n], &mut scratch) {
        while let Ok(Some(_)) = f.next() {}
      }
    }
    idx += 1;
  }

  // Server sends ORIGIN with 2 origins; client receives Event::Origin and iterates peer_origins.
  server
    .send_origin(["https://example.com", "https://cdn.example.com:8443"])
    .expect("send_origin");
  let origin_len = {
    let tx = server.poll_transmit().expect("origin frame");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    let n = tx.bytes().len();
    wire[..n].copy_from_slice(tx.bytes());
    n
  };
  assert!(client.peer_origins().is_none());
  if let Ok(mut f) = client.handle_stream(StreamId::new(3), &wire[..origin_len], &mut scratch) {
    while let Ok(Some(_)) = f.next() {}
  }
  assert_eq!(
    client.poll_event(),
    Some(Event::Origin(OriginInfo::new(2, 51)))
  );
  let mut origins = client.peer_origins().expect("peer origins present");
  assert_eq!(origins.next(), Some("https://example.com"));
  assert_eq!(origins.next(), Some("https://cdn.example.com:8443"));
  assert_eq!(origins.next(), None);

  // Client sends PRIORITY_UPDATE for stream 4; server receives Event::PriorityUpdate.
  let prio = Priority::new(1, true).expect("valid priority");
  client
    .send_priority_update(PriorityTarget::Request(StreamId::new(4)), prio)
    .expect("send_priority_update");
  let prio_len = {
    let tx = client.poll_transmit().expect("priority update frame");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(2)));
    let n = tx.bytes().len();
    wire[..n].copy_from_slice(tx.bytes());
    n
  };
  if let Ok(mut f) = server.handle_stream(StreamId::new(2), &wire[..prio_len], &mut scratch) {
    while let Ok(Some(_)) = f.next() {}
  }
  assert_eq!(
    server.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_request(
      StreamId::new(4),
      prio
    )))
  );
}

#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_http_datagrams_capsule_connect_udp_and_ip() {
  use core::net::{IpAddr, Ipv4Addr};
  use h3_proto::{
    capsule::{
      CAPSULE_PROTOCOL_HEADER, CapsuleDecoder, CapsuleFilter, encode_capsule,
      encode_datagram_capsule, parse_capsule_protocol,
    },
    connect_ip::{
      AssignedAddress, CAPSULE_ADDRESS_ASSIGN, decode_address_assign, decode_ip_payload,
      encode_address_assign, encode_ip_payload, validate_connect_ip_request,
      validate_connect_ip_response,
    },
    connect_udp::{
      decode_udp_payload, encode_udp_payload, parse_well_known_masque_udp_path,
      validate_connect_udp_request, validate_connect_udp_response,
    },
  };

  let mut c_req = [0u8; HDR_CAP];
  let mut c_ctrl = [0u8; CTRL_CAP];
  let mut c_tx = [0u8; TX_BYTES_CAP];
  let mut c_ev = [None; EVENT_QUEUE_CAP];
  let mut c_uni = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut c_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY, StreamSlot::EMPTY];

  let mut s_req = [0u8; HDR_CAP];
  let mut s_ctrl = [0u8; CTRL_CAP];
  let mut s_tx = [0u8; TX_BYTES_CAP];
  let mut s_ev = [None; EVENT_QUEUE_CAP];
  let mut s_uni = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut s_slots: [StreamSlot<'_, &mut [u8]>; 2] = [StreamSlot::EMPTY, StreamSlot::EMPTY];

  let mut client = BorrowedConnection::<Client, General>::with_buffers(
    &mut c_req[..],
    &mut c_ctrl[..],
    &mut c_tx[..],
    &mut c_ev[..],
    &mut c_uni[..],
    &mut c_slots[..],
  );
  let mut server = BorrowedConnection::<Server, General>::with_buffers(
    &mut s_req[..],
    &mut s_ctrl[..],
    &mut s_tx[..],
    &mut s_ev[..],
    &mut s_uni[..],
    &mut s_slots[..],
  );

  client.enable_h3_datagram(1200).expect("client enable");
  server.enable_h3_datagram(1200).expect("server enable");
  client.set_peer_max_datagram_size(Some(1200));
  server.set_peer_max_datagram_size(Some(1200));

  client.start().expect("client start");
  server.start().expect("server start");
  client.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));

  let mut scratch = [0u8; 512];
  let mut wire = [0u8; 256];

  // Exchange control SETTINGS between client and server without heap allocation.
  let mut idx = 0usize;
  while let Some(tx) = server.poll_transmit() {
    let n = tx.bytes().len();
    wire[..n].copy_from_slice(tx.bytes());
    if idx == 0 {
      if let Ok(mut f) = client.handle_stream(StreamId::new(3), &wire[..n], &mut scratch) {
        while let Ok(Some(_)) = f.next() {}
      }
    }
    idx += 1;
  }
  idx = 0;
  while let Some(tx) = client.poll_transmit() {
    let n = tx.bytes().len();
    wire[..n].copy_from_slice(tx.bytes());
    if idx == 0 {
      if let Ok(mut f) = server.handle_stream(StreamId::new(2), &wire[..n], &mut scratch) {
        while let Ok(Some(_)) = f.next() {}
      }
    }
    idx += 1;
  }
  assert!(client.datagrams_negotiated());
  assert!(server.datagrams_negotiated());

  // Open CONNECT-UDP stream 0 and validate request/response headers.
  let udp_req = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    CAPSULE_PROTOCOL_HEADER,
  ];
  validate_connect_udp_request(udp_req).expect("valid connect-udp req");
  assert_eq!(
    parse_well_known_masque_udp_path("/.well-known/masque/udp/192.0.2.6/443/"),
    Ok(("192.0.2.6", 443))
  );
  validate_connect_udp_response([(":status", "200"), CAPSULE_PROTOCOL_HEADER])
    .expect("valid connect-udp resp");
  assert_eq!(parse_capsule_protocol(b"?1"), Ok(true));

  let sid = StreamId::new(0);
  client
    .open_request(sid, &udp_req[..])
    .expect("open_request");
  server.provide_stream(StreamRole::Request, sid);
  // Deliver the client's connect-udp request HEADERS so the server knows the
  // request defines RFC 9297 datagram semantics (RFC 9297 §2).
  let mut req_wire = [0u8; 256];
  let req_len = {
    let tx = client.poll_transmit().expect("connect-udp HEADERS");
    let n = tx.bytes().len();
    req_wire[..n].copy_from_slice(tx.bytes());
    n
  };
  let _ = client.poll_transmit();
  if let Ok(mut frames) = server.handle_stream(sid, &req_wire[..req_len], &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }

  // Zero-alloc encode_datagram -> handle_datagram carrying Context ID 0 UDP payload.
  let mut udp_pkt = [0u8; 32];
  let ulen = encode_udp_payload(b"bare-udp", &mut udp_pkt).expect("encode_udp_payload");
  let mut dgram_wire = [0u8; 64];
  let dlen = client
    .encode_datagram(sid, &udp_pkt[..ulen], &mut dgram_wire)
    .expect("encode_datagram");
  let decoded = server
    .handle_datagram(&dgram_wire[..dlen])
    .expect("handle_datagram")
    .expect("live stream datagram");
  assert_eq!(decoded.stream_id(), sid);
  let inner = decode_udp_payload(decoded.payload()).expect("decode_udp_payload");
  assert!(inner.is_udp_packet());
  assert_eq!(inner.payload(), b"bare-udp");

  // Zero-alloc CONNECT-IP validation + Context ID 0 + ADDRESS_ASSIGN capsule via CapsuleDecoder.
  let ip_req = [
    (":method", "CONNECT"),
    (":protocol", "connect-ip"),
    (":scheme", "https"),
    (":authority", "vpn.example"),
    (":path", "/ip"),
    CAPSULE_PROTOCOL_HEADER,
  ];
  validate_connect_ip_request(ip_req).expect("valid connect-ip req");
  validate_connect_ip_response([(":status", "200"), CAPSULE_PROTOCOL_HEADER])
    .expect("valid connect-ip resp");
  let mut ip_pkt = [0u8; 32];
  let ilen = encode_ip_payload(b"\x45\x00\x00\x14", &mut ip_pkt).expect("encode_ip_payload");
  let decoded_ip = decode_ip_payload(&ip_pkt[..ilen]).expect("decode_ip_payload");
  assert!(decoded_ip.is_ip_packet());
  assert_eq!(decoded_ip.payload(), b"\x45\x00\x00\x14");

  let assign = AssignedAddress::new(7, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).unwrap();
  let mut assign_payload = [0u8; 32];
  let ap_len = encode_address_assign([assign], &mut assign_payload).unwrap();
  let mut cap_wire = [0u8; 64];
  let c1 = encode_capsule(
    CAPSULE_ADDRESS_ASSIGN,
    &assign_payload[..ap_len],
    &mut cap_wire,
  )
  .unwrap();
  let c2 = encode_datagram_capsule(&ip_pkt[..ilen], &mut cap_wire[c1..]).unwrap();

  let mut dec_buf = [0u8; 64];
  let mut dec = CapsuleDecoder::with_buffer_and_filter(&mut dec_buf[..], CapsuleFilter::All);
  let mut count = 0usize;
  for byte in cap_wire[..c1 + c2].chunks(1) {
    let mut items = dec.feed(byte);
    while let Some(item) = items.next().expect("capsule feed") {
      let cap = item.as_capsule().expect("capsule");
      if count == 0 {
        assert_eq!(cap.ty(), CAPSULE_ADDRESS_ASSIGN);
        let mut it = decode_address_assign(cap.payload()).expect("decode assign");
        assert_eq!(it.next(), Some(assign));
        assert_eq!(it.next(), None);
      } else {
        assert!(cap.is_datagram());
        assert_eq!(cap.payload(), &ip_pkt[..ilen]);
      }
      count += 1;
    }
  }
  dec.fin().expect("capsule fin");
  assert_eq!(count, 2);
}

#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
#[test]
fn bare_tier_server_push_codecs_and_monotonic_max_push_id() {
  use h3_proto::frame::{
    FrameKind, decode_cancel_push, decode_header, decode_max_push_id, encode_cancel_push,
    encode_max_push_id, split_push_promise,
  };

  let mut buf = [0u8; 16];
  let n = encode_max_push_id(5, &mut buf).unwrap();
  let (h, hdr) = decode_header(&buf[..n]).unwrap();
  assert_eq!(hdr.kind(), FrameKind::MaxPushId);
  assert_eq!(decode_max_push_id(&buf[h..n]), Ok(5));

  let n = encode_cancel_push(2, &mut buf).unwrap();
  let (h, hdr) = decode_header(&buf[..n]).unwrap();
  assert_eq!(hdr.kind(), FrameKind::CancelPush);
  assert_eq!(decode_cancel_push(&buf[h..n]), Ok(2));

  assert_eq!(
    split_push_promise(&[0x03, 0x00, 0x00]),
    Ok((3, [0x00, 0x00].as_slice()))
  );

  // Bare server accepts monotonic MAX_PUSH_ID and rejects decreasing MAX_PUSH_ID with H3_ID_ERROR.
  let mut req_buf = [0u8; HDR_CAP];
  let mut ctrl_buf = [0u8; CTRL_CAP];
  let mut tx_buf = [0u8; TX_BYTES_CAP];
  let mut ev = [None; EVENT_QUEUE_CAP];
  let mut uni = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut slots: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut server = BorrowedConnection::<Server, General>::with_buffers(
    &mut req_buf[..],
    &mut ctrl_buf[..],
    &mut tx_buf[..],
    &mut ev[..],
    &mut uni[..],
    &mut slots[..],
  );
  server.start().unwrap();
  let mut sc = [0u8; 64];
  // Control stream (id=2): type 0x00 + empty SETTINGS + MAX_PUSH_ID(5).
  let ok_wire: &[u8] = &[0x00, 0x04, 0x00, 0x0d, 0x01, 0x05];
  {
    let mut f = server
      .handle_stream(StreamId::new(2), ok_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.peer_max_push_id(), Some(5));
  // Bare server never promises pushes: CANCEL_PUSH(2) -> H3_ID_ERROR (RFC 9114 §7.2.3).
  assert_eq!(
    server
      .handle_stream(StreamId::new(2), &[0x03, 0x01, 0x02], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );

  // Separate bare server: decreasing MAX_PUSH_ID(4) after MAX_PUSH_ID(5) -> H3_ID_ERROR.
  let mut req_buf2 = [0u8; HDR_CAP];
  let mut ctrl_buf2 = [0u8; CTRL_CAP];
  let mut tx_buf2 = [0u8; TX_BYTES_CAP];
  let mut ev2 = [None; EVENT_QUEUE_CAP];
  let mut uni2 = [UniSlot::EMPTY; UNI_TRACKING_CAP];
  let mut slots2: [StreamSlot<'_, &mut [u8]>; 1] = [StreamSlot::EMPTY];
  let mut server2 = BorrowedConnection::<Server, General>::with_buffers(
    &mut req_buf2[..],
    &mut ctrl_buf2[..],
    &mut tx_buf2[..],
    &mut ev2[..],
    &mut uni2[..],
    &mut slots2[..],
  );
  server2.start().unwrap();
  {
    let mut f = server2
      .handle_stream(StreamId::new(2), ok_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    server2
      .handle_stream(StreamId::new(2), &[0x0d, 0x01, 0x04], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );
  // Bare no_std static-only QPACK defaults stay 0 with zero heap overhead.
  assert_eq!(server.local_qpack_max_table_capacity(), 0);
  assert_eq!(server.local_qpack_blocked_streams(), 0);
}
