//! Fuzz: arbitrary bytes on every stream path of the Connection state machine
//! must never panic, and terminal state must be terminal. Also drives the
//! general request/response API (`open_request` / `send_data_on` / `send_response`)
//! with arbitrary-derived headers so the encode + guard paths are fuzzed too.
#![no_main]

use h3_proto::{
  Client, Connection, General, Server,
  event::{StreamId, StreamRole},
};
use libfuzzer_sys::fuzz_target;

// Peer control SETTINGS opting into Extended CONNECT (type byte 0x00 + a SETTINGS
// frame advertising ENABLE_CONNECT_PROTOCOL=1). Delivering this lets the general
// send paths pass their peer-SETTINGS gate and reach the HEADERS encode path
// rather than short-circuiting on `WouldBlock`.
const PEER_SETTINGS: &[u8] = &[0x00, 0x04, 0x02, 0x08, 0x01];

fuzz_target!(|data: &[u8]| {
  let mut scratch = [0u8; 4096];

  // ── 1) Inbound request-FSM drive (the original target). ──────────────────────
  let mut conn = Connection::<Client>::new();
  // Register a request stream (id 0) so handle_stream reaches the request FSM.
  conn.provide_stream(StreamRole::Request, StreamId::new(0));
  // Feed the fuzz data as request-stream bytes; ignore errors (they are protocol
  // violations, not panics — the goal is no panic on any input).
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(0), data, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  // Drain the transmit queue; must never panic.
  while conn.poll_transmit().is_some() {}
  // Drain any events.
  while conn.poll_event().is_some() {}

  // Arbitrary-but-UTF-8-safe header value: fixed names keep the field section
  // well-formed; the lossy conversion guarantees a valid `&str` from any bytes.
  let value = String::from_utf8_lossy(data);

  // ── 2) Client general request path: open_request + send_data_on. ─────────────
  let mut client = Connection::<Client, General>::new();
  let _ = client.start();
  // Opt the peer in so open_request reaches the encode path (id 3 = the server's
  // control stream).
  if let Ok(mut frames) = client.handle_stream(StreamId::new(3), PEER_SETTINGS, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let req_headers: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
    ("x-fuzz", value.as_ref()),
  ];
  let id = StreamId::new(4);
  let _ = client.open_request(id, req_headers);
  // `send_data_on` takes `Into<DataBuf>` (a refcounted owned buffer), so hand it an
  // owned copy of the fuzz data rather than the borrowed slice.
  let _ = client.send_data_on(id, data.to_vec());
  while client.poll_transmit().is_some() {}
  while client.poll_event().is_some() {}

  // ── 3) Server general response path: provide_stream + send_response. ─────────
  let mut server = Connection::<Server, General>::new();
  let _ = server.start();
  if let Ok(mut frames) = server.handle_stream(StreamId::new(2), PEER_SETTINGS, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let sid = StreamId::new(0);
  server.provide_stream(StreamRole::Request, sid);
  // Optionally drive the inbound request bytes too, then respond.
  if let Ok(mut frames) = server.handle_stream(sid, data, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let resp_headers: &[(&str, &str)] = &[(":status", "200"), ("x-fuzz", value.as_ref())];
  let _ = server.send_response(sid, resp_headers, true);
  while server.poll_transmit().is_some() {}
  while server.poll_event().is_some() {}

  // ── 4) The peer control stream after SETTINGS: GOAWAY and every other frame. ──
  // The fuzz data continues each role's peer control stream, so GOAWAY's payload
  // parse, its identifier checks (the client's stream-ID form, the ordering rule)
  // and the GOAWAY gate on a later request all run on arbitrary bytes. Each role then
  // sends its own GOAWAY, and the server takes a request stream after it.
  let mut client = Connection::<Client, General>::new();
  let _ = client.start();
  for bytes in [PEER_SETTINGS, data] {
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), bytes, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
  }
  let _ = client.open_request(StreamId::new(8), req_headers);
  let _ = client.goaway();
  while client.poll_transmit().is_some() {}
  while client.poll_event().is_some() {}
  let mut server = Connection::<Server, General>::new();
  let _ = server.start();
  for bytes in [PEER_SETTINGS, data] {
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), bytes, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
  }
  server.provide_stream(StreamRole::Request, StreamId::new(0));
  let _ = server.goaway();
  server.provide_stream(StreamRole::Request, StreamId::new(4));
  while server.poll_transmit().is_some() {}
  while server.poll_event().is_some() {}

  // ── 5) A request id with no entry absorbs whatever bytes arrive on it. ───────────
  // An id with no request entry is routed by its QUIC type, so bytes on a
  // client-initiated bidirectional id the store does not hold — never provided, or
  // already reset — produce no frame, no event and no transmit, on either role.
  let mut server = Connection::<Server, General>::new();
  let _ = server.start();
  if let Ok(mut frames) = server.handle_stream(StreamId::new(2), PEER_SETTINGS, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  let reset = StreamId::new(0);
  server.provide_stream(StreamRole::Request, reset);
  server.reset_stream(reset, 0x010c);
  while server.poll_transmit().is_some() {}
  while server.poll_event().is_some() {}
  for id in [reset, StreamId::new(4)] {
    match server.handle_stream(id, data, &mut scratch) {
      Ok(mut frames) => assert!(
        matches!(frames.next(), Ok(None)),
        "server: bytes on a spent request id yielded a frame or an error"
      ),
      Err(e) => panic!("server: bytes on a spent request id failed the connection: {e:?}"),
    }
    assert!(
      server.poll_event().is_none(),
      "server: bytes on a spent request id raised an event"
    );
    assert!(
      server.poll_transmit().is_none(),
      "server: bytes on a spent request id queued a transmit"
    );
  }
  let mut client = Connection::<Client, General>::new();
  let _ = client.start();
  if let Ok(mut frames) = client.handle_stream(StreamId::new(3), PEER_SETTINGS, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  while client.poll_transmit().is_some() {}
  while client.poll_event().is_some() {}
  match client.handle_stream(StreamId::new(4), data, &mut scratch) {
    Ok(mut frames) => assert!(
      matches!(frames.next(), Ok(None)),
      "client: bytes on an unopened request id yielded a frame or an error"
    ),
    Err(e) => panic!("client: bytes on an unopened request id failed the connection: {e:?}"),
  }
  assert!(
    client.poll_event().is_none(),
    "client: bytes on an unopened request id raised an event"
  );
  assert!(
    client.poll_transmit().is_none(),
    "client: bytes on an unopened request id queued a transmit"
  );

  // ── 6) The halves of a few streams end in an arbitrary order. ─────────────────────
  // Each octet is one step on one of four streams of a server or of a client, among
  // them the two calls that end one half. What is_stream_blocked says is what
  // handle_stream answers.
  let mut server = Connection::<Server, General>::new();
  let mut client = Connection::<Client, General>::new();
  let _ = server.start();
  let _ = client.start();
  let _ = server.handle_stream(StreamId::new(2), PEER_SETTINGS, &mut scratch);
  let _ = client.handle_stream(StreamId::new(3), PEER_SETTINGS, &mut scratch);
  let head = client.open_request(StreamId::new(0), req_headers).is_ok();
  let mut request = Vec::new();
  while let Some(t) = client.poll_transmit() {
    if head && t.kind() == h3_proto::StreamKind::Existing(StreamId::new(0)) {
      request.extend_from_slice(t.bytes());
    }
  }
  for &step in data.iter().take(64) {
    let id = StreamId::new(u64::from(step & 0x03) * 4);
    let code = 0x0100 + u64::from(step >> 4);
    halves(&mut server, step, id, code, &request, &mut scratch);
    if step & 0x40 == 0 {
      let _ = client.open_request(id, req_headers);
    }
    halves(
      &mut client,
      step,
      id,
      code,
      &[0x00, 0x01, b'x'],
      &mut scratch,
    );
  }
});

/// One step of part 6 on stream `id` of either side.
fn halves<Ro: h3_proto::Role>(
  conn: &mut Connection<Ro, General>,
  step: u8,
  id: StreamId,
  code: u64,
  bytes: &[u8],
  scratch: &mut [u8],
) {
  match (step >> 2) & 0x07 {
    0 => {
      conn.provide_stream(StreamRole::Request, id);
    }
    1 => {
      let blocked = conn.is_stream_blocked(id);
      match conn.handle_stream(id, bytes, scratch) {
        Ok(mut frames) => {
          assert!(!blocked, "a blocked stream took octets");
          while let Ok(Some(_)) = frames.next() {}
        }
        Err(e) => assert_eq!(blocked, e == h3_proto::Error::Blocked),
      }
    }
    2 => conn.handle_stop_sending(id),
    3 => conn.stop_receiving(id, code),
    4 => {
      let _ = conn.send_data_on(id, bytes.to_vec());
      let _ = conn.finish(id);
    }
    5 => {
      let _ = conn.handle_stream_fin(id);
    }
    6 => conn.handle_stream_reset(id, code),
    _ => {
      while conn.poll_transmit().is_some() {}
      while conn.poll_event().is_some() {}
    }
  }
}
