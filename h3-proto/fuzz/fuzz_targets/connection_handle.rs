//! Fuzz: arbitrary bytes on every stream path of the Connection state machine
//! must never panic, and terminal state must be terminal. Also drives the
//! general request/response API (`open_request` / `start_data` / `send_response`)
//! with arbitrary-derived headers so the encode + guard paths are fuzzed too.
#![no_main]

use h3_proto::{
  Client, Connection, Event, Frame, General, H3Error, Limits, Server,
  event::{StreamId, StreamKind, StreamRole},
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
  let mut conn = Connection::<Client>::new(Limits::new());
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

  // ── 2) Client general request path: open_request + start_data. ───────────────
  let mut client = Connection::<Client, General>::new(Limits::new());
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
  // A body waits for its head, and there is none without one.
  assert!(client.start_data(id, data.len(), false).is_err());
  while client.poll_transmit().is_some() {}
  let _ = client.start_data(id, data.len(), true);
  while client.poll_event().is_some() {}

  // ── 3) Server general response path: provide_stream + send_response. ─────────
  let mut server = Connection::<Server, General>::new(Limits::new());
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
  // shuts down, in one step or in two, and the server takes request streams on the way.
  let mut client = Connection::<Client, General>::new(Limits::new());
  let _ = client.start();
  for bytes in [PEER_SETTINGS, data] {
    if let Ok(mut frames) = client.handle_stream(StreamId::new(3), bytes, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
  }
  let announce = data.last().is_some_and(|octet| octet & 1 == 1);
  if announce {
    let _ = client.announce_goaway();
  }
  let _ = client.open_request(StreamId::new(8), req_headers);
  let _ = client.goaway();
  while client.poll_transmit().is_some() {}
  while client.poll_event().is_some() {}
  let mut server = Connection::<Server, General>::new(Limits::new());
  let _ = server.start();
  for bytes in [PEER_SETTINGS, data] {
    if let Ok(mut frames) = server.handle_stream(StreamId::new(2), bytes, &mut scratch) {
      while let Ok(Some(_)) = frames.next() {}
    }
  }
  if announce {
    let _ = server.announce_goaway();
  }
  server.provide_stream(StreamRole::Request, StreamId::new(0));
  assert!(
    matches!(server.goaway(), Ok(Some(4)) | Err(_)),
    "the line is right above the one request that was taken"
  );
  server.provide_stream(StreamRole::Request, StreamId::new(4));
  while server.poll_transmit().is_some() {}
  while server.poll_event().is_some() {}

  // ── 5) A request id with no entry absorbs whatever bytes arrive on it. ───────────
  // An id with no request entry is routed by its QUIC type, so bytes on a
  // client-initiated bidirectional id the store does not hold — never provided, or
  // already reset — produce no frame, no event and no transmit, on either role.
  let mut server = Connection::<Server, General>::new(Limits::new());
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
  let mut client = Connection::<Client, General>::new(Limits::new());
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
  // handle_stream answers. There can be fewer places than streams, and the requests come
  // in pieces, so that some are turned away and some have to wait for a buffer.
  let bounds = data.get(2).copied().unwrap_or(0);
  let limits = Limits::new()
    .with_max_streams(1 + u32::from(bounds & 3))
    .with_max_held_heads(1 + usize::from(bounds >> 2 & 3))
    .with_max_pushes(usize::from(bounds >> 4 & 3));
  let mut server = Connection::<Server, General>::new(limits);
  let mut client = Connection::<Client, General>::new(limits);
  let _ = server.start();
  let _ = client.start();
  // The peer's SETTINGS come before this step, or never.
  let settings_at = data.get(1).map_or(0, |octet| usize::from(octet & 0x7f));
  let head = client.open_request(StreamId::new(0), req_headers).is_ok();
  let mut request = Vec::new();
  while let Some(t) = client.poll_transmit() {
    if head && t.kind() == StreamKind::Existing(StreamId::new(0)) {
      request.extend_from_slice(t.bytes());
    }
  }
  // How much of the request each stream of the server has taken.
  let mut taken = [0; 4];
  for (at, &step) in data.iter().take(64).enumerate() {
    if at == settings_at {
      let _ = server.handle_stream(StreamId::new(2), PEER_SETTINGS, &mut scratch);
      let _ = client.handle_stream(StreamId::new(3), PEER_SETTINGS, &mut scratch);
    }
    let id = StreamId::new(u64::from(step & 0x03) * 4);
    let code = 0x0100 + u64::from(step >> 4);
    let from = &mut taken[usize::from(step & 0x03)];
    let rest = &request[*from..];
    let piece = &rest[..rest.len().min(1 << (step >> 5))];
    *from += halves(&mut server, step, id, code, piece, &mut scratch);
    if step & 0x40 == 0 {
      let _ = client.open_request(id, req_headers);
      let _ = client.set_max_push_id(code & 0x03);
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

  // ── 7) Any limits; the octets in one piece and in many. ───────────────────────────
  // How the octets of a stream are cut changes nothing of what comes out, whatever the
  // limits are and however often a field section has to wait.
  if let Some((numbers, rest)) = data.split_first_chunk::<8>() {
    let number = |at: usize| usize::from(numbers[at]);
    let limits = Limits::new()
      .with_max_field_section(number(0) * 64, number(1) * 4)
      .with_qpack(number(2) * 16, u64::from(numbers[3] & 3), number(2) * 16)
      .with_max_events(number(4) & 7)
      .with_max_aborts(number(5) & 7);
    let (encoder, stream) = rest.split_at(rest.len().min(number(6)));
    let whole = in_pieces(limits, encoder, stream, stream.len().max(1));
    let pieces = in_pieces(limits, encoder, stream, number(7).max(1));
    assert_eq!(whole, pieces);
  }

  // ── 8) The way out that leaves the octets to the driver. ──────────────────────────
  // Whatever a server is allowed to send, one step for each octet, is a good message for
  // its client. The SETTINGS of both come at any step, or never.
  let id = StreamId::new(0);
  let mut client = Connection::<Client, General>::new(Limits::new());
  let mut server = Connection::<Server, General>::new(Limits::new());
  let _ = server.start();
  let _ = client.start();
  let method = if data.first().is_some_and(|octet| octet & 1 == 1) {
    "HEAD"
  } else {
    "GET"
  };
  let request_headers = [
    (":method", method),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
  ];
  let mut request = Vec::new();
  client
    .open_request_into(id, &request_headers[..], &mut request)
    .expect("a good request");
  server.provide_stream(StreamRole::Request, id);
  let mut frames = server
    .handle_stream(id, &request, &mut scratch)
    .expect("a good request");
  assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  drop(frames);
  // A head that the client takes under its limits.
  let value: String = value.chars().take(512).collect();
  let resp_headers = [(":status", "200"), ("x-fuzz", value.as_str())];
  let mut answer = Vec::new();
  let mut ended = false;
  for (at, &step) in data.iter().take(64).enumerate() {
    if at == settings_at {
      let _ = server.handle_stream(StreamId::new(2), PEER_SETTINGS, &mut scratch);
      let _ = client.handle_stream(StreamId::new(3), PEER_SETTINGS, &mut scratch);
    }
    let len = usize::from(step >> 3);
    let before = answer.len();
    let done = match step & 0x07 {
      0 => server.send_response_into(id, &[(":status", "103")][..], false, &mut answer),
      1 => server.send_response_into(id, &resp_headers[..], true, &mut answer),
      2 => {
        let status = ["200", "204", "304", "431"][len & 3];
        let length = (len >> 2).to_string();
        let headers = [(":status", status), ("content-length", length.as_str())];
        let lines = if status == "204" { 1 } else { 2 };
        server.send_response_into(id, &headers[..lines], true, &mut answer)
      }
      3 => server.send_trailers_into(id, &resp_headers[1..], &mut answer),
      kind => server.start_data(id, len, kind & 1 == 1).map(|start| {
        assert_eq!(start.len(), len);
        answer.extend_from_slice(start.header());
        answer.resize(answer.len() + len, b'b');
        ended |= start.end_stream();
      }),
    };
    if done.is_err() {
      assert_eq!(answer.len(), before, "an error leaves the buffer as it was");
    }
  }
  let mut frames = client
    .handle_stream(id, &answer, &mut scratch)
    .expect("a good answer");
  while frames.next().expect("a good answer").is_some() {}
  assert_eq!(frames.taken(), answer.len());
  drop(frames);
  if ended {
    assert_eq!(client.handle_stream_fin(id), Ok(()));
  }
});

/// What a request stream gave the driver of part 7.
#[derive(Debug, PartialEq)]
enum Got {
  Head(Vec<(String, Vec<u8>)>),
  Trailers(Vec<(String, Vec<u8>)>),
  Data(Vec<u8>),
  TooLarge,
  Failed(H3Error),
}

/// Gives a server the request `stream` in pieces of `step` octets, and the octets of its
/// peer's QPACK encoder stream whenever the request waits for them, all of them at last.
/// What the connection does not take is given again.
fn in_pieces(limits: Limits, mut encoder: &[u8], stream: &[u8], step: usize) -> Vec<Got> {
  let mut scratch = [0u8; 4096];
  let mut server = Connection::<Server, General>::new(limits);
  let _ = server.start();
  while server.poll_transmit().is_some() {}
  let _ = server.handle_stream(StreamId::new(2), PEER_SETTINGS, &mut scratch);
  let _ = server.handle_stream(StreamId::new(6), &[0x02], &mut scratch);
  let id = StreamId::new(0);
  server.provide_stream(StreamRole::Request, id);
  let mut got = Vec::new();
  let (mut from, mut upto) = (0, 0);
  while from < stream.len() {
    if from == upto {
      upto = stream.len().min(upto + step);
    }
    if server.is_stream_blocked(id) {
      // One octet at a time, so that the table has the same entries in every run.
      let Some((next, rest)) = encoder.split_first() else {
        break;
      };
      encoder = rest;
      let _ = server.handle_stream(StreamId::new(6), &[*next], &mut scratch);
      continue;
    }
    let mut frames = server
      .handle_stream(id, &stream[from..upto], &mut scratch)
      .expect("a request that does not wait");
    loop {
      let fields = |head: &mut h3_proto::HeaderSet<'_>| {
        let mut fields = Vec::new();
        while let Ok(Some(field)) = head.next() {
          fields.push((field.name().to_owned(), field.value().to_vec()));
        }
        fields
      };
      match frames.next() {
        Ok(Some(Frame::Request(mut head))) => got.push(Got::Head(fields(&mut head))),
        Ok(Some(Frame::Trailers(mut head))) => got.push(Got::Trailers(fields(&mut head))),
        Ok(Some(Frame::Data(piece))) => {
          assert_eq!(&stream[from..upto][piece.place()], piece.payload());
          if let Some(Got::Data(body)) = got.last_mut() {
            body.extend_from_slice(piece.payload());
          } else {
            got.push(Got::Data(piece.payload().to_vec()));
          }
        }
        Ok(Some(Frame::HeadersTooLarge)) => got.push(Got::TooLarge),
        Ok(Some(_)) => panic!("a request has no other frames"),
        Ok(None) => break,
        Err(e) => {
          got.push(Got::Failed(e));
          return got;
        }
      }
    }
    from += frames.taken();
    drop(frames);
    assert!(from == upto || server.is_stream_blocked(id));
  }
  while let Some(event) = server.poll_event() {
    // The octets of the encoder stream are arbitrary too, and can fail the connection.
    assert!(matches!(
      event,
      Event::StreamUnblocked(_) | Event::ConnError(_)
    ));
  }
  got
}

/// One step of part 6 on stream `id` of either side. Returns how many octets it took.
fn halves<Ro: h3_proto::Role>(
  conn: &mut Connection<Ro, General>,
  step: u8,
  id: StreamId,
  code: u64,
  bytes: &[u8],
  scratch: &mut [u8],
) -> usize {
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
          return frames.taken();
        }
        Err(e) => assert_eq!(blocked, e == h3_proto::Error::Blocked),
      }
    }
    2 => conn.handle_stop_sending(id),
    3 => conn.stop_receiving(id, code),
    4 => {
      let _ = conn.start_data(id, bytes.len(), false);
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
  0
}
