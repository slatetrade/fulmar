//! Conformance tests for HTTP/2 stream states, stream-identifier bounds,
//! `RST_STREAM`, `GOAWAY`, and connection lifecycle semantics (RFC 9113
//! §§3.4, 4.1, 4.2, 4.3, 5.1, 5.1.1, 5.4, 6.2, 6.3, 6.4, 6.6, 6.8, 6.9, 7, 8.1).
#![cfg(any(feature = "alloc", feature = "std"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, DEFAULT_INITIAL_WINDOW_SIZE,
  DEFAULT_MAX_FRAME_SIZE, Error, Event, FRAME_HEADER_LEN, FrameHeader, FrameType, H2Error,
  HeaderField, Headers, InboundItem, InboundState, Limits, MAX_MAX_FRAME_SIZE, MAX_STREAM_ID,
  Priority, RawFrame, Role, Server, StreamId, StreamState,
  frame::{
    Flags, SETTING_MAX_CONCURRENT_STREAMS, SETTING_MAX_FRAME_SIZE, SETTING_NO_RFC7540_PRIORITIES,
    decode_frame, decode_header,
  },
};

struct SliceHeaders<'a>(&'a [(&'a [u8], &'a [u8])]);

impl Headers for SliceHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    for &(name, value) in self.0 {
      f(HeaderField::new(name, value));
    }
    Ok(())
  }
}

fn sid(raw: u32) -> StreamId {
  StreamId::new(raw).expect("valid 31-bit stream id")
}

/// Encodes a raw HTTP/2 frame with arbitrary type, flags, 32-bit stream field, and payload.
fn raw_frame(frame_type: u8, flags: u8, raw_stream_id: u32, payload: &[u8]) -> Vec<u8> {
  let len = payload.len();
  let mut out = Vec::with_capacity(FRAME_HEADER_LEN + len);
  out.push(((len >> 16) & 0xff) as u8);
  out.push(((len >> 8) & 0xff) as u8);
  out.push((len & 0xff) as u8);
  out.push(frame_type);
  out.push(flags);
  out.extend_from_slice(&raw_stream_id.to_be_bytes());
  out.extend_from_slice(payload);
  out
}

fn raw_settings(params: &[(u16, u32)]) -> Vec<u8> {
  let mut payload = Vec::with_capacity(params.len() * 6);
  for &(id, value) in params {
    payload.extend_from_slice(&id.to_be_bytes());
    payload.extend_from_slice(&value.to_be_bytes());
  }
  raw_frame(0x04, 0x00, 0, &payload)
}

fn raw_settings_ack() -> Vec<u8> {
  raw_frame(0x04, Flags::ACK, 0, &[])
}

fn raw_headers(stream: u32, block: &[u8], end_stream: bool, end_headers: bool) -> Vec<u8> {
  let mut flags = 0u8;
  if end_stream {
    flags |= Flags::END_STREAM;
  }
  if end_headers {
    flags |= Flags::END_HEADERS;
  }
  raw_frame(0x01, flags, stream, block)
}

fn raw_continuation(stream: u32, block: &[u8], end_headers: bool) -> Vec<u8> {
  let flags = if end_headers { Flags::END_HEADERS } else { 0 };
  raw_frame(0x09, flags, stream, block)
}

fn raw_data(stream: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
  let flags = if end_stream { Flags::END_STREAM } else { 0 };
  raw_frame(0x00, flags, stream, payload)
}

fn raw_priority(stream: u32, dependency: u32, weight: u8) -> Vec<u8> {
  let mut payload = [0u8; 5];
  payload[..4].copy_from_slice(&dependency.to_be_bytes());
  payload[4] = weight;
  raw_frame(0x02, 0x00, stream, &payload)
}

fn raw_rst_stream(stream: u32, code: u32) -> Vec<u8> {
  raw_frame(0x03, 0x00, stream, &code.to_be_bytes())
}

fn raw_push_promise(stream: u32, promised: u32, block: &[u8], end_headers: bool) -> Vec<u8> {
  let mut payload = Vec::with_capacity(4 + block.len());
  payload.extend_from_slice(&promised.to_be_bytes());
  payload.extend_from_slice(block);
  let flags = if end_headers { Flags::END_HEADERS } else { 0 };
  raw_frame(0x05, flags, stream, &payload)
}

fn raw_ping(opaque: [u8; 8], ack: bool) -> Vec<u8> {
  let flags = if ack { Flags::ACK } else { 0 };
  raw_frame(0x06, flags, 0, &opaque)
}

fn raw_goaway(last_stream: u32, code: u32) -> Vec<u8> {
  let mut payload = [0u8; 8];
  payload[..4].copy_from_slice(&last_stream.to_be_bytes());
  payload[4..8].copy_from_slice(&code.to_be_bytes());
  raw_frame(0x07, 0x00, 0, &payload)
}

fn raw_window_update(stream: u32, increment: u32) -> Vec<u8> {
  raw_frame(0x08, 0x00, stream, &increment.to_be_bytes())
}

fn hpack_push_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, value: usize) {
  let max_prefix = (1usize << prefix_bits) - 1;
  if value < max_prefix {
    out.push(first_mask | (value as u8));
    return;
  }
  out.push(first_mask | (max_prefix as u8));
  let mut rem = value - max_prefix;
  while rem >= 128 {
    out.push(((rem & 0x7f) as u8) | 0x80);
    rem >>= 7;
  }
  out.push(rem as u8);
}

fn hpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8], index: bool) {
  out.push(if index { 0x40 } else { 0x00 });
  hpack_push_int(out, 0x00, 7, name.len());
  out.extend_from_slice(name);
  hpack_push_int(out, 0x00, 7, value.len());
  out.extend_from_slice(value);
}

fn hpack_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut block = Vec::new();
  for &(name, value) in fields {
    hpack_literal(&mut block, name, value, false);
  }
  block
}

fn get_block() -> Vec<u8> {
  hpack_block(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.test"),
    (b":path", b"/resource"),
  ])
}

fn malformed_request_block() -> Vec<u8> {
  // Missing mandatory `:method` pseudo-header (RFC 9113 §8.3.1).
  hpack_block(&[
    (b":scheme", b"https"),
    (b":authority", b"example.test"),
    (b":path", b"/resource"),
  ])
}

fn status_block(code: &[u8]) -> Vec<u8> {
  hpack_block(&[(b":status", code)])
}

fn get_headers() -> SliceHeaders<'static> {
  SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.test"),
    (b":path", b"/resource"),
  ])
}

fn post_headers() -> SliceHeaders<'static> {
  SliceHeaders(&[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"example.test"),
    (b":path", b"/upload"),
  ])
}

fn ok_response_headers() -> SliceHeaders<'static> {
  SliceHeaders(&[(b":status", b"200")])
}

fn drain_tx<R: Role>(conn: &mut Connection<R>) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(tx) = conn.poll_transmit() {
    let len = tx.len();
    out.extend_from_slice(tx.bytes());
    conn.consume_transmit(len).expect("consume_transmit");
  }
  out
}

fn drain_events<R: Role>(conn: &mut Connection<R>) -> Vec<Event> {
  let mut out = Vec::new();
  while let Some(ev) = conn.poll_event() {
    out.push(ev);
  }
  out
}

fn parse_wire_frames(mut bytes: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
  let mut frames = Vec::new();
  while bytes.len() >= FRAME_HEADER_LEN {
    let hdr = decode_header(&bytes[..FRAME_HEADER_LEN]).expect("decode frame header");
    let len = hdr.length() as usize;
    assert!(
      bytes.len() >= FRAME_HEADER_LEN + len,
      "truncated wire frame"
    );
    frames.push((
      hdr,
      bytes[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec(),
    ));
    bytes = &bytes[FRAME_HEADER_LEN + len..];
  }
  assert!(bytes.is_empty(), "trailing partial bytes");
  frames
}

fn decode_goaways(mut wire: &[u8]) -> Vec<(StreamId, H2Error, Vec<u8>)> {
  let mut out = Vec::new();
  while !wire.is_empty() {
    let (consumed, raw) = decode_frame(wire, MAX_MAX_FRAME_SIZE).expect("decode wire frame");
    if let RawFrame::GoAway(ga) = raw {
      out.push((
        ga.last_stream_id(),
        ga.error_code(),
        ga.debug_data().to_vec(),
      ));
    }
    wire = &wire[consumed..];
  }
  out
}

fn rst_codes_for(wire: &[u8], target: StreamId) -> Vec<H2Error> {
  let mut out = Vec::new();
  for (hdr, payload) in parse_wire_frames(wire) {
    if hdr.frame_type() == FrameType::RstStream && hdr.stream_id() == target && payload.len() == 4 {
      let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
      out.push(H2Error::from_code(code));
    }
  }
  out
}

fn window_updates_for(wire: &[u8], target: StreamId) -> Vec<u32> {
  let mut out = Vec::new();
  for (hdr, payload) in parse_wire_frames(wire) {
    if hdr.frame_type() == FrameType::WindowUpdate
      && hdr.stream_id() == target
      && payload.len() == 4
    {
      let inc =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & MAX_STREAM_ID;
      out.push(inc);
    }
  }
  out
}

fn feed_all<R: Role, F: FnMut(InboundItem<'_>)>(
  conn: &mut Connection<R>,
  input: &[u8],
  mut on_item: F,
) -> Result<(), Error> {
  let mut pos = 0;
  while pos < input.len() {
    let n = conn.handle_bytes(&input[pos..], &mut on_item)?;
    pos += n;
    if n == 0 {
      break;
    }
  }
  Ok(())
}

fn open_client_with_limits(limits: Limits, peer_settings: &[(u16, u32)]) -> Connection<Client> {
  let mut client = Connection::<Client>::new(limits);
  client.start().expect("client start");
  let _ = drain_tx(&mut client);
  let mut wire = raw_settings(peer_settings);
  wire.extend_from_slice(&raw_settings_ack());
  feed_all(&mut client, &wire, |_| {}).expect("client handshake");
  let _ = drain_tx(&mut client);
  let _ = drain_events(&mut client);
  client
}

fn open_client() -> Connection<Client> {
  open_client_with_limits(Limits::for_client(), &[])
}

fn open_server_with_limits(limits: Limits, peer_settings: &[(u16, u32)]) -> Connection<Server> {
  let mut server = Connection::<Server>::new(limits);
  server.start().expect("server start");
  let _ = drain_tx(&mut server);
  let mut wire = Vec::from(CLIENT_CONNECTION_PREFACE);
  wire.extend_from_slice(&raw_settings(peer_settings));
  wire.extend_from_slice(&raw_settings_ack());
  feed_all(&mut server, &wire, |_| {}).expect("server handshake");
  let _ = drain_tx(&mut server);
  let _ = drain_events(&mut server);
  server
}

fn open_server() -> Connection<Server> {
  open_server_with_limits(Limits::for_server(), &[])
}

fn handshake_pair() -> (Connection<Client>, Connection<Server>) {
  let mut client = Connection::<Client>::new(Limits::for_client());
  let mut server = Connection::<Server>::new(Limits::for_server());
  client.start().expect("client start");
  server.start().expect("server start");
  for _ in 0..2 {
    let c_to_s = drain_tx(&mut client);
    feed_all(&mut server, &c_to_s, |_| {}).expect("c->s handshake");
    let s_to_c = drain_tx(&mut server);
    feed_all(&mut client, &s_to_c, |_| {}).expect("s->c handshake");
  }
  let _ = drain_events(&mut client);
  let _ = drain_events(&mut server);
  (client, server)
}

// =========================================================================
// RFC 9113 §3.4 / §5.4.1: Connection preface & post-fatal-error lifecycle
// =========================================================================

#[test]
fn server_invalid_client_preface_emits_goaway_protocol_error_and_closes() {
  // HTTP/1.1 request line instead of the 24-octet HTTP/2 client preface.
  {
    let mut server = Connection::<Server>::new(Limits::for_server());
    server.start().expect("server start");
    let _ = drain_tx(&mut server);

    let err = feed_all(
      &mut server,
      b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
      |_| {},
    )
    .expect_err("HTTP/1.1 request line must fail preface validation");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::ProtocolError));

    let wire = drain_tx(&mut server);
    assert_eq!(
      decode_goaways(&wire),
      [(StreamId::ZERO, H2Error::ProtocolError, Vec::new())]
    );
    assert!(server.is_shutdown_complete());
    let events = drain_events(&mut server);
    assert!(
      events
        .iter()
        .any(|ev| matches!(ev, Event::ConnError(ce) if ce.error_code() == H2Error::ProtocolError))
    );
  }

  // Partial valid preface prefix followed by a corrupted byte in a second chunk.
  {
    let mut server = Connection::<Server>::new(Limits::for_server());
    server.start().expect("server start");
    let _ = drain_tx(&mut server);

    let taken = server
      .handle_bytes(&CLIENT_CONNECTION_PREFACE[..10], |_| {})
      .expect("valid prefix chunk");
    assert_eq!(taken, 10);
    assert!(!server.is_closed());
    assert_eq!(server.inbound_state(), InboundState::InFrame);

    let mut bad_tail = CLIENT_CONNECTION_PREFACE[10..].to_vec();
    bad_tail[2] ^= 0xff;
    let err = server
      .handle_bytes(&bad_tail, |_| {})
      .expect_err("corrupted preface tail must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::ProtocolError));

    let wire = drain_tx(&mut server);
    assert_eq!(
      decode_goaways(&wire),
      [(StreamId::ZERO, H2Error::ProtocolError, Vec::new())]
    );
    assert!(server.is_shutdown_complete());
  }
}

#[test]
fn client_closing_before_preface_sends_no_goaway() {
  // Before start(), shutdown / GOAWAY APIs are rejected and queue zero bytes.
  {
    let mut client = Connection::<Client>::new(Limits::for_client());
    assert!(matches!(
      client.go_away(H2Error::NoError, b"closing-early"),
      Err(Error::InvalidState(_))
    ));
    assert!(matches!(
      client.begin_graceful_shutdown(*b"01234567"),
      Err(Error::InvalidState(_))
    ));
    assert!(matches!(
      client.finish_graceful_shutdown(),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    // Closing via transport EOF before start() produces no wire bytes at all.
    client
      .handle_eof()
      .expect("EOF before start closes cleanly");
    assert!(client.is_closed());
    assert!(client.poll_transmit().is_none());
    assert_eq!(client.go_away(H2Error::NoError, b""), Err(Error::Closed));
    assert!(client.poll_transmit().is_none());
  }

  // Closing via EOF after start() before transmitting does not append GOAWAY.
  {
    let mut client = Connection::<Client>::new(Limits::for_client());
    client.start().expect("client start");
    client.handle_eof().expect("EOF on clean boundary");
    assert!(client.is_closed());

    let wire = drain_tx(&mut client);
    let after_preface = wire
      .strip_prefix(CLIENT_CONNECTION_PREFACE)
      .expect("queued bytes begin with client preface");
    assert!(decode_goaways(after_preface).is_empty());
  }
}

#[test]
fn inbound_frames_after_fatal_protocol_error_are_rejected_without_callbacks() {
  // Server: fatal connection error followed by subsequent frames and trailing frames in same slice.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    let _ = drain_tx(&mut server);
    let _ = drain_events(&mut server);

    // Trigger fatal PROTOCOL_ERROR (PING on non-zero stream) with valid frames trailing in the same buffer.
    let mut fatal_and_trailing = raw_frame(0x06, 0x00, 1, &[0u8; 8]);
    fatal_and_trailing.extend_from_slice(&raw_data(1, b"late-data", true));
    fatal_and_trailing.extend_from_slice(&raw_headers(3, &get_block(), true, true));

    let mut callbacks = 0usize;
    let err = feed_all(&mut server, &fatal_and_trailing, |_| callbacks += 1)
      .expect_err("PING on stream 1 must fail connection");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert_eq!(callbacks, 0);
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(1), H2Error::ProtocolError, Vec::new())]
    );
    let _ = drain_events(&mut server);

    // Subsequent inbound frames are rejected with Error::Closed, zero callbacks, zero TX, zero events.
    for frame in [
      raw_data(1, b"more-data", true),
      raw_headers(5, &get_block(), true, true),
      raw_ping(*b"aftererr", false),
      raw_goaway(1, 0),
    ] {
      let mut cb = 0usize;
      assert_eq!(server.handle_bytes(&frame, |_| cb += 1), Err(Error::Closed));
      assert_eq!(cb, 0);
      assert!(server.poll_transmit().is_none());
      assert!(server.poll_event().is_none());
    }
  }

  // Client: fatal connection error followed by response HEADERS, DATA, and GOAWAY.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);

    // Unsolicited SETTINGS ACK triggers fatal PROTOCOL_ERROR.
    let mut fatal_and_trailing = raw_settings_ack();
    fatal_and_trailing.extend_from_slice(&raw_headers(
      s1.get(),
      &status_block(b"200"),
      false,
      true,
    ));
    fatal_and_trailing.extend_from_slice(&raw_data(s1.get(), b"body", true));

    let mut callbacks = 0usize;
    let err = feed_all(&mut client, &fatal_and_trailing, |_| callbacks += 1)
      .expect_err("unsolicited SETTINGS ACK must fail connection");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert_eq!(callbacks, 0);
    assert!(client.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut client)),
      [(StreamId::ZERO, H2Error::ProtocolError, Vec::new())]
    );
    let _ = drain_events(&mut client);

    for frame in [
      raw_headers(s1.get(), &status_block(b"200"), true, true),
      raw_data(s1.get(), b"after-close", true),
      raw_goaway(s1.get(), 0),
    ] {
      let mut cb = 0usize;
      assert_eq!(client.handle_bytes(&frame, |_| cb += 1), Err(Error::Closed));
      assert_eq!(cb, 0);
      assert!(client.poll_transmit().is_none());
      assert!(client.poll_event().is_none());
    }
  }
}

// =========================================================================
// RFC 9113 §5.1 / §5.1.1: Stream-ID monotonicity, skipping, PRIORITY & 31-bit cap
// =========================================================================

#[test]
fn malformed_opening_headers_still_advances_highest_peer_stream_id() {
  // Reusing the same stream ID after malformed opening HEADERS(END_STREAM) fails the connection.
  {
    let mut server = open_server();
    let mut rejected = false;
    feed_all(
      &mut server,
      &raw_headers(3, &malformed_request_block(), true, true),
      |item| {
        if matches!(
          item,
          InboundItem::HeadersRejected(ev)
            if ev.stream_id() == sid(3) && ev.error_code() == H2Error::ProtocolError
        ) {
          rejected = true;
        }
      },
    )
    .expect("malformed opening headers is stream-scoped");
    assert!(rejected);
    assert!(!server.is_closed());
    assert!(server.stream(sid(3)).is_none());
    assert_eq!(server.last_peer_stream_id(), sid(3));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut server), sid(3)),
      [H2Error::ProtocolError]
    );
    let _ = drain_events(&mut server);

    let err = feed_all(
      &mut server,
      &raw_headers(3, &get_block(), true, true),
      |_| {},
    )
    .expect_err("reusing rejected stream ID must fail connection");
    assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(3), H2Error::StreamClosed, Vec::new())]
    );
  }

  // Opening a lower skipped stream ID after malformed opening HEADERS (with or without END_STREAM)
  // triggers connection PROTOCOL_ERROR because last_peer_stream_id already advanced to 3.
  for end_stream in [true, false] {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(3, &malformed_request_block(), end_stream, true),
      |_| {},
    )
    .expect("malformed opening headers rejected at stream scope");
    assert_eq!(server.last_peer_stream_id(), sid(3));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut server), sid(3)),
      [H2Error::ProtocolError]
    );
    let _ = drain_events(&mut server);

    let err = feed_all(
      &mut server,
      &raw_headers(1, &get_block(), true, true),
      |_| {},
    )
    .expect_err("lower skipped stream ID must fail connection");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(3), H2Error::ProtocolError, Vec::new())]
    );
  }
}

#[test]
fn client_rejects_server_headers_on_implicitly_skipped_lower_stream_id() {
  for skipped_stream in [1u32, 3u32] {
    // With peer MAX_CONCURRENT_STREAMS = 1 and RFC 9218 enabled, prioritizing idle
    // stream 5 causes send_request() to open stream 5 directly, implicitly closing
    // skipped lower odd streams 1 and 3 (RFC 9113 §5.1.1).
    let mut client = open_client_with_limits(
      Limits::for_client(),
      &[
        (SETTING_MAX_CONCURRENT_STREAMS, 1),
        (SETTING_NO_RFC7540_PRIORITIES, 1),
      ],
    );
    client
      .send_priority_update(sid(5), Priority::new(1, false).expect("valid priority"))
      .expect("prioritize idle stream 5");
    let opened = client
      .send_request(&get_headers(), true)
      .expect("open prioritized stream 5");
    assert_eq!(opened, sid(5));
    assert_eq!(client.last_local_stream_id(), sid(5));
    let _ = drain_tx(&mut client);

    let err = feed_all(
      &mut client,
      &raw_headers(skipped_stream, &status_block(b"200"), true, true),
      |_| {},
    )
    .expect_err("server HEADERS on skipped lower stream must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(client.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut client)),
      [(StreamId::ZERO, H2Error::ProtocolError, Vec::new())]
    );
  }
}

#[test]
fn rfc7540_priority_for_higher_idle_stream_does_not_close_lower_streams() {
  // Server receiving PRIORITY for idle streams 5 and 9 still opens stream 3 (and then 5).
  {
    let mut server = open_server();
    feed_all(&mut server, &raw_priority(5, 0, 15), |_| {}).expect("PRIORITY(5)");
    feed_all(&mut server, &raw_priority(9, 5, 200), |_| {}).expect("PRIORITY(9)");
    assert_eq!(server.last_peer_stream_id(), StreamId::ZERO);
    assert!(server.poll_transmit().is_none());
    assert!(drain_events(&mut server).is_empty());

    let mut completed = Vec::new();
    feed_all(
      &mut server,
      &raw_headers(3, &get_block(), true, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item {
          completed.push(hc.stream_id());
        }
      },
    )
    .expect("HEADERS(3) after PRIORITY(5) must open cleanly");
    feed_all(
      &mut server,
      &raw_headers(5, &get_block(), true, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item {
          completed.push(hc.stream_id());
        }
      },
    )
    .expect("HEADERS(5) must also open cleanly");

    assert_eq!(completed, [sid(3), sid(5)]);
    assert_eq!(server.last_peer_stream_id(), sid(5));
    assert!(server.stream(sid(3)).is_some());
    assert!(server.stream(sid(5)).is_some());
  }

  // Client receiving PRIORITY for higher idle stream 5 can still open streams 1 and 3.
  {
    let mut client = open_client();
    feed_all(&mut client, &raw_priority(5, 0, 31), |_| {}).expect("client PRIORITY(5)");
    let s1 = client.send_request(&get_headers(), true).expect("open s1");
    let s3 = client.send_request(&get_headers(), true).expect("open s3");
    assert_eq!((s1, s3), (sid(1), sid(3)));
    let _ = drain_tx(&mut client);

    let mut completed = Vec::new();
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &status_block(b"200"), true, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item {
          completed.push(hc.stream_id());
        }
      },
    )
    .expect("response on s1");
    feed_all(
      &mut client,
      &raw_headers(s3.get(), &status_block(b"200"), true, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item {
          completed.push(hc.stream_id());
        }
      },
    )
    .expect("response on s3");
    assert_eq!(completed, [sid(1), sid(3)]);
  }
}

#[test]
fn peer_stream_id_stops_at_31bit_maximum_without_wrapping() {
  // Server: peer opens maximum odd 31-bit stream ID (2^31 - 1).
  let make_server_at_max = || {
    let mut server = open_server();
    let mut opened = false;
    feed_all(
      &mut server,
      &raw_headers(MAX_STREAM_ID, &get_block(), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == StreamId::MAX) {
          opened = true;
        }
      },
    )
    .expect("stream 2^31 - 1 must open cleanly");
    assert!(opened);
    assert_eq!(server.last_peer_stream_id(), StreamId::MAX);
    assert!(server.stream(StreamId::MAX).is_some());
    server
  };

  // Wrapped odd stream ID 1 and overflowed wire value 0x8000_0001 (reserved bit set -> 1).
  for next_raw in [1u32, 0x8000_0001u32] {
    let mut server = make_server_at_max();
    let err = feed_all(
      &mut server,
      &raw_headers(next_raw, &get_block(), true, true),
      |_| {},
    )
    .expect_err("further peer stream open past 2^31 - 1 must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(StreamId::MAX, H2Error::ProtocolError, Vec::new())]
    );
  }

  // Reusing 2^31 - 1 after it closes is also rejected with connection STREAM_CLOSED.
  {
    let mut server = make_server_at_max();
    server
      .send_response(StreamId::MAX, &ok_response_headers(), true)
      .expect("complete max stream");
    let _ = drain_tx(&mut server);
    let err = feed_all(
      &mut server,
      &raw_headers(MAX_STREAM_ID, &get_block(), true, true),
      |_| {},
    )
    .expect_err("reusing closed 2^31 - 1 must fail");
    assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(StreamId::MAX, H2Error::StreamClosed, Vec::new())]
    );
  }

  // Client (with push enabled): peer promises maximum even 31-bit stream ID (2^31 - 2).
  let max_even = MAX_STREAM_ID - 1;
  let make_client_at_max_even = || {
    let mut client = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let s1 = client.send_request(&get_headers(), false).expect("open s1");
    assert_eq!(s1, sid(1));
    let _ = drain_tx(&mut client);

    feed_all(
      &mut client,
      &raw_push_promise(1, max_even, &get_block(), true),
      |_| {},
    )
    .expect("promised stream 2^31 - 2 must be tracked cleanly");
    assert_eq!(client.last_peer_stream_id(), sid(max_even));
    assert!(!client.is_closed());
    assert_eq!(
      rst_codes_for(&drain_tx(&mut client), sid(max_even)),
      [H2Error::RefusedStream]
    );
    let _ = drain_events(&mut client);
    client
  };

  // Wrapped even ID 2, overflowed wire ID 0x8000_0000 (decodes to 0), and repeated 2^31 - 2.
  for next_promised in [2u32, 0x8000_0000u32, max_even] {
    let mut client = make_client_at_max_even();
    let err = feed_all(
      &mut client,
      &raw_push_promise(1, next_promised, &get_block(), true),
      |_| {},
    )
    .expect_err("further peer push past 2^31 - 2 must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(client.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut client)),
      [(sid(max_even), H2Error::ProtocolError, Vec::new())]
    );
  }
}

// =========================================================================
// RFC 9113 §5.1 / §6.2: Outbound response & trailer HEADERS state checks
// =========================================================================

#[test]
fn outbound_response_and_trailer_headers_refused_on_idle_half_closed_local_and_closed_streams() {
  let trailers = SliceHeaders(&[(b"x-digest", b"sha256")]);

  // Server checks: idle (odd & even), half-closed (local), and closed streams.
  {
    let mut server = open_server();

    // Unopened/idle client-parity (1) and server-parity (2) streams.
    for idle_id in [sid(1), sid(2)] {
      assert!(matches!(
        server.send_response(idle_id, &ok_response_headers(), true),
        Err(Error::InvalidState(_))
      ));
      assert!(matches!(
        server.send_trailers(idle_id, &trailers),
        Err(Error::InvalidState(_))
      ));
      assert!(server.poll_transmit().is_none());
    }

    // Half-closed (local) stream: client leaves request open, server sends final response with END_STREAM.
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    server
      .send_response(sid(1), &ok_response_headers(), true)
      .expect("response ending server half");
    let _ = drain_tx(&mut server);
    assert_eq!(
      server.stream(sid(1)).expect("s1 active").state(),
      StreamState::HalfClosedLocal
    );

    assert!(matches!(
      server.send_response(sid(1), &ok_response_headers(), true),
      Err(Error::InvalidState(_))
    ));
    assert!(matches!(
      server.send_trailers(sid(1), &trailers),
      Err(Error::InvalidState(_))
    ));
    assert!(server.poll_transmit().is_none());

    // Closed stream: client sends END_STREAM completing stream 1.
    feed_all(&mut server, &raw_data(1, b"", true), |_| {}).expect("close s1");
    assert!(server.stream(sid(1)).is_none());
    assert_eq!(
      server.send_response(sid(1), &ok_response_headers(), true),
      Err(Error::Closed)
    );
    assert_eq!(server.send_trailers(sid(1), &trailers), Err(Error::Closed));
    assert!(server.poll_transmit().is_none());
  }

  // Client checks: idle, half-closed (local), and closed streams for send_trailers.
  {
    let mut client = open_client();

    // Unopened/idle stream 1.
    assert!(matches!(
      client.send_trailers(sid(1), &trailers),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    // Half-closed (local) stream: GET with END_STREAM=true.
    let s1 = client.send_request(&get_headers(), true).expect("open s1");
    let _ = drain_tx(&mut client);
    assert_eq!(
      client.stream(s1).expect("s1 active").state(),
      StreamState::HalfClosedLocal
    );
    assert!(matches!(
      client.send_trailers(s1, &trailers),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    // Closed stream: server responds 200 with END_STREAM=true.
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &status_block(b"200"), true, true),
      |_| {},
    )
    .expect("close s1");
    assert!(client.stream(s1).is_none());
    assert_eq!(client.send_trailers(s1, &trailers), Err(Error::Closed));
    assert!(client.poll_transmit().is_none());
  }
}

// =========================================================================
// RFC 9113 §4.3 / §5.1 / §5.4.2 / §6.4 / §6.9: Racing frames after local RST_STREAM
// =========================================================================

#[test]
fn racing_data_and_headers_after_local_rst_keep_hpack_and_flow_control_without_dos_penalty() {
  // Part A: Direct local RST_STREAM (stream still inside closed-stream history).
  {
    let limits = Limits::for_server()
      .with_max_peer_stream_errors(1)
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("valid conn window")
      .with_connection_update_threshold(512);
    let mut server = open_server_with_limits(limits, &[]);

    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    server
      .reset_stream(sid(1), H2Error::Cancel)
      .expect("local reset s1");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut server), sid(1)),
      [H2Error::Cancel]
    );

    // Racing DATA on locally reset stream 1 is discarded without callback and refunds conn FC.
    let mut callbacks = 0usize;
    feed_all(&mut server, &raw_data(1, &[b'a'; 1_000], false), |_| {
      callbacks += 1
    })
    .expect("racing DATA must be absorbed cleanly");
    assert_eq!(callbacks, 0);
    assert_eq!(
      window_updates_for(&drain_tx(&mut server), StreamId::ZERO),
      [1_000]
    );
    assert_eq!(
      server.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );

    // Racing HEADERS/trailers inserting dynamic index 62 is discarded while updating HPACK table.
    let mut racing_block = Vec::new();
    hpack_literal(&mut racing_block, b"x-race-direct", b"val-direct", true);
    feed_all(
      &mut server,
      &raw_headers(1, &racing_block, true, true),
      |_| callbacks += 1,
    )
    .expect("racing HEADERS must be absorbed cleanly");
    // Additional racing DATA frames must also incur zero DoS penalty.
    feed_all(&mut server, &raw_data(1, &[b'z'; 512], false), |_| {
      callbacks += 1
    })
    .expect("second racing DATA");
    assert_eq!(callbacks, 0);
    assert!(drain_events(&mut server).is_empty());
    let _ = drain_tx(&mut server);

    // Subsequent stream 3 referencing dynamic index 62 (0x80 | 62) proves HPACK stayed synced.
    let mut s3_block = get_block();
    s3_block.push(0x80 | 62);
    let mut saw_indexed = false;
    let mut saw_complete = false;
    feed_all(
      &mut server,
      &raw_headers(3, &s3_block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == sid(3)
            && hf.field().name() == b"x-race-direct"
            && hf.field().value() == b"val-direct" =>
        {
          saw_indexed = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3) => {
          saw_complete = true;
        }
        _ => {}
      },
    )
    .expect("stream 3 using dynamic entry from racing HEADERS must decode");
    assert!(saw_indexed && saw_complete);

    // Confirm zero DoS penalty was charged: 1 genuine stream error still fits within budget 1.
    feed_all(
      &mut server,
      &raw_headers(5, &malformed_request_block(), true, true),
      |_| {},
    )
    .expect("single genuine stream error stays within max_peer_stream_errors=1");
    assert!(!server.is_closed());
    assert_eq!(
      rst_codes_for(&drain_tx(&mut server), sid(5)),
      [H2Error::ProtocolError]
    );
  }

  // Part B: After evicting stream 1 from the 64-entry closed-stream history (65 local resets).
  {
    let limits = Limits::for_server()
      .with_max_peer_stream_errors(1)
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("valid conn window")
      .with_connection_update_threshold(512);
    let mut server = open_server_with_limits(limits, &[]);

    for i in 0u32..65 {
      let id = 2 * i + 1;
      feed_all(
        &mut server,
        &raw_headers(id, &get_block(), false, true),
        |_| {},
      )
      .expect("open stream");
      server
        .reset_stream(sid(id), H2Error::Cancel)
        .expect("local reset");
      let _ = drain_tx(&mut server);
    }
    let _ = drain_events(&mut server);

    // Racing DATA on evicted stream 1 is absorbed and credits connection flow control.
    let mut callbacks = 0usize;
    feed_all(&mut server, &raw_data(1, &[b'b'; 512], false), |_| {
      callbacks += 1
    })
    .expect("racing DATA on evicted reset stream");
    assert_eq!(callbacks, 0);
    assert_eq!(
      window_updates_for(&drain_tx(&mut server), StreamId::ZERO),
      [512]
    );
    assert_eq!(
      server.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );

    // Racing HEADERS on evicted stream 1 inserts dynamic index 62 without callbacks or errors.
    let mut evicted_block = Vec::new();
    hpack_literal(&mut evicted_block, b"x-race-evicted", b"val-evicted", true);
    feed_all(
      &mut server,
      &raw_headers(1, &evicted_block, true, true),
      |_| callbacks += 1,
    )
    .expect("racing HEADERS on evicted reset stream");
    feed_all(&mut server, &raw_data(1, &[b'c'; 512], true), |_| {
      callbacks += 1
    })
    .expect("additional racing DATA on evicted reset stream");
    assert_eq!(callbacks, 0);
    assert!(drain_events(&mut server).is_empty());
    let _ = drain_tx(&mut server);

    // Stream 131 referencing dynamic index 62 proves HPACK remained synchronized after eviction.
    let mut next_block = get_block();
    next_block.push(0x80 | 62);
    let mut saw_indexed = false;
    let mut saw_complete = false;
    feed_all(
      &mut server,
      &raw_headers(131, &next_block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == sid(131)
            && hf.field().name() == b"x-race-evicted"
            && hf.field().value() == b"val-evicted" =>
        {
          saw_indexed = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(131) => {
          saw_complete = true;
        }
        _ => {}
      },
    )
    .expect("stream 131 must decode HPACK entry inserted by evicted-stream racing HEADERS");
    assert!(saw_indexed && saw_complete);

    // Verify zero DoS penalty was recorded for evicted racing frames.
    feed_all(
      &mut server,
      &raw_headers(133, &malformed_request_block(), true, true),
      |_| {},
    )
    .expect("one genuine stream error still fits budget 1");
    assert!(!server.is_closed());
    assert_eq!(
      rst_codes_for(&drain_tx(&mut server), sid(133)),
      [H2Error::ProtocolError]
    );
  }
}

#[test]
fn local_rst_mid_continuation_consumes_remaining_fragments_with_hpack_synced() {
  // Server: local reset between partial trailing HEADERS and its CONTINUATION.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");

    let mut trailer_block = Vec::new();
    hpack_literal(&mut trailer_block, b"x-split-srv", b"synced-srv", true);
    let split = trailer_block.len() / 2;

    feed_all(
      &mut server,
      &raw_headers(1, &trailer_block[..split], true, false),
      |_| {},
    )
    .expect("partial HEADERS without END_HEADERS");
    assert_eq!(server.inbound_state(), InboundState::InFieldBlock(sid(1)));

    server
      .reset_stream(sid(1), H2Error::Cancel)
      .expect("local reset mid-CONTINUATION");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut server), sid(1)),
      [H2Error::Cancel]
    );

    let mut callbacks = 0usize;
    feed_all(
      &mut server,
      &raw_continuation(1, &trailer_block[split..], true),
      |_| callbacks += 1,
    )
    .expect("remaining CONTINUATION fragment must be consumed cleanly");
    assert_eq!(callbacks, 0);
    assert_eq!(server.inbound_state(), InboundState::Boundary);
    assert!(!server.is_closed());
    assert!(drain_events(&mut server).is_empty());

    // Stream 3 references dynamic index 62 from the discarded split block.
    let mut req3 = get_block();
    req3.push(0x80 | 62);
    let mut saw_field = false;
    let mut saw_done = false;
    feed_all(
      &mut server,
      &raw_headers(3, &req3, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == sid(3)
            && hf.field().name() == b"x-split-srv"
            && hf.field().value() == b"synced-srv" =>
        {
          saw_field = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3) => saw_done = true,
        _ => {}
      },
    )
    .expect("follow-up stream must decode dynamic table entry");
    assert!(saw_field && saw_done);
  }

  // Client: local reset between partial response HEADERS and its CONTINUATION.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("open s1");
    let _ = drain_tx(&mut client);

    let mut resp_block = status_block(b"200");
    hpack_literal(&mut resp_block, b"x-split-cli", b"synced-cli", true);
    let split = resp_block.len() / 2;

    feed_all(
      &mut client,
      &raw_headers(s1.get(), &resp_block[..split], true, false),
      |_| {},
    )
    .expect("partial response HEADERS");
    assert_eq!(client.inbound_state(), InboundState::InFieldBlock(s1));

    client
      .reset_stream(s1, H2Error::Cancel)
      .expect("client local reset mid-CONTINUATION");
    assert_eq!(rst_codes_for(&drain_tx(&mut client), s1), [H2Error::Cancel]);

    let mut callbacks = 0usize;
    feed_all(
      &mut client,
      &raw_continuation(s1.get(), &resp_block[split..], true),
      |_| callbacks += 1,
    )
    .expect("remaining response CONTINUATION must be consumed cleanly");
    assert_eq!(callbacks, 0);
    assert_eq!(client.inbound_state(), InboundState::Boundary);
    assert!(!client.is_closed());
    assert!(drain_events(&mut client).is_empty());

    let s3 = client.send_request(&get_headers(), true).expect("open s3");
    let _ = drain_tx(&mut client);
    let mut resp3 = status_block(b"200");
    resp3.push(0x80 | 62);
    let mut saw_field = false;
    let mut saw_done = false;
    feed_all(
      &mut client,
      &raw_headers(s3.get(), &resp3, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == s3
            && hf.field().name() == b"x-split-cli"
            && hf.field().value() == b"synced-cli" =>
        {
          saw_field = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s3 => saw_done = true,
        _ => {}
      },
    )
    .expect("stream 3 response must decode synced HPACK entry");
    assert!(saw_field && saw_done);
  }
}

// =========================================================================
// RFC 9113 §5.4.2 / §6.4 / §7: Outbound RST_STREAM error codes & refusal rules
// =========================================================================

#[test]
fn outbound_rst_stream_with_unknown_error_code_preserves_code_and_keeps_connection_alive() {
  // Client sends unknown 32-bit error code 0x1357_9bdf.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), false).expect("open s1");
    let _ = drain_tx(&mut client);

    let custom_code = 0x1357_9bdfu32;
    client
      .reset_stream(s1, H2Error::Unknown(custom_code))
      .expect("reset with unknown code");
    assert!(client.stream(s1).is_none());
    assert_eq!(client.active_local_streams(), 0);
    assert!(!client.is_closed());

    let wire = drain_tx(&mut client);
    let (consumed, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("decode RST_STREAM");
    assert_eq!(consumed, wire.len());
    let RawFrame::RstStream(rf) = raw else {
      panic!("expected RST_STREAM, got {raw:?}");
    };
    assert_eq!(rf.stream_id(), s1);
    assert_eq!(rf.error_code(), H2Error::Unknown(custom_code));
    assert_eq!(&wire[FRAME_HEADER_LEN..], &custom_code.to_be_bytes());

    // Connection remains usable on a follow-up stream.
    let s3 = client.send_request(&get_headers(), true).expect("open s3");
    let _ = drain_tx(&mut client);
    let mut completed = false;
    feed_all(
      &mut client,
      &raw_headers(s3.get(), &status_block(b"200"), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s3) {
          completed = true;
        }
      },
    )
    .expect("follow-up response succeeds");
    assert!(completed);
  }

  // Server sends unknown 32-bit error code 0xdead_beef.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");

    let custom_code = 0xdead_beefu32;
    server
      .reset_stream(sid(1), H2Error::Unknown(custom_code))
      .expect("server reset with unknown code");
    assert!(server.stream(sid(1)).is_none());
    assert_eq!(server.active_peer_streams(), 0);
    assert!(!server.is_closed());

    let wire = drain_tx(&mut server);
    let (consumed, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("decode RST_STREAM");
    assert_eq!(consumed, wire.len());
    let RawFrame::RstStream(rf) = raw else {
      panic!("expected RST_STREAM, got {raw:?}");
    };
    assert_eq!(rf.stream_id(), sid(1));
    assert_eq!(rf.error_code(), H2Error::Unknown(custom_code));
    assert_eq!(&wire[FRAME_HEADER_LEN..], &custom_code.to_be_bytes());

    // Connection remains usable on stream 3.
    feed_all(
      &mut server,
      &raw_headers(3, &get_block(), true, true),
      |_| {},
    )
    .expect("open s3");
    server
      .send_response(sid(3), &ok_response_headers(), true)
      .expect("respond s3");
    assert!(!drain_tx(&mut server).is_empty());
  }
}

#[test]
fn no_rst_stream_sent_for_idle_failed_open_closed_or_peer_reset_streams() {
  // Client side: idle, failed-open (invalid headers & concurrency cap), peer-reset,
  // already-closed (END_STREAM), and already locally-reset streams.
  {
    let mut client =
      open_client_with_limits(Limits::for_client(), &[(SETTING_MAX_CONCURRENT_STREAMS, 1)]);

    // 1. Idle stream before any open.
    assert!(matches!(
      client.reset_stream(sid(1), H2Error::Cancel),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    // 2. Failed-open due to invalid request headers (missing `:method`).
    let bad_req = SliceHeaders(&[
      (b":scheme", b"https"),
      (b":authority", b"example.test"),
      (b":path", b"/"),
    ]);
    assert!(matches!(
      client.send_request(&bad_req, true),
      Err(Error::InvalidHeaders(_))
    ));
    assert_eq!(client.last_local_stream_id(), StreamId::ZERO);
    assert!(client.poll_transmit().is_none());
    assert!(matches!(
      client.reset_stream(sid(1), H2Error::Cancel),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    // 3. Failed-open due to peer MAX_CONCURRENT_STREAMS = 1.
    let s1 = client.send_request(&get_headers(), false).expect("open s1");
    assert_eq!(s1, sid(1));
    let _ = drain_tx(&mut client);
    assert_eq!(
      client.send_request(&get_headers(), true),
      Err(Error::MaxConcurrentStreams)
    );
    assert!(client.poll_transmit().is_none());
    assert!(matches!(
      client.reset_stream(sid(3), H2Error::Cancel),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    // 4. Peer-reset stream (both before and after poll_event drains Event::RstStream).
    feed_all(
      &mut client,
      &raw_rst_stream(s1.get(), H2Error::Cancel.code()),
      |_| {},
    )
    .expect("peer RST_STREAM(1)");
    assert_eq!(client.reset_stream(s1, H2Error::Cancel), Err(Error::Closed));
    assert!(client.poll_transmit().is_none());
    let _ = drain_events(&mut client);
    assert_eq!(client.reset_stream(s1, H2Error::Cancel), Err(Error::Closed));
    assert!(client.poll_transmit().is_none());

    // 5. Already-closed stream via normal END_STREAM in both directions.
    let s3 = client.send_request(&get_headers(), true).expect("open s3");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_headers(s3.get(), &status_block(b"200"), true, true),
      |_| {},
    )
    .expect("close s3");
    assert_eq!(client.reset_stream(s3, H2Error::Cancel), Err(Error::Closed));
    assert!(client.poll_transmit().is_none());

    // 6. Second reset on an already locally-reset stream emits nothing.
    let s5 = client.send_request(&get_headers(), false).expect("open s5");
    let _ = drain_tx(&mut client);
    client
      .reset_stream(s5, H2Error::Cancel)
      .expect("first local reset");
    let _ = drain_tx(&mut client);
    assert_eq!(client.reset_stream(s5, H2Error::Cancel), Err(Error::Closed));
    assert!(client.poll_transmit().is_none());
  }

  // Server side: idle, failed-open, peer-reset, and already-closed streams.
  {
    let mut server = open_server();

    // 1. Idle stream.
    assert!(matches!(
      server.reset_stream(sid(1), H2Error::Cancel),
      Err(Error::InvalidState(_))
    ));
    assert!(server.poll_transmit().is_none());

    // 2. Failed-open stream (malformed opening HEADERS already rejected by server).
    feed_all(
      &mut server,
      &raw_headers(1, &malformed_request_block(), true, true),
      |_| {},
    )
    .expect("malformed opening HEADERS rejected");
    let _ = drain_tx(&mut server);
    let _ = drain_events(&mut server);
    assert_eq!(
      server.reset_stream(sid(1), H2Error::Cancel),
      Err(Error::Closed)
    );
    assert!(server.poll_transmit().is_none());

    // 3. Peer-reset stream.
    feed_all(
      &mut server,
      &raw_headers(3, &get_block(), false, true),
      |_| {},
    )
    .expect("open s3");
    feed_all(
      &mut server,
      &raw_rst_stream(3, H2Error::Cancel.code()),
      |_| {},
    )
    .expect("peer RST_STREAM(3)");
    assert_eq!(
      server.reset_stream(sid(3), H2Error::Cancel),
      Err(Error::Closed)
    );
    assert!(server.poll_transmit().is_none());
    let _ = drain_events(&mut server);

    // 4. Already-closed stream via END_STREAM.
    feed_all(
      &mut server,
      &raw_headers(5, &get_block(), true, true),
      |_| {},
    )
    .expect("open s5");
    server
      .send_response(sid(5), &ok_response_headers(), true)
      .expect("close s5");
    let _ = drain_tx(&mut server);
    assert_eq!(
      server.reset_stream(sid(5), H2Error::Cancel),
      Err(Error::Closed)
    );
    assert!(server.poll_transmit().is_none());
  }
}

#[test]
fn peer_rst_stream_cancel_on_half_closed_remote_with_queued_trailers_closes_cleanly() {
  let trailers = SliceHeaders(&[(b"x-final", b"checksum")]);

  // Server: stream 1 is HalfClosedRemote; server queues END_STREAM trailers and then receives
  // peer RST_STREAM(CANCEL) before the queued trailers leave TX.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), true, true),
      |_| {},
    )
    .expect("open s1");
    assert_eq!(
      server.stream(sid(1)).expect("s1").state(),
      StreamState::HalfClosedRemote
    );
    server
      .send_response(sid(1), &ok_response_headers(), false)
      .expect("send response headers");
    let _ = drain_tx(&mut server);
    assert_eq!(
      server.stream(sid(1)).expect("s1").state(),
      StreamState::HalfClosedRemote
    );

    // Queue END_STREAM trailers WITHOUT draining TX yet.
    server
      .send_trailers(sid(1), &trailers)
      .expect("queue response trailers");

    feed_all(
      &mut server,
      &raw_rst_stream(1, H2Error::Cancel.code()),
      |_| {},
    )
    .expect("RST_STREAM(CANCEL) after queued trailers must close cleanly");

    assert!(server.stream(sid(1)).is_none());
    assert_eq!(server.active_peer_streams(), 0);
    assert!(!server.is_closed());
    assert!(drain_events(&mut server).is_empty());

    // The queued trailers frame remains intact in TX (keeping HPACK synced).
    let tx = drain_tx(&mut server);
    let frames = parse_wire_frames(&tx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::Headers);
    assert_eq!(frames[0].0.stream_id(), sid(1));
    assert!(frames[0].0.flags().contains(Flags::END_STREAM));
    assert!(frames[0].0.flags().contains(Flags::END_HEADERS));

    // Connection continues serving subsequent streams normally.
    feed_all(
      &mut server,
      &raw_headers(3, &get_block(), true, true),
      |_| {},
    )
    .expect("open s3");
    assert!(server.stream(sid(3)).is_some());
  }

  // Client: stream 1 is HalfClosedRemote (server already sent 200+END_STREAM); client queues
  // END_STREAM trailers and receives peer RST_STREAM(CANCEL) before draining TX.
  {
    let mut client = open_client();
    let s1 = client
      .send_request(&post_headers(), false)
      .expect("open s1");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &status_block(b"200"), true, true),
      |_| {},
    )
    .expect("server closes its half");
    assert_eq!(
      client.stream(s1).expect("s1").state(),
      StreamState::HalfClosedRemote
    );

    client
      .send_trailers(s1, &trailers)
      .expect("queue request trailers");

    feed_all(
      &mut client,
      &raw_rst_stream(s1.get(), H2Error::Cancel.code()),
      |_| {},
    )
    .expect("RST_STREAM(CANCEL) on client HalfClosedRemote stream closes cleanly");

    assert!(client.stream(s1).is_none());
    assert_eq!(client.active_local_streams(), 0);
    assert!(!client.is_closed());
    assert!(drain_events(&mut client).is_empty());

    let tx = drain_tx(&mut client);
    let frames = parse_wire_frames(&tx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::Headers);
    assert_eq!(frames[0].0.stream_id(), s1);
    assert!(frames[0].0.flags().contains(Flags::END_STREAM));
  }
}

// =========================================================================
// RFC 9113 §8.1: Client rejects DATA before final response HEADERS
// =========================================================================

#[test]
fn client_rejects_data_before_response_headers_with_stream_protocol_error() {
  let cases: [(bool, &[u8], bool); 3] = [
    (false, b"premature-body", false),
    (true, b"premature-body", true),
    (true, b"", true),
  ];
  for (req_end_stream, payload, data_end_stream) in cases {
    let mut client = open_client();
    let s1 = client
      .send_request(&get_headers(), req_end_stream)
      .expect("open s1");
    let _ = drain_tx(&mut client);

    let mut data_callbacks = 0usize;
    feed_all(
      &mut client,
      &raw_data(s1.get(), payload, data_end_stream),
      |item| {
        if matches!(item, InboundItem::Data(_)) {
          data_callbacks += 1;
        }
      },
    )
    .expect("premature DATA must be stream-scoped, not fatal");

    assert_eq!(data_callbacks, 0);
    assert!(!client.is_closed());
    assert!(client.stream(s1).is_none());

    let tx = drain_tx(&mut client);
    assert_eq!(rst_codes_for(&tx, s1), [H2Error::ProtocolError]);
    assert!(decode_goaways(&tx).is_empty());

    let events = drain_events(&mut client);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::StreamError(se)
        if se.stream_id() == s1 && se.error_code() == H2Error::ProtocolError
    )));
    assert_eq!(client.active_local_streams(), 0);

    // Connection remains open and completes a subsequent request cleanly.
    let s3 = client.send_request(&get_headers(), true).expect("open s3");
    let _ = drain_tx(&mut client);
    let mut body = Vec::new();
    let mut done = false;
    let mut resp = raw_headers(s3.get(), &status_block(b"200"), false, true);
    resp.extend_from_slice(&raw_data(s3.get(), b"ok", true));
    feed_all(&mut client, &resp, |item| {
      if let InboundItem::Data(d) = item
        && d.stream_id() == s3
      {
        body.extend_from_slice(d.payload());
        if d.end_stream() {
          done = true;
        }
      }
    })
    .expect("subsequent stream succeeds");
    assert_eq!(body, b"ok");
    assert!(done);
  }
}

#[test]
fn client_rejects_data_after_interim_1xx_without_final_headers() {
  type InterimCase<'a> = (&'a [u8], u16, &'a [(&'a [u8], &'a [u8])]);
  let cases: [InterimCase<'_>; 2] = [
    (b"100", 100, &[]),
    (b"103", 103, &[(b"link", b"</app.css>; rel=preload")]),
  ];
  for (status_bytes, status_code, extra_headers) in cases {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("open s1");
    let _ = drain_tx(&mut client);

    let mut interim_block = status_block(status_bytes);
    for &(name, value) in extra_headers {
      hpack_literal(&mut interim_block, name, value, false);
    }

    let mut saw_interim = false;
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &interim_block, false, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item
          && hc.stream_id() == s1
          && hc.meta().status_code() == Some(status_code)
          && hc.meta().is_interim()
          && !hc.end_stream()
          && !hc.is_trailers()
        {
          saw_interim = true;
        }
      },
    )
    .expect("1xx interim response accepted");
    assert!(saw_interim);
    assert!(client.stream(s1).is_some());

    // DATA without an intervening final non-1xx HEADERS frame triggers RST_STREAM(PROTOCOL_ERROR).
    let mut data_callbacks = 0usize;
    feed_all(
      &mut client,
      &raw_data(s1.get(), b"body-after-1xx", false),
      |item| {
        if matches!(item, InboundItem::Data(_)) {
          data_callbacks += 1;
        }
      },
    )
    .expect("DATA after 1xx must be stream-scoped");

    assert_eq!(data_callbacks, 0);
    assert!(!client.is_closed());
    assert!(client.stream(s1).is_none());

    let tx = drain_tx(&mut client);
    assert_eq!(rst_codes_for(&tx, s1), [H2Error::ProtocolError]);
    assert!(decode_goaways(&tx).is_empty());

    let events = drain_events(&mut client);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::StreamError(se)
        if se.stream_id() == s1 && se.error_code() == H2Error::ProtocolError
    )));
    assert_eq!(client.active_local_streams(), 0);

    // Follow-up request succeeds on the same connection.
    let s3 = client.send_request(&get_headers(), true).expect("open s3");
    let _ = drain_tx(&mut client);
    let mut completed = false;
    feed_all(
      &mut client,
      &raw_headers(s3.get(), &status_block(b"200"), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s3) {
          completed = true;
        }
      },
    )
    .expect("follow-up request succeeds");
    assert!(completed);
  }
}

// =========================================================================
// RFC 9113 §4.1 / §5.1 / §6.6: Combined adversarial server wire sequence
// =========================================================================

#[test]
fn server_handles_adversarial_sequence_of_unknown_headers_rst_and_push_promise_cleanly() {
  // Sequence A: unknown extension frames + HEADERS(1) + peer RST_STREAM(1) + post-reset HEADERS(1)
  // + client-sent PUSH_PROMISE(1 -> 2), fed both as a single slice and 1 octet at a time.
  let mut wire_a = Vec::new();
  wire_a.extend_from_slice(&raw_frame(0xfe, 0xff, 0, b"ext-conn"));
  wire_a.extend_from_slice(&raw_frame(0xee, 0x05, 1, b"ext-idle"));
  wire_a.extend_from_slice(&raw_headers(1, &get_block(), false, true));
  wire_a.extend_from_slice(&raw_rst_stream(1, H2Error::Cancel.code()));
  wire_a.extend_from_slice(&raw_headers(1, &get_block(), true, true));
  wire_a.extend_from_slice(&raw_push_promise(1, 2, &get_block(), true));

  for chunk_size in [wire_a.len(), 1usize] {
    let mut server = open_server();
    let mut opened_s1 = false;
    let mut final_err = None;
    for chunk in wire_a.chunks(chunk_size) {
      if let Err(err) = feed_all(&mut server, chunk, |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1)) {
          opened_s1 = true;
        }
      }) {
        final_err = Some(err);
        break;
      }
    }
    assert!(opened_s1);
    assert_eq!(final_err, Some(Error::Protocol(H2Error::StreamClosed)));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(1), H2Error::StreamClosed, Vec::new())]
    );
    assert!(server.is_shutdown_complete());
  }

  // Sequence B: unknown frame + HEADERS(1) + local reset(1) + racing post-reset HEADERS(1)
  // + HEADERS(3) + client-sent PUSH_PROMISE(3 -> 2), exercising the PUSH_PROMISE termination path.
  {
    let mut server = open_server();
    feed_all(&mut server, &raw_frame(0xfe, 0x01, 0, b"ext"), |_| {}).expect("unknown frame");
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    server
      .reset_stream(sid(1), H2Error::Cancel)
      .expect("local reset s1");
    let _ = drain_tx(&mut server);

    let mut tail = Vec::new();
    tail.extend_from_slice(&raw_headers(1, &get_block(), true, true));
    tail.extend_from_slice(&raw_headers(3, &get_block(), false, true));
    tail.extend_from_slice(&raw_push_promise(3, 2, &get_block(), true));

    let err = feed_all(&mut server, &tail, |_| {})
      .expect_err("client-sent PUSH_PROMISE to server must fail with PROTOCOL_ERROR");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(3), H2Error::ProtocolError, Vec::new())]
    );
    assert!(server.is_shutdown_complete());
  }
}

// =========================================================================
// RFC 9113 §4.2 / §6.4 / §6.8 / §6.9: GOAWAY framing, draining & error handling
// =========================================================================

#[test]
fn outbound_goaway_rejects_debug_data_exceeding_peer_max_frame_size() {
  let default_max_debug = (DEFAULT_MAX_FRAME_SIZE as usize) - 8;

  // Server & Client with default peer SETTINGS_MAX_FRAME_SIZE (16_384).
  {
    let mut server = open_server();
    let too_large = vec![b'x'; default_max_debug + 1];
    assert!(matches!(
      server.go_away(H2Error::NoError, &too_large),
      Err(Error::InvalidState(_))
    ));
    assert!(!server.is_going_away());
    assert!(server.poll_transmit().is_none());

    let exact_fit = vec![b'd'; default_max_debug];
    server
      .go_away(H2Error::NoError, &exact_fit)
      .expect("debug data fitting exactly in peer max_frame_size must succeed");
    let wire = drain_tx(&mut server);
    let frames = parse_wire_frames(&wire);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::GoAway);
    assert_eq!(frames[0].0.length(), DEFAULT_MAX_FRAME_SIZE);
    assert_eq!(
      decode_goaways(&wire),
      [(StreamId::ZERO, H2Error::NoError, exact_fit)]
    );
  }

  {
    let mut client = open_client();
    let too_large = vec![b'y'; default_max_debug + 1];
    assert!(matches!(
      client.go_away(H2Error::EnhanceYourCalm, &too_large),
      Err(Error::InvalidState(_))
    ));
    assert!(!client.is_going_away());
    assert!(client.poll_transmit().is_none());

    let exact_fit = vec![b'c'; default_max_debug];
    client
      .go_away(H2Error::EnhanceYourCalm, &exact_fit)
      .expect("exact boundary must succeed on client");
    let wire = drain_tx(&mut client);
    assert_eq!(
      decode_goaways(&wire),
      [(StreamId::ZERO, H2Error::EnhanceYourCalm, exact_fit)]
    );
  }

  // Raised peer SETTINGS_MAX_FRAME_SIZE (20_000): boundary shifts to 19_992.
  {
    let raised_frame_size = 20_000u32;
    let raised_max_debug = (raised_frame_size as usize) - 8;
    let mut server = open_server_with_limits(
      Limits::for_server().with_max_outbound_octets(32_768),
      &[(SETTING_MAX_FRAME_SIZE, raised_frame_size)],
    );

    let too_large = vec![b'z'; raised_max_debug + 1];
    assert!(matches!(
      server.go_away(H2Error::NoError, &too_large),
      Err(Error::InvalidState(_))
    ));
    assert!(!server.is_going_away());
    assert!(server.poll_transmit().is_none());

    let exact_fit = vec![b'r'; raised_max_debug];
    server
      .go_away(H2Error::NoError, &exact_fit)
      .expect("raised max_frame_size exact boundary must succeed");
    let wire = drain_tx(&mut server);
    let frames = parse_wire_frames(&wire);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.length(), raised_frame_size);
    assert_eq!(
      decode_goaways(&wire),
      [(StreamId::ZERO, H2Error::NoError, exact_fit)]
    );
  }
}

#[test]
fn server_receiving_client_goaway_zero_preserves_and_completes_client_streams() {
  let mut server = open_server();
  feed_all(
    &mut server,
    &raw_headers(1, &get_block(), false, true),
    |_| {},
  )
  .expect("open s1");
  feed_all(
    &mut server,
    &raw_headers(3, &get_block(), true, true),
    |_| {},
  )
  .expect("open s3");
  assert_eq!(server.active_peer_streams(), 2);

  // Client sends GOAWAY(last_stream_id = 0, NO_ERROR).
  let mut saw_goaway_item = false;
  feed_all(
    &mut server,
    &raw_goaway(0, H2Error::NoError.code()),
    |item| {
      if let InboundItem::GoAway(ga) = item
        && ga.last_stream_id() == StreamId::ZERO
        && ga.error_code() == H2Error::NoError
      {
        saw_goaway_item = true;
      }
    },
  )
  .expect("client GOAWAY(0) accepted");
  assert!(saw_goaway_item);
  assert_eq!(server.peer_goaway_last_stream_id(), Some(StreamId::ZERO));
  assert!(server.is_going_away());
  assert!(!server.is_closed());

  // Neither open client stream is terminated and no StreamGoAway event is emitted.
  assert!(server.stream(sid(1)).is_some());
  assert!(server.stream(sid(3)).is_some());
  assert_eq!(server.active_peer_streams(), 2);
  let events = drain_events(&mut server);
  assert!(events.iter().any(|ev| matches!(
    ev,
    Event::GoAway(ga)
      if ga.last_stream_id() == StreamId::ZERO && ga.error_code() == H2Error::NoError
  )));
  assert!(!events.iter().any(Event::is_stream_go_away));

  // Stream 1 still receives request DATA and completes its response.
  let mut req_body = Vec::new();
  feed_all(&mut server, &raw_data(1, b"client-body", true), |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == sid(1)
    {
      req_body.extend_from_slice(d.payload());
    }
  })
  .expect("DATA on s1 after client GOAWAY(0)");
  assert_eq!(req_body, b"client-body");

  server
    .send_response(sid(1), &ok_response_headers(), false)
    .expect("s1 response headers");
  let _ = drain_tx(&mut server);
  let data_start = server
    .start_data(sid(1), 4, true)
    .expect("s1 response DATA");
  assert_eq!(data_start.len(), 4);
  assert!(data_start.end_stream());
  assert!(server.stream(sid(1)).is_none());

  // Stream 3 completes its response.
  server
    .send_response(sid(3), &ok_response_headers(), true)
    .expect("s3 response");
  let _ = drain_tx(&mut server);
  assert!(server.stream(sid(3)).is_none());

  // Server can also still accept and complete a client-initiated stream 5 after client GOAWAY(0).
  let mut s5_opened = false;
  feed_all(
    &mut server,
    &raw_headers(5, &get_block(), true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(5)) {
        s5_opened = true;
      }
    },
  )
  .expect("accept client stream 5 after client GOAWAY(0)");
  assert!(s5_opened);
  server
    .send_response(sid(5), &ok_response_headers(), true)
    .expect("s5 response");
  let _ = drain_tx(&mut server);

  assert_eq!(server.active_peer_streams(), 0);
  assert!(server.is_shutdown_complete());
}

#[test]
fn client_sends_trailers_on_surviving_stream_after_receiving_goaway() {
  let (mut client, mut server) = handshake_pair();

  // Open stream 1 on both client and server.
  let s1 = client
    .send_request(&post_headers(), false)
    .expect("open s1");
  let s1_wire = drain_tx(&mut client);
  feed_all(&mut server, &s1_wire, |_| {}).expect("server receives s1");

  // Client opens stream 3 while it is still in flight; server sends GOAWAY(last_stream_id = 1).
  let s3 = client
    .send_request(&post_headers(), false)
    .expect("open s3");
  let s3_wire = drain_tx(&mut client);

  server
    .go_away(H2Error::NoError, b"")
    .expect("server GOAWAY(1)");
  let ga_wire = drain_tx(&mut server);
  feed_all(&mut client, &ga_wire, |_| {}).expect("client receives GOAWAY(1)");

  // Stream 3 is excluded; stream 1 survives; new requests and s3 trailers are rejected.
  let events = drain_events(&mut client);
  assert!(events.iter().any(|ev| matches!(
    ev,
    Event::StreamGoAway(sga)
      if sga.stream_id() == s3 && sga.error_code() == H2Error::NoError
  )));
  assert!(client.stream(s1).is_some());
  assert!(client.stream(s3).is_none());
  assert_eq!(
    client.send_request(&get_headers(), true),
    Err(Error::GoingAway)
  );
  let trailers = SliceHeaders(&[(b"x-digest", b"sha256")]);
  assert_eq!(client.send_trailers(s3, &trailers), Err(Error::Closed));

  // Feed in-flight s3 bytes to server (silently ignored, keeping HPACK synced).
  feed_all(&mut server, &s3_wire, |_| {}).expect("server ignores post-GOAWAY s3");

  // Client sends DATA and then trailing HEADERS on surviving stream 1 (1 <= last_stream_id).
  let data_start = client
    .start_data(s1, 4, false)
    .expect("DATA on surviving s1");
  let mut s1_tail = Vec::new();
  s1_tail.extend_from_slice(data_start.header());
  s1_tail.extend_from_slice(b"body");

  client
    .send_trailers(s1, &trailers)
    .expect("send_trailers on surviving s1 after GOAWAY");
  assert_eq!(
    client.stream(s1).expect("s1 half-closed local").state(),
    StreamState::HalfClosedLocal
  );
  let trailers_wire = drain_tx(&mut client);
  let trailer_frames = parse_wire_frames(&trailers_wire);
  assert_eq!(trailer_frames.len(), 1);
  assert_eq!(trailer_frames[0].0.frame_type(), FrameType::Headers);
  assert_eq!(trailer_frames[0].0.stream_id(), s1);
  assert!(trailer_frames[0].0.flags().contains(Flags::END_STREAM));
  assert!(trailer_frames[0].0.flags().contains(Flags::END_HEADERS));
  s1_tail.extend_from_slice(&trailers_wire);

  // Server receives both the body and the trailing HEADERS on stream 1.
  let mut got_body = Vec::new();
  let mut got_trailer = false;
  let mut got_trailers_complete = false;
  feed_all(&mut server, &s1_tail, |item| match item {
    InboundItem::Data(d) if d.stream_id() == s1 => got_body.extend_from_slice(d.payload()),
    InboundItem::HeaderField(hf)
      if hf.stream_id() == s1
        && hf.field().name() == b"x-digest"
        && hf.field().value() == b"sha256" =>
    {
      got_trailer = true;
    }
    InboundItem::HeadersComplete(hc)
      if hc.stream_id() == s1 && hc.is_trailers() && hc.end_stream() =>
    {
      got_trailers_complete = true;
    }
    _ => {}
  })
  .expect("server receives s1 DATA + trailers");
  assert_eq!(got_body, b"body");
  assert!(got_trailer && got_trailers_complete);

  // Server sends final response; client completes shutdown cleanly.
  server
    .send_response(s1, &ok_response_headers(), true)
    .expect("server 200");
  let resp_wire = drain_tx(&mut server);
  feed_all(&mut client, &resp_wire, |_| {}).expect("client receives 200");
  assert!(client.stream(s1).is_none());
  assert!(client.is_shutdown_complete());
}

#[test]
fn client_receives_and_flow_controls_data_on_active_local_stream_after_local_goaway() {
  // Normal DATA delivery and flow-control accounting/replenishment after client.go_away().
  {
    let limits = Limits::for_client()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("valid conn window")
      .with_connection_update_threshold(1_000)
      .with_stream_update_threshold(1_000);
    let mut client = open_client_with_limits(limits, &[]);

    let s1 = client.send_request(&get_headers(), true).expect("open s1");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &status_block(b"200"), false, true),
      |_| {},
    )
    .expect("200 headers");

    client
      .go_away(H2Error::NoError, b"client-drain")
      .expect("client local GOAWAY");
    assert_eq!(
      decode_goaways(&drain_tx(&mut client)),
      [(StreamId::ZERO, H2Error::NoError, b"client-drain".to_vec())]
    );
    assert!(client.is_going_away());
    assert!(client.stream(s1).is_some());

    // First DATA chunk: payload delivered and both connection and stream windows debited.
    let chunk1 = [b'k'; 1_200];
    let mut received = Vec::new();
    let mut saw_end = false;
    feed_all(&mut client, &raw_data(s1.get(), &chunk1, false), |item| {
      if let InboundItem::Data(d) = item
        && d.stream_id() == s1
      {
        received.extend_from_slice(d.payload());
        saw_end |= d.end_stream();
      }
    })
    .expect("DATA after local GOAWAY must be delivered");
    assert_eq!(received, chunk1);
    assert!(!saw_end);

    let expected_avail = i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 1_200;
    assert_eq!(client.conn_recv_window_available(), expected_avail);
    assert_eq!(client.conn_recv_window_unconsumed(), 1_200);
    let view = client.stream(s1).expect("s1 still open");
    assert_eq!(view.recv_window_available(), expected_avail);
    assert_eq!(view.recv_window_unconsumed(), 1_200);

    // Releasing the bytes replenishes both connection and stream windows via WINDOW_UPDATE.
    client
      .release_data(s1, 1_200)
      .expect("release_data after local GOAWAY");
    let wu_wire = drain_tx(&mut client);
    assert_eq!(window_updates_for(&wu_wire, StreamId::ZERO), [1_200]);
    assert_eq!(window_updates_for(&wu_wire, s1), [1_200]);
    assert_eq!(
      client.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );
    assert_eq!(
      client.stream(s1).expect("s1").recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );

    // Final DATA chunk with END_STREAM delivers remaining payload and closes the stream.
    let chunk2: &[u8] = b"tail-bytes";
    feed_all(&mut client, &raw_data(s1.get(), chunk2, true), |item| {
      if let InboundItem::Data(d) = item
        && d.stream_id() == s1
      {
        received.extend_from_slice(d.payload());
        saw_end |= d.end_stream();
      }
    })
    .expect("final DATA chunk");
    assert!(saw_end);
    assert_eq!(&received[1_200..], chunk2);
    assert!(client.stream(s1).is_none());
    assert!(client.is_shutdown_complete());
  }

  // Flow-control violation on an active local stream after local GOAWAY is still enforced.
  {
    let limits = Limits::for_client()
      .with_initial_window_size(100)
      .expect("valid initial window");
    let mut client = open_client_with_limits(limits, &[]);

    let s1 = client.send_request(&get_headers(), true).expect("open s1");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &status_block(b"200"), false, true),
      |_| {},
    )
    .expect("200 headers");
    client.go_away(H2Error::NoError, b"").expect("local GOAWAY");
    let _ = drain_tx(&mut client);

    feed_all(
      &mut client,
      &raw_data(s1.get(), &[b'x'; 101], false),
      |_| {},
    )
    .expect("stream flow-control overflow is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut client), s1),
      [H2Error::FlowControlError]
    );
    assert!(client.stream(s1).is_none());
  }
}

#[test]
fn client_sends_data_and_trailers_on_open_local_streams_after_local_goaway() {
  let (mut client, mut server) = handshake_pair();

  let s1 = client
    .send_request(&post_headers(), false)
    .expect("open s1");
  let s3 = client
    .send_request(&post_headers(), false)
    .expect("open s3");
  let opens = drain_tx(&mut client);
  feed_all(&mut server, &opens, |_| {}).expect("server receives s1 and s3");

  // Client initiates local GOAWAY.
  client
    .go_away(H2Error::NoError, b"draining")
    .expect("client local GOAWAY");
  let ga_wire = drain_tx(&mut client);
  assert_eq!(
    decode_goaways(&ga_wire),
    [(StreamId::ZERO, H2Error::NoError, b"draining".to_vec())]
  );
  feed_all(&mut server, &ga_wire, |_| {}).expect("server receives client GOAWAY");

  // Opening a new stream is disallowed after local GOAWAY.
  assert_eq!(
    client.send_request(&get_headers(), true),
    Err(Error::GoingAway)
  );

  // Stream 1 continues sending DATA and trailing HEADERS.
  let d1 = client
    .start_data(s1, 11, false)
    .expect("s1 DATA after local GOAWAY");
  assert_eq!(d1.len(), 11);
  assert!(!d1.end_stream());
  let trailers = SliceHeaders(&[(b"x-post-goaway", b"allowed")]);
  client
    .send_trailers(s1, &trailers)
    .expect("s1 trailers after local GOAWAY");
  assert_eq!(
    client.stream(s1).expect("s1").state(),
    StreamState::HalfClosedLocal
  );
  let trailers_wire = drain_tx(&mut client);

  let mut s1_wire = Vec::new();
  s1_wire.extend_from_slice(d1.header());
  s1_wire.extend_from_slice(b"hello world");
  s1_wire.extend_from_slice(&trailers_wire);

  let mut s1_body = Vec::new();
  let mut saw_trailer = false;
  let mut saw_trailers_done = false;
  feed_all(&mut server, &s1_wire, |item| match item {
    InboundItem::Data(d) if d.stream_id() == s1 => s1_body.extend_from_slice(d.payload()),
    InboundItem::HeaderField(hf)
      if hf.stream_id() == s1
        && hf.field().name() == b"x-post-goaway"
        && hf.field().value() == b"allowed" =>
    {
      saw_trailer = true;
    }
    InboundItem::HeadersComplete(hc)
      if hc.stream_id() == s1 && hc.is_trailers() && hc.end_stream() =>
    {
      saw_trailers_done = true;
    }
    _ => {}
  })
  .expect("server receives s1 DATA + trailers");
  assert_eq!(s1_body, b"hello world");
  assert!(saw_trailer && saw_trailers_done);

  // Stream 3 finishes via DATA(END_STREAM).
  let d3 = client
    .start_data(s3, 5, true)
    .expect("s3 DATA(END_STREAM) after local GOAWAY");
  assert_eq!(d3.len(), 5);
  assert!(d3.end_stream());
  assert_eq!(
    client.stream(s3).expect("s3").state(),
    StreamState::HalfClosedLocal
  );
  let mut s3_wire = Vec::new();
  s3_wire.extend_from_slice(d3.header());
  s3_wire.extend_from_slice(b"final");
  let mut s3_body = Vec::new();
  let mut s3_ended = false;
  feed_all(&mut server, &s3_wire, |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == s3
    {
      s3_body.extend_from_slice(d.payload());
      s3_ended |= d.end_stream();
    }
  })
  .expect("server receives s3 DATA");
  assert_eq!(s3_body, b"final");
  assert!(s3_ended);

  // Server answers both streams and client finishes graceful shutdown.
  server
    .send_response(s1, &ok_response_headers(), true)
    .expect("s1 200");
  server
    .send_response(s3, &ok_response_headers(), true)
    .expect("s3 200");
  let resps = drain_tx(&mut server);
  feed_all(&mut client, &resps, |_| {}).expect("client receives responses");
  assert!(client.is_shutdown_complete());
}

#[test]
fn graceful_goaway_transmits_code_debug_keeps_active_streams_and_syncs_hpack_on_ignored_headers() {
  let mut server = open_server();
  feed_all(
    &mut server,
    &raw_headers(1, &get_block(), false, true),
    |_| {},
  )
  .expect("open s1");
  assert_eq!(server.last_peer_stream_id(), sid(1));

  // Send graceful GOAWAY with error code and explicit debug payload.
  server
    .go_away(H2Error::NoError, b"drain-graceful")
    .expect("server graceful GOAWAY");
  let wire = drain_tx(&mut server);
  assert_eq!(
    decode_goaways(&wire),
    [(sid(1), H2Error::NoError, b"drain-graceful".to_vec())]
  );
  // Active stream <= last_stream_id remains open on the GOAWAY sender.
  assert!(server.stream(sid(1)).is_some());
  assert_eq!(server.active_peer_streams(), 1);

  // Peer sends HEADERS for stream 3 (> last_stream_id) that indexes a custom field at dynamic index 62.
  let mut ignored_req = get_block();
  hpack_literal(&mut ignored_req, b"x-after-goaway", b"kept-in-table", true);
  let mut callbacks = 0usize;
  feed_all(
    &mut server,
    &raw_headers(3, &ignored_req, true, true),
    |_| callbacks += 1,
  )
  .expect("post-GOAWAY peer HEADERS > last_stream_id must be silently ignored");
  assert_eq!(callbacks, 0);
  assert!(server.stream(sid(3)).is_none());
  assert!(server.stream(sid(1)).is_some());
  assert_eq!(server.active_peer_streams(), 1);
  assert!(server.poll_transmit().is_none());
  assert!(drain_events(&mut server).is_empty());

  // Surviving stream 1 sends trailing HEADERS referencing dynamic index 62 (0x80 | 62).
  // Decoding succeeds only if the ignored stream 3 header block updated the HPACK decoder table.
  let mut saw_synced_field = false;
  let mut saw_trailers_done = false;
  feed_all(
    &mut server,
    &raw_headers(1, &[0x80 | 62], true, true),
    |item| match item {
      InboundItem::HeaderField(hf)
        if hf.stream_id() == sid(1)
          && hf.field().name() == b"x-after-goaway"
          && hf.field().value() == b"kept-in-table" =>
      {
        saw_synced_field = true;
      }
      InboundItem::HeadersComplete(hc)
        if hc.stream_id() == sid(1) && hc.is_trailers() && hc.end_stream() =>
      {
        saw_trailers_done = true;
      }
      _ => {}
    },
  )
  .expect("trailer on surviving stream 1 must decode dynamic table entry from ignored stream 3");
  assert!(saw_synced_field && saw_trailers_done);

  server
    .send_response(sid(1), &ok_response_headers(), true)
    .expect("complete surviving stream 1");
  let _ = drain_tx(&mut server);
  assert!(server.is_shutdown_complete());
}

#[test]
fn post_goaway_data_above_last_stream_id_ignored_with_connection_flow_control_refund() {
  // Part A: Ignored DATA on unknown peer streams > last_stream_id emits connection WINDOW_UPDATE.
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("valid conn window")
      .with_connection_update_threshold(1_024);
    let mut server = open_server_with_limits(limits, &[]);

    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    server.go_away(H2Error::NoError, b"").expect("GOAWAY(1)");
    let _ = drain_tx(&mut server);

    let mut callbacks = 0usize;
    feed_all(&mut server, &raw_data(3, &[b'd'; 2_048], false), |_| {
      callbacks += 1
    })
    .expect("post-GOAWAY DATA(3) must be ignored without error");
    feed_all(&mut server, &raw_data(5, &[b'e'; 1_024], true), |_| {
      callbacks += 1
    })
    .expect("post-GOAWAY DATA(5, END_STREAM) must be ignored without error");

    assert_eq!(callbacks, 0);
    assert!(!server.is_closed());
    assert!(server.stream(sid(3)).is_none());
    assert!(server.stream(sid(5)).is_none());
    assert!(drain_events(&mut server).is_empty());

    let wire = drain_tx(&mut server);
    assert_eq!(window_updates_for(&wire, StreamId::ZERO), [2_048, 1_024]);
    assert!(decode_goaways(&wire).is_empty());
    assert_eq!(
      server.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );
  }

  // Part B: Verify post-GOAWAY DATA genuinely charges connection flow control (and enforces limits).
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("valid conn window")
      .with_connection_update_threshold(1_024);
    let mut server = open_server_with_limits(limits, &[]);

    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    server.go_away(H2Error::NoError, b"").expect("GOAWAY(1)");
    let _ = drain_tx(&mut server);

    // Hold 65_000 unconsumed bytes on active stream 1, leaving 535 octets in connection window.
    let chunk_buf = [b'q'; 16_384];
    for chunk_len in [16_384usize, 16_384, 16_384, 15_848] {
      feed_all(
        &mut server,
        &raw_data(1, &chunk_buf[..chunk_len], false),
        |_| {},
      )
      .expect("s1 DATA");
    }
    assert_eq!(server.conn_recv_window_available(), 535);
    assert_eq!(server.conn_recv_window_unconsumed(), 65_000);

    // 400 bytes (< 535 available, < 1_024 auto-update threshold): charged and queued for refund.
    feed_all(&mut server, &raw_data(3, &[b'p'; 400], false), |_| {})
      .expect("400 bytes fits remaining 535-byte conn window");
    assert_eq!(server.conn_recv_window_available(), 135);
    assert_eq!(server.conn_recv_window_pending_update(), 400);

    // Flushing window updates refunds the 400 bytes back to 535.
    server
      .flush_window_updates()
      .expect("flush pending conn window update");
    assert_eq!(
      window_updates_for(&drain_tx(&mut server), StreamId::ZERO),
      [400]
    );
    assert_eq!(server.conn_recv_window_available(), 535);

    // 600 bytes (> 535 remaining connection window): must fail with FLOW_CONTROL_ERROR.
    let err = feed_all(&mut server, &raw_data(3, &[b'o'; 600], false), |_| {})
      .expect_err("post-GOAWAY DATA exceeding connection receive window must fail");
    assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
    assert!(server.is_closed());
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(1), H2Error::FlowControlError, Vec::new())]
    );
  }
}

#[test]
fn rst_stream_for_active_stream_at_or_below_last_stream_id_closes_stream_after_goaway() {
  // Server: streams 1 and 3 active when GOAWAY(3) is sent; peer RST_STREAM closes each cleanly.
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("valid conn window")
      .with_connection_update_threshold(500);
    let mut server = open_server_with_limits(limits, &[]);

    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    feed_all(&mut server, &raw_data(1, &[b'u'; 500], false), |_| {}).expect("s1 unread data");
    feed_all(
      &mut server,
      &raw_headers(3, &get_block(), false, true),
      |_| {},
    )
    .expect("open s3");
    assert_eq!(server.active_peer_streams(), 2);

    server.go_away(H2Error::NoError, b"bye").expect("GOAWAY(3)");
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(3), H2Error::NoError, b"bye".to_vec())]
    );

    // RST_STREAM on active stream 1 (< last_stream_id).
    feed_all(
      &mut server,
      &raw_rst_stream(1, H2Error::Cancel.code()),
      |_| {},
    )
    .expect("RST_STREAM(1) after GOAWAY");
    assert!(server.stream(sid(1)).is_none());
    assert!(server.stream(sid(3)).is_some());
    assert!(!server.is_closed());

    let events1 = drain_events(&mut server);
    assert!(events1.iter().any(|ev| matches!(
      ev,
      Event::RstStream(rs) if rs.stream_id() == sid(1) && rs.error_code() == H2Error::Cancel
    )));
    assert_eq!(server.active_peer_streams(), 1);
    // Polling Event::RstStream returned stream 1's 500 unread bytes to the connection window.
    assert_eq!(
      window_updates_for(&drain_tx(&mut server), StreamId::ZERO),
      [500]
    );

    // RST_STREAM on active stream 3 (== last_stream_id) completes shutdown.
    feed_all(
      &mut server,
      &raw_rst_stream(3, H2Error::NoError.code()),
      |_| {},
    )
    .expect("RST_STREAM(3) after GOAWAY");
    assert!(server.stream(sid(3)).is_none());
    let events3 = drain_events(&mut server);
    assert!(events3.iter().any(|ev| matches!(
      ev,
      Event::RstStream(rs) if rs.stream_id() == sid(3) && rs.error_code() == H2Error::NoError
    )));
    assert_eq!(server.active_peer_streams(), 0);
    assert!(!server.is_closed());
    assert!(server.is_shutdown_complete());
  }

  // Client: active stream 1 after local GOAWAY closes cleanly on peer RST_STREAM.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), false).expect("open s1");
    let _ = drain_tx(&mut client);

    client.go_away(H2Error::NoError, b"bye").expect("GOAWAY");
    let _ = drain_tx(&mut client);

    feed_all(
      &mut client,
      &raw_rst_stream(s1.get(), H2Error::Cancel.code()),
      |_| {},
    )
    .expect("server RST_STREAM(1) after client GOAWAY");
    assert!(client.stream(s1).is_none());
    let events = drain_events(&mut client);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::RstStream(rs) if rs.stream_id() == s1 && rs.error_code() == H2Error::Cancel
    )));
    assert_eq!(client.active_local_streams(), 0);
    assert!(!client.is_closed());
    assert!(client.is_shutdown_complete());
  }
}

#[test]
fn fatal_connection_error_after_peer_goaway_still_emits_goaway_and_closes() {
  // Client: receives server GOAWAY(NO_ERROR), then connection WINDOW_UPDATE overflow.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), false).expect("open s1");
    let _ = drain_tx(&mut client);

    feed_all(
      &mut client,
      &raw_goaway(s1.get(), H2Error::NoError.code()),
      |_| {},
    )
    .expect("peer GOAWAY(NO_ERROR)");
    assert_eq!(client.peer_goaway_last_stream_id(), Some(s1));
    assert!(!client.is_closed());
    let _ = drain_events(&mut client);

    // 65_535 + 0x7fff_ffff overflows 2^31 - 1 -> connection FLOW_CONTROL_ERROR.
    let err = feed_all(&mut client, &raw_window_update(0, MAX_STREAM_ID), |_| {})
      .expect_err("connection WINDOW_UPDATE overflow after GOAWAY must fail");
    assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
    assert!(client.is_closed());
    assert_eq!(client.fatal_error(), Some(H2Error::FlowControlError));
    assert_eq!(
      decode_goaways(&drain_tx(&mut client)),
      [(StreamId::ZERO, H2Error::FlowControlError, Vec::new())]
    );
    let events = drain_events(&mut client);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::ConnError(ce) if ce.error_code() == H2Error::FlowControlError
    )));
  }

  // Server: receives client GOAWAY(NO_ERROR), then connection WINDOW_UPDATE overflow.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    feed_all(&mut server, &raw_goaway(0, H2Error::NoError.code()), |_| {})
      .expect("client GOAWAY(NO_ERROR)");
    assert!(!server.is_closed());
    let _ = drain_events(&mut server);

    let err = feed_all(&mut server, &raw_window_update(0, MAX_STREAM_ID), |_| {})
      .expect_err("server conn WINDOW_UPDATE overflow after peer GOAWAY must fail");
    assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::FlowControlError));
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(1), H2Error::FlowControlError, Vec::new())]
    );
  }

  // Server: receives client GOAWAY(NO_ERROR), then connection-level protocol error (PING on stream 1).
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    feed_all(&mut server, &raw_goaway(0, H2Error::NoError.code()), |_| {})
      .expect("client GOAWAY(NO_ERROR)");
    assert!(!server.is_closed());
    let _ = drain_events(&mut server);

    let err = feed_all(&mut server, &raw_frame(0x06, 0x00, 1, &[0u8; 8]), |_| {})
      .expect_err("PING on non-zero stream after peer GOAWAY must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::ProtocolError));
    assert_eq!(
      decode_goaways(&drain_tx(&mut server)),
      [(sid(1), H2Error::ProtocolError, Vec::new())]
    );
  }
}
