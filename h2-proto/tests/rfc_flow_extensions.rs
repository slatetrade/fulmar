//! Conformance tests for HTTP/2 flow control (RFC 9113 §§5.2, 6.1, 6.9),
//! CONNECT / Extended CONNECT (RFC 9113 §8.5, RFC 8441), PUSH_PROMISE
//! (RFC 9113 §6.6), and control-frame resource bounds (RFC 9113 §10.5) on
//! `h2_proto`.
#![cfg(any(feature = "alloc", feature = "std"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, ConnErrorEvent, Connection, DEFAULT_INITIAL_WINDOW_SIZE,
  DEFAULT_MAX_FRAME_SIZE, Error, Event, FRAME_HEADER_LEN, FrameHeader, FrameType, H2Error,
  InboundItem, Limits, MAX_STREAM_ID, MAX_WINDOW_SIZE, RawFrame, Role, Server, SettingsUpdate,
  StreamErrorEvent, StreamId, StreamState, WindowUpdateEvent,
  frame::{
    Flags, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_INITIAL_WINDOW_SIZE, WindowUpdateFrame,
    decode_frame, decode_header, encode_frame, encode_window_update,
  },
};

const GET_REQ: [(&str, &str); 4] = [
  (":method", "GET"),
  (":scheme", "https"),
  (":authority", "flow.example"),
  (":path", "/"),
];

const POST_REQ: [(&str, &str); 4] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":authority", "flow.example"),
  (":path", "/upload"),
];

fn sid(raw: u32) -> StreamId {
  StreamId::new(raw).expect("valid 31-bit stream id")
}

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

fn raw_data(stream: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
  let flags = if end_stream { Flags::END_STREAM } else { 0 };
  raw_frame(0x00, flags, stream, payload)
}

fn raw_padded_data(stream: u32, payload: &[u8], pad_len: u8, end_stream: bool) -> Vec<u8> {
  let mut flags = Flags::PADDED;
  if end_stream {
    flags |= Flags::END_STREAM;
  }
  let mut wire_payload = Vec::with_capacity(1 + payload.len() + usize::from(pad_len));
  wire_payload.push(pad_len);
  wire_payload.extend_from_slice(payload);
  wire_payload.resize(wire_payload.len() + usize::from(pad_len), 0u8);
  raw_frame(0x00, flags, stream, &wire_payload)
}

fn raw_push_promise(stream: u32, promised: u32, block: &[u8], end_headers: bool) -> Vec<u8> {
  let mut payload = Vec::with_capacity(4 + block.len());
  payload.extend_from_slice(&promised.to_be_bytes());
  payload.extend_from_slice(block);
  let flags = if end_headers { Flags::END_HEADERS } else { 0 };
  raw_frame(0x05, flags, stream, &payload)
}

fn raw_padded_push_promise(
  stream: u32,
  promised: u32,
  block: &[u8],
  pad_len: u8,
  end_headers: bool,
) -> Vec<u8> {
  let mut flags = Flags::PADDED;
  if end_headers {
    flags |= Flags::END_HEADERS;
  }
  let mut payload = Vec::with_capacity(1 + 4 + block.len() + usize::from(pad_len));
  payload.push(pad_len);
  payload.extend_from_slice(&promised.to_be_bytes());
  payload.extend_from_slice(block);
  payload.resize(payload.len() + usize::from(pad_len), 0u8);
  raw_frame(0x05, flags, stream, &payload)
}

fn raw_ping(opaque: [u8; 8], ack: bool) -> Vec<u8> {
  let flags = if ack { Flags::ACK } else { 0 };
  raw_frame(0x06, flags, 0, &opaque)
}

fn raw_rst_stream(stream: u32, code: u32) -> Vec<u8> {
  raw_frame(0x03, 0x00, stream, &code.to_be_bytes())
}

fn raw_window_update(stream: u32, increment: u32) -> Vec<u8> {
  raw_frame(0x08, 0x00, stream, &increment.to_be_bytes())
}

fn raw_continuation(stream: u32, block: &[u8], end_headers: bool) -> Vec<u8> {
  let flags = if end_headers { Flags::END_HEADERS } else { 0 };
  raw_frame(0x09, flags, stream, block)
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
    (b":authority", b"flow.example"),
    (b":path", b"/"),
  ])
}

fn post_block() -> Vec<u8> {
  hpack_block(&[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"flow.example"),
    (b":path", b"/upload"),
  ])
}

fn status_200_block() -> Vec<u8> {
  hpack_block(&[(b":status", b"200")])
}

fn drain_tx<Ro: Role>(conn: &mut Connection<Ro>) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(tx) = conn.poll_transmit() {
    let bytes = tx.bytes().to_vec();
    let len = bytes.len();
    out.extend_from_slice(&bytes);
    conn.consume_transmit(len).expect("consume_transmit");
  }
  out
}

fn drain_events<Ro: Role>(conn: &mut Connection<Ro>) -> Vec<Event> {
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

fn window_updates_in(wire: &[u8]) -> Vec<(StreamId, u32)> {
  let mut out = Vec::new();
  for (hdr, payload) in parse_wire_frames(wire) {
    if hdr.frame_type() == FrameType::WindowUpdate && payload.len() == 4 {
      let inc =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & MAX_WINDOW_SIZE;
      out.push((hdr.stream_id(), inc));
    }
  }
  out
}

fn has_settings_ack(wire: &[u8]) -> bool {
  parse_wire_frames(wire).iter().any(|(hdr, payload)| {
    hdr.frame_type() == FrameType::Settings
      && hdr.flags().contains(Flags::ACK)
      && payload.is_empty()
  })
}

fn goaways_in(wire: &[u8]) -> Vec<(StreamId, H2Error)> {
  let mut out = Vec::new();
  for (hdr, payload) in parse_wire_frames(wire) {
    if hdr.frame_type() == FrameType::GoAway && payload.len() >= 8 {
      let last = StreamId::from_wire(u32::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3],
      ]));
      let code = H2Error::from_code(u32::from_be_bytes([
        payload[4], payload[5], payload[6], payload[7],
      ]));
      out.push((last, code));
    }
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

fn feed_all<Ro: Role, F: FnMut(InboundItem<'_>)>(
  conn: &mut Connection<Ro>,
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

fn send_all_data<Ro: Role>(
  conn: &mut Connection<Ro>,
  stream_id: StreamId,
  mut remaining: usize,
  end_stream: bool,
) -> usize {
  let mut sent = 0usize;
  while remaining > 0 {
    let start = conn
      .start_data(stream_id, remaining, end_stream)
      .expect("start_data");
    assert!(!start.is_empty());
    sent += start.len();
    remaining -= start.len();
    if remaining > 0 {
      assert!(!start.end_stream());
    } else {
      assert_eq!(start.end_stream(), end_stream);
    }
  }
  sent
}

// =========================================================================
// RFC 9113 §§5.2, 6.1, 6.9: Flow control
// =========================================================================

#[test]
fn window_update_max_31bit_stream_id_and_increment_roundtrip() {
  let mut buf = [0u8; FRAME_HEADER_LEN + 4];
  let written =
    encode_window_update(StreamId::MAX, MAX_WINDOW_SIZE, &mut buf).expect("encode_window_update");
  assert_eq!(written, FRAME_HEADER_LEN + 4);
  assert_eq!(
    &buf[..written],
    [
      0x00u8, 0x00, 0x04, 0x08, 0x00, 0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff,
    ]
    .as_slice()
  );

  let (consumed, decoded) = decode_frame(&buf[..written], DEFAULT_MAX_FRAME_SIZE).expect("decode");
  assert_eq!(consumed, written);
  let RawFrame::WindowUpdate(wu) = decoded else {
    panic!("expected WINDOW_UPDATE, got {decoded:?}");
  };
  assert_eq!(wu.stream_id(), StreamId::MAX);
  assert_eq!(wu.stream_id().get(), MAX_STREAM_ID);
  assert_eq!(wu.increment(), MAX_WINDOW_SIZE);

  let constructed =
    WindowUpdateFrame::new(StreamId::MAX, MAX_WINDOW_SIZE).expect("WindowUpdateFrame::new");
  assert_eq!(constructed, wu);
  let mut buf2 = [0u8; FRAME_HEADER_LEN + 4];
  let written2 = encode_frame(&RawFrame::WindowUpdate(constructed), &mut buf2).expect("encode");
  assert_eq!(&buf2[..written2], &buf[..written]);

  // Reserved high bits in both stream ID and increment fields are cleared on decode (RFC 9113 §4.1 / §6.9).
  let reserved_set = [
    0x00, 0x00, 0x04, 0x08, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  ];
  let (consumed_r, decoded_r) =
    decode_frame(&reserved_set, DEFAULT_MAX_FRAME_SIZE).expect("decode with R bits");
  assert_eq!(consumed_r, reserved_set.len());
  assert_eq!(decoded_r, RawFrame::WindowUpdate(constructed));
}

#[test]
fn window_update_ignored_on_half_closed_local_and_closed_streams() {
  // Client side: stream 1 is HalfClosedLocal (GET with END_STREAM).
  {
    let mut cli = open_client_with_limits(Limits::for_client(), &[]);
    let s1 = cli.send_request(&GET_REQ, true).expect("s1");
    let _ = drain_tx(&mut cli);
    assert_eq!(
      cli.stream(s1).expect("active").state(),
      StreamState::HalfClosedLocal
    );

    // Positive increments (including MAX_WINDOW_SIZE, which would overflow if applied)
    // must be ignored silently without error or event.
    feed_all(&mut cli, &raw_window_update(s1.get(), 1024), |_| {})
      .expect("WU on HalfClosedLocal ignored");
    feed_all(
      &mut cli,
      &raw_window_update(s1.get(), MAX_WINDOW_SIZE),
      |_| {},
    )
    .expect("large WU on HalfClosedLocal ignored");
    assert!(drain_events(&mut cli).is_empty());
    assert!(drain_tx(&mut cli).is_empty());
    assert_eq!(cli.fatal_error(), None);
    assert_eq!(
      cli.stream(s1).expect("still active").state(),
      StreamState::HalfClosedLocal
    );

    // Complete stream 1 to Closed(EndStream), then feed another positive WINDOW_UPDATE.
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), true, true),
      |_| {},
    )
    .expect("200 END_STREAM");
    assert!(cli.stream(s1).is_none());
    let _ = drain_tx(&mut cli);
    let _ = drain_events(&mut cli);

    feed_all(&mut cli, &raw_window_update(s1.get(), 2048), |_| {})
      .expect("WU on Closed(EndStream) ignored");
    assert!(drain_events(&mut cli).is_empty());
    assert!(drain_tx(&mut cli).is_empty());
    assert_eq!(cli.fatal_error(), None);
  }

  // Server side: stream 1 is HalfClosedLocal (response sent with END_STREAM while request stays open).
  {
    let mut srv = open_server_with_limits(Limits::for_server(), &[]);
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    srv
      .send_response(sid(1), &[(":status", "200")], true)
      .expect("200 END_STREAM");
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);
    assert_eq!(
      srv.stream(sid(1)).expect("active").state(),
      StreamState::HalfClosedLocal
    );

    feed_all(&mut srv, &raw_window_update(1, MAX_WINDOW_SIZE), |_| {})
      .expect("server ignores WU on HalfClosedLocal");
    assert!(drain_events(&mut srv).is_empty());
    assert!(drain_tx(&mut srv).is_empty());
    assert_eq!(srv.fatal_error(), None);

    // Peer can still finish its request body cleanly.
    let mut body = Vec::new();
    feed_all(&mut srv, &raw_data(1, b"done", true), |item| {
      if let InboundItem::Data(d) = item {
        body.extend_from_slice(d.payload());
      }
    })
    .expect("peer DATA END_STREAM");
    assert_eq!(body, b"done");
    assert!(srv.stream(sid(1)).is_none());
  }
}

#[test]
fn window_update_ignored_on_implicitly_closed_skipped_stream_id() {
  let mut srv = open_server_with_limits(Limits::for_server(), &[]);
  // Opening stream 5 implicitly closes skipped streams 1 and 3 (RFC 9113 §5.1.1).
  feed_all(
    &mut srv,
    &raw_headers(5, &post_block(), false, true),
    |_| {},
  )
  .expect("open s5");
  let _ = drain_tx(&mut srv);
  let _ = drain_events(&mut srv);

  for skipped in [1u32, 3u32] {
    feed_all(&mut srv, &raw_window_update(skipped, 4096), |_| {})
      .expect("WU on implicitly closed stream must be ignored");
  }
  assert!(drain_events(&mut srv).is_empty());
  assert!(drain_tx(&mut srv).is_empty());
  assert_eq!(srv.fatal_error(), None);
  assert!(srv.stream(sid(5)).is_some());

  // Stream 5 remains usable.
  let mut got = Vec::new();
  feed_all(&mut srv, &raw_data(5, b"alive", true), |item| {
    if let InboundItem::Data(d) = item {
      got.extend_from_slice(d.payload());
    }
  })
  .expect("s5 DATA");
  assert_eq!(got, b"alive");
}

#[test]
fn window_update_ignored_for_peer_streams_above_local_goaway() {
  // Server sends GOAWAY(last_stream_id = 1); peer WINDOW_UPDATE for streams 3 and 5 are ignored.
  let mut srv = open_server_with_limits(Limits::for_server(), &[]);
  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("s1");
  srv.go_away(H2Error::NoError, b"").expect("go_away");
  let wire = drain_tx(&mut srv);
  assert_eq!(goaways_in(&wire), vec![(sid(1), H2Error::NoError)]);
  let _ = drain_events(&mut srv);

  feed_all(&mut srv, &raw_window_update(3, 8192), |_| {})
    .expect("post-GOAWAY WU for stream 3 ignored");
  feed_all(&mut srv, &raw_window_update(5, MAX_WINDOW_SIZE), |_| {})
    .expect("post-GOAWAY WU for stream 5 ignored");
  assert!(drain_events(&mut srv).is_empty());
  assert!(drain_tx(&mut srv).is_empty());
  assert_eq!(srv.fatal_error(), None);
  assert!(!srv.is_closed());

  // Stream 1 (<= last_stream_id) still completes normally.
  srv
    .send_response(sid(1), &[(":status", "200")], true)
    .expect("200 on s1");
  let _ = drain_tx(&mut srv);
  feed_all(&mut srv, &raw_data(1, b"ok", true), |_| {}).expect("s1 end");
  assert!(srv.stream(sid(1)).is_none());
}

#[test]
fn window_update_updates_open_local_stream_after_local_goaway() {
  let mut cli = open_client_with_limits(Limits::for_client(), &[(SETTING_INITIAL_WINDOW_SIZE, 64)]);
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let _ = drain_tx(&mut cli);

  // Exhaust stream 1's 64-byte send window.
  let sent = send_all_data(&mut cli, s1, 64, false);
  assert_eq!(sent, 64);
  assert_eq!(cli.stream(s1).expect("s1").send_window(), 0);
  assert_eq!(cli.start_data(s1, 1, false), Err(Error::FlowControlBlocked));

  // Send local GOAWAY; stream 1 is locally initiated and remains open.
  cli.go_away(H2Error::NoError, b"").expect("go_away");
  let wire = drain_tx(&mut cli);
  assert_eq!(goaways_in(&wire), vec![(StreamId::ZERO, H2Error::NoError)]);
  let _ = drain_events(&mut cli);

  // Incoming WINDOW_UPDATE on stream 1 still replenishes its send window.
  feed_all(&mut cli, &raw_window_update(s1.get(), 200), |_| {}).expect("WU on open local stream");
  assert_eq!(
    drain_events(&mut cli),
    vec![Event::WindowUpdate(WindowUpdateEvent::new(s1, 200))]
  );
  assert_eq!(cli.stream(s1).expect("s1").send_window(), 200);

  let start = cli.start_data(s1, 200, true).expect("unblocked after WU");
  assert_eq!(start.len(), 200);
  assert!(start.end_stream());
}

#[test]
fn exhausted_connection_send_window_blocks_sibling_stream_until_updated() {
  let mut cli = open_client_with_limits(
    Limits::for_client(),
    &[(SETTING_INITIAL_WINDOW_SIZE, 100_000)],
  );
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let s3 = cli.send_request(&POST_REQ, false).expect("s3");
  let _ = drain_tx(&mut cli);

  assert_eq!(
    cli.conn_send_window(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(cli.stream(s1).expect("s1").send_window(), 100_000);
  assert_eq!(cli.stream(s3).expect("s3").send_window(), 100_000);

  // Drain the entire 65,535-byte shared connection send window on stream 1.
  let drained = send_all_data(&mut cli, s1, DEFAULT_INITIAL_WINDOW_SIZE as usize, false);
  assert_eq!(drained, DEFAULT_INITIAL_WINDOW_SIZE as usize);
  assert_eq!(cli.conn_send_window(), 0);
  assert_eq!(cli.conn_send_window_available(), 0);
  assert_eq!(cli.stream(s3).expect("s3").send_window_available(), 100_000);

  // Sibling stream 3 is blocked by the zero connection window.
  assert_eq!(cli.start_data(s3, 1, false), Err(Error::FlowControlBlocked));

  // Granting stream credit to stream 3 alone cannot unblock it while connection window is 0.
  feed_all(&mut cli, &raw_window_update(s3.get(), 1000), |_| {}).expect("stream WU");
  assert_eq!(cli.start_data(s3, 1, false), Err(Error::FlowControlBlocked));

  // Replenishing connection send window unblocks stream 3 up to the granted credit.
  feed_all(&mut cli, &raw_window_update(0, 500), |_| {}).expect("conn WU");
  assert_eq!(cli.conn_send_window(), 500);
  let start = cli.start_data(s3, 1000, false).expect("s3 unblocked");
  assert_eq!(start.len(), 500);
  assert!(!start.end_stream());
  assert_eq!(cli.conn_send_window(), 0);
  assert_eq!(cli.stream(s3).expect("s3").send_window(), 100_500);
}

#[test]
fn empty_end_stream_data_succeeds_on_sibling_when_conn_send_window_zero() {
  let mut cli = open_client_with_limits(
    Limits::for_client(),
    &[(SETTING_INITIAL_WINDOW_SIZE, 100_000)],
  );
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let s3 = cli.send_request(&POST_REQ, false).expect("s3");
  let s5 = cli.send_request(&POST_REQ, false).expect("s5");
  let _ = drain_tx(&mut cli);

  // Exhaust the shared connection send window on stream 1.
  let _ = send_all_data(&mut cli, s1, DEFAULT_INITIAL_WINDOW_SIZE as usize, false);
  assert_eq!(cli.conn_send_window(), 0);

  // Non-empty DATA on sibling streams 3 and 5 is blocked.
  assert_eq!(cli.start_data(s3, 1, true), Err(Error::FlowControlBlocked));
  assert_eq!(cli.start_data(s5, 1, false), Err(Error::FlowControlBlocked));

  // Zero-length unpadded DATA(END_STREAM) succeeds on sibling stream 3.
  let start = cli
    .start_data(s3, 0, true)
    .expect("empty DATA(END_STREAM) succeeds at zero conn window");
  assert!(start.is_empty());
  assert!(start.end_stream());
  assert_eq!(
    start.header(),
    [0, 0, 0, 0, Flags::END_STREAM, 0, 0, 0, 3].as_slice()
  );
  assert_eq!(
    cli.stream(s3).expect("s3").state(),
    StreamState::HalfClosedLocal
  );
  assert_eq!(cli.conn_send_window(), 0);

  // Sibling stream 5 remains blocked for non-empty DATA.
  assert_eq!(cli.start_data(s5, 1, false), Err(Error::FlowControlBlocked));
}

#[test]
fn control_and_rst_frames_send_whole_when_send_windows_are_zero() {
  let mut cli = open_client_with_limits(
    Limits::for_client(),
    &[(SETTING_INITIAL_WINDOW_SIZE, 100_000)],
  );
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let _ = drain_tx(&mut cli);

  // Exhaust connection send window to 0.
  let _ = send_all_data(&mut cli, s1, DEFAULT_INITIAL_WINDOW_SIZE as usize, false);
  assert_eq!(cli.conn_send_window(), 0);

  // Peer also lowers INITIAL_WINDOW_SIZE to 0, queuing SETTINGS ACK.
  feed_all(
    &mut cli,
    &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, 0)]),
    |_| {},
  )
  .expect("peer SETTINGS(0)");

  // 1. SETTINGS ACK emits whole.
  let ack_wire = drain_tx(&mut cli);
  assert!(has_settings_ack(&ack_wire));
  assert_eq!(cli.conn_send_window(), 0);

  // 2. PING emits whole.
  cli.send_ping(*b"zero-win").expect("send_ping");
  let ping_wire = drain_tx(&mut cli);
  let ping_frames = parse_wire_frames(&ping_wire);
  assert_eq!(ping_frames.len(), 1);
  assert_eq!(ping_frames[0].0.frame_type(), FrameType::Ping);
  assert_eq!(ping_frames[0].1.as_slice(), b"zero-win".as_slice());

  // 3. HEADERS emits whole for a new stream whose send window is 0; DATA on it is blocked.
  let s3 = cli.send_request(&POST_REQ, false).expect("send_request");
  let hdr_wire = drain_tx(&mut cli);
  let hdr_frames = parse_wire_frames(&hdr_wire);
  assert_eq!(hdr_frames.len(), 1);
  assert_eq!(hdr_frames[0].0.frame_type(), FrameType::Headers);
  assert_eq!(hdr_frames[0].0.stream_id(), s3);
  assert_eq!(cli.stream(s3).expect("s3").send_window(), 0);
  assert_eq!(cli.start_data(s3, 1, false), Err(Error::FlowControlBlocked));

  // 4. RST_STREAM emits whole.
  cli.reset_stream(s3, H2Error::Cancel).expect("reset_stream");
  let rst_wire = drain_tx(&mut cli);
  assert_eq!(rst_codes_for(&rst_wire, s3), vec![H2Error::Cancel]);
  assert_eq!(cli.conn_send_window(), 0);
}

#[test]
fn initial_window_size_zero_blocks_data_until_window_update() {
  // Client side: peer advertises INITIAL_WINDOW_SIZE = 0 in handshake.
  {
    let mut cli =
      open_client_with_limits(Limits::for_client(), &[(SETTING_INITIAL_WINDOW_SIZE, 0)]);
    let s1 = cli.send_request(&POST_REQ, false).expect("s1");
    let _ = drain_tx(&mut cli);

    assert_eq!(cli.stream(s1).expect("s1").send_window(), 0);
    assert_eq!(cli.stream(s1).expect("s1").send_window_available(), 0);
    assert_eq!(
      cli.start_data(s1, 64, false),
      Err(Error::FlowControlBlocked)
    );

    // WINDOW_UPDATE grants 20 bytes -> partial DATA emitted, remainder blocked.
    feed_all(&mut cli, &raw_window_update(s1.get(), 20), |_| {}).expect("WU 20");
    assert_eq!(
      drain_events(&mut cli),
      vec![Event::WindowUpdate(WindowUpdateEvent::new(s1, 20))]
    );
    let first = cli.start_data(s1, 64, true).expect("first chunk");
    assert_eq!(first.len(), 20);
    assert!(!first.end_stream());
    assert_eq!(cli.start_data(s1, 44, true), Err(Error::FlowControlBlocked));

    // Second WINDOW_UPDATE grants the remaining 44 bytes -> completes stream.
    feed_all(&mut cli, &raw_window_update(s1.get(), 44), |_| {}).expect("WU 44");
    let second = cli.start_data(s1, 44, true).expect("final chunk");
    assert_eq!(second.len(), 44);
    assert!(second.end_stream());
  }

  // Server side: client advertises INITIAL_WINDOW_SIZE = 0 in handshake.
  {
    let mut srv =
      open_server_with_limits(Limits::for_server(), &[(SETTING_INITIAL_WINDOW_SIZE, 0)]);
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    srv
      .send_response(sid(1), &[(":status", "200")], false)
      .expect("200");
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);

    assert_eq!(srv.stream(sid(1)).expect("s1").send_window(), 0);
    assert_eq!(
      srv.start_data(sid(1), 32, true),
      Err(Error::FlowControlBlocked)
    );

    feed_all(&mut srv, &raw_window_update(1, 32), |_| {}).expect("WU 32");
    let start = srv.start_data(sid(1), 32, true).expect("response body");
    assert_eq!(start.len(), 32);
    assert!(start.end_stream());
  }
}

#[test]
fn peer_initial_window_size_increase_unblocks_stalled_open_streams() {
  // Part 1: increasing from 0 unblocks multiple open streams and emits SETTINGS ACK.
  {
    let mut cli =
      open_client_with_limits(Limits::for_client(), &[(SETTING_INITIAL_WINDOW_SIZE, 0)]);
    let s1 = cli.send_request(&POST_REQ, false).expect("s1");
    let s3 = cli.send_request(&POST_REQ, false).expect("s3");
    let _ = drain_tx(&mut cli);
    assert_eq!(cli.start_data(s1, 60, true), Err(Error::FlowControlBlocked));
    assert_eq!(
      cli.start_data(s3, 250, true),
      Err(Error::FlowControlBlocked)
    );

    feed_all(
      &mut cli,
      &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, 100)]),
      |_| {},
    )
    .expect("peer SETTINGS(100)");
    let wire = drain_tx(&mut cli);
    assert!(has_settings_ack(&wire));
    let events = drain_events(&mut cli);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::PeerSettings(se) if !se.is_initial() && se.peer_settings().initial_window_size() == 100
    )));
    assert_eq!(cli.stream(s1).expect("s1").send_window(), 100);
    assert_eq!(cli.stream(s3).expect("s3").send_window(), 100);

    // Stream 1 sends its full 60-byte payload with END_STREAM.
    let d1 = cli.start_data(s1, 60, true).expect("s1 full");
    assert_eq!(d1.len(), 60);
    assert!(d1.end_stream());

    // Stream 3 sends a partial 100-byte payload up to the new window, then blocks again.
    let d3 = cli.start_data(s3, 250, true).expect("s3 partial");
    assert_eq!(d3.len(), 100);
    assert!(!d3.end_stream());
    assert_eq!(
      cli.start_data(s3, 150, true),
      Err(Error::FlowControlBlocked)
    );
  }

  // Part 2: exhausting default 65,535 stream window and unblocking via positive SETTINGS delta.
  {
    let mut cli = open_client_with_limits(Limits::for_client(), &[]);
    let s1 = cli.send_request(&POST_REQ, false).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_window_update(0, 65_535), |_| {}).expect("conn WU");
    let _ = send_all_data(&mut cli, s1, DEFAULT_INITIAL_WINDOW_SIZE as usize, false);
    assert_eq!(cli.stream(s1).expect("s1").send_window(), 0);
    assert_eq!(
      cli.start_data(s1, 500, true),
      Err(Error::FlowControlBlocked)
    );

    feed_all(
      &mut cli,
      &raw_settings(&[(
        SETTING_INITIAL_WINDOW_SIZE,
        DEFAULT_INITIAL_WINDOW_SIZE + 500,
      )]),
      |_| {},
    )
    .expect("SETTINGS increase");
    assert!(has_settings_ack(&drain_tx(&mut cli)));
    assert_eq!(cli.stream(s1).expect("s1").send_window(), 500);

    let d = cli.start_data(s1, 500, true).expect("s1 unblocked");
    assert_eq!(d.len(), 500);
    assert!(d.end_stream());
  }
}

#[test]
fn peer_initial_window_size_changes_leave_conn_send_window_unchanged() {
  let mut cli = open_client_with_limits(Limits::for_client(), &[]);
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let _ = drain_tx(&mut cli);

  let sent = send_all_data(&mut cli, s1, 1_000, false);
  assert_eq!(sent, 1_000);
  let conn_before = i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 1_000;
  assert_eq!(cli.conn_send_window(), conn_before);
  assert_eq!(cli.stream(s1).expect("s1").send_window(), conn_before);

  // Raise peer INITIAL_WINDOW_SIZE -> stream window grows, connection window unchanged.
  feed_all(
    &mut cli,
    &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, 200_000)]),
    |_| {},
  )
  .expect("SETTINGS increase");
  let _ = drain_tx(&mut cli);
  assert_eq!(cli.stream(s1).expect("s1").send_window(), 199_000);
  assert_eq!(cli.conn_send_window(), conn_before);

  // Lower peer INITIAL_WINDOW_SIZE -> stream window drops negative, connection window unchanged.
  feed_all(
    &mut cli,
    &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, 500)]),
    |_| {},
  )
  .expect("SETTINGS decrease");
  let _ = drain_tx(&mut cli);
  assert_eq!(cli.stream(s1).expect("s1").send_window(), -500);
  assert_eq!(cli.conn_send_window(), conn_before);

  // New sibling stream starts at 500 while connection window still remains unchanged.
  let s3 = cli.send_request(&POST_REQ, false).expect("s3");
  let _ = drain_tx(&mut cli);
  assert_eq!(cli.stream(s3).expect("s3").send_window(), 500);
  assert_eq!(cli.conn_send_window(), conn_before);
}

#[test]
fn peer_initial_window_size_zero_preserves_conn_window_for_sibling() {
  let mut cli = open_client_with_limits(Limits::for_client(), &[]);
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let s3 = cli.send_request(&POST_REQ, false).expect("s3");
  let _ = drain_tx(&mut cli);

  // Lowering peer INITIAL_WINDOW_SIZE to 0 revokes both streams' windows without
  // consuming connection-level send capacity.
  feed_all(
    &mut cli,
    &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, 0)]),
    |_| {},
  )
  .expect("SETTINGS(0)");
  assert!(has_settings_ack(&drain_tx(&mut cli)));
  assert_eq!(cli.stream(s1).expect("s1").send_window(), 0);
  assert_eq!(cli.stream(s3).expect("s3").send_window(), 0);
  assert_eq!(
    cli.conn_send_window(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(cli.start_data(s1, 1, false), Err(Error::FlowControlBlocked));

  // Granting a stream WINDOW_UPDATE to sibling stream 3 lets it consume the full
  // 65,535-byte connection send window while stream 1 remains blocked.
  feed_all(
    &mut cli,
    &raw_window_update(s3.get(), DEFAULT_INITIAL_WINDOW_SIZE),
    |_| {},
  )
  .expect("s3 WU");
  assert_eq!(cli.start_data(s1, 1, false), Err(Error::FlowControlBlocked));

  let sent = send_all_data(&mut cli, s3, DEFAULT_INITIAL_WINDOW_SIZE as usize, true);
  assert_eq!(sent, DEFAULT_INITIAL_WINDOW_SIZE as usize);
  assert_eq!(cli.conn_send_window(), 0);
  assert_eq!(cli.stream(s3).expect("s3").send_window(), 0);
}

#[test]
fn peer_initial_window_size_increase_landing_at_max_window_succeeds() {
  let mut cli = open_client_with_limits(Limits::for_client(), &[]);
  let s1 = cli.send_request(&POST_REQ, false).expect("s1");
  let _ = drain_tx(&mut cli);

  // Consume 1,000 bytes and add 5,000 via stream WINDOW_UPDATE so stream 1 sits
  // 4,000 bytes above the 65,535 initial window (69,535).
  let _ = send_all_data(&mut cli, s1, 1_000, false);
  feed_all(&mut cli, &raw_window_update(s1.get(), 5_000), |_| {}).expect("WU 5000");
  assert_eq!(
    cli.stream(s1).expect("s1").send_window(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE) + 4_000
  );

  // Raising peer INITIAL_WINDOW_SIZE to MAX_WINDOW_SIZE - 4,000 lands stream 1's
  // send window on exactly 2^31 - 1 (MAX_WINDOW_SIZE).
  feed_all(
    &mut cli,
    &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE - 4_000)]),
    |_| {},
  )
  .expect("exact 2^31 - 1 window must succeed");
  assert!(has_settings_ack(&drain_tx(&mut cli)));
  assert_eq!(cli.fatal_error(), None);
  assert_eq!(
    cli.stream(s1).expect("s1").send_window(),
    i64::from(MAX_WINDOW_SIZE)
  );
  assert_eq!(
    cli.stream(s1).expect("s1").send_window_available(),
    MAX_WINDOW_SIZE
  );

  let start = cli.start_data(s1, 128, true).expect("DATA at max window");
  assert_eq!(start.len(), 128);
  assert!(start.end_stream());
  assert_eq!(
    cli.stream(s1).expect("s1").send_window(),
    i64::from(MAX_WINDOW_SIZE) - 128
  );
}

#[test]
fn peer_initial_window_size_oscillations_after_rejected_headers_stay_valid() {
  let mut srv = open_server_with_limits(Limits::for_server(), &[]);

  // Stream 1: malformed opening HEADERS (missing :scheme) -> stream PROTOCOL_ERROR.
  let bad_headers = hpack_block(&[
    (b":method", b"GET"),
    (b":authority", b"flow.example"),
    (b":path", b"/bad"),
  ]);
  feed_all(&mut srv, &raw_headers(1, &bad_headers, true, true), |_| {}).expect("rejected s1");
  assert_eq!(
    rst_codes_for(&drain_tx(&mut srv), sid(1)),
    vec![H2Error::ProtocolError]
  );
  assert!(srv.stream(sid(1)).is_none());
  let _ = drain_events(&mut srv);

  // Stream 3: valid open request + 200 response with 100 bytes sent.
  feed_all(&mut srv, &raw_headers(3, &get_block(), true, true), |_| {}).expect("s3");
  srv
    .send_response(sid(3), &[(":status", "200")], false)
    .expect("200");
  let _ = drain_tx(&mut srv);
  let _ = send_all_data(&mut srv, sid(3), 100, false);

  // Repeated large increases and decreases must neither underflow nor corrupt window state.
  for target in [0u32, MAX_WINDOW_SIZE, 0, 1_000_000, 0, 65_535, 200_000] {
    feed_all(
      &mut srv,
      &raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, target)]),
      |_| {},
    )
    .expect("oscillating SETTINGS");
    assert!(has_settings_ack(&drain_tx(&mut srv)));
    assert_eq!(srv.fatal_error(), None);
    assert!(srv.stream(sid(1)).is_none());
    assert_eq!(
      srv.stream(sid(3)).expect("s3").send_window(),
      i64::from(target) - 100
    );
  }

  // Also test multiple INITIAL_WINDOW_SIZE oscillations inside a single SETTINGS frame.
  feed_all(
    &mut srv,
    &raw_settings(&[
      (SETTING_INITIAL_WINDOW_SIZE, 0),
      (SETTING_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE),
      (SETTING_INITIAL_WINDOW_SIZE, 1_024),
    ]),
    |_| {},
  )
  .expect("multi-param SETTINGS oscillation");
  assert!(has_settings_ack(&drain_tx(&mut srv)));
  assert_eq!(srv.stream(sid(3)).expect("s3").send_window(), 924);

  let sent = srv.start_data(sid(3), 256, true).expect("DATA on s3");
  assert_eq!(sent.len(), 256);
  assert!(sent.end_stream());

  // Fresh stream 5 inherits the final peer INITIAL_WINDOW_SIZE (1,024).
  feed_all(&mut srv, &raw_headers(5, &get_block(), true, true), |_| {}).expect("s5");
  assert_eq!(srv.stream(sid(5)).expect("s5").send_window(), 1_024);
}

#[test]
fn data_flow_controlled_len_counts_max_padding_without_u8_overflow() {
  // Part 1: Frame codec exact flow_controlled_len across unpadded, pad=0, and pad=255.
  {
    let unpadded = raw_data(1, &[b'u'; 40], false);
    let (_, raw) = decode_frame(&unpadded, DEFAULT_MAX_FRAME_SIZE).expect("unpadded DATA");
    let RawFrame::Data(d) = raw else {
      panic!("expected DATA");
    };
    assert_eq!(d.pad_len(), None);
    assert_eq!(d.payload().len(), 40);
    assert_eq!(d.flow_controlled_len(), 40);

    let pad_zero = raw_padded_data(1, &[b'z'; 10], 0, false);
    let (_, raw) = decode_frame(&pad_zero, DEFAULT_MAX_FRAME_SIZE).expect("pad=0 DATA");
    let RawFrame::Data(d) = raw else {
      panic!("expected DATA");
    };
    assert_eq!(d.pad_len(), Some(0));
    assert_eq!(d.payload().len(), 10);
    assert_eq!(d.flow_controlled_len(), 11);

    let pad_max_nonempty = raw_padded_data(1, b"hello-255", 255, false);
    let (_, raw) = decode_frame(&pad_max_nonempty, DEFAULT_MAX_FRAME_SIZE).expect("pad=255 DATA");
    let RawFrame::Data(d) = raw else {
      panic!("expected DATA");
    };
    assert_eq!(d.pad_len(), Some(255));
    assert_eq!(d.payload(), b"hello-255");
    assert_eq!(d.flow_controlled_len(), 1 + 9 + 255);

    let pad_max_empty = raw_padded_data(1, &[], 255, true);
    let (_, raw) = decode_frame(&pad_max_empty, DEFAULT_MAX_FRAME_SIZE).expect("empty pad=255");
    let RawFrame::Data(d) = raw else {
      panic!("expected DATA");
    };
    assert_eq!(d.pad_len(), Some(255));
    assert!(d.payload().is_empty());
    assert!(d.end_stream());
    assert_eq!(d.flow_controlled_len(), 256);
  }

  // Part 2: Connection receive-window accounting for pad_len = 255 (256 padding octets).
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("cw")
      .with_initial_window_size(1_000)
      .expect("iw")
      .with_stream_update_threshold(10_000)
      .with_connection_update_threshold(10_000);
    let mut srv = open_server_with_limits(limits, &[]);
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    let _ = drain_tx(&mut srv);

    let frame = raw_padded_data(1, b"hello-255", 255, false);
    let mut received = Vec::new();
    feed_all(&mut srv, &frame, |item| {
      if let InboundItem::Data(d) = item {
        received.extend_from_slice(d.payload());
      }
    })
    .expect("padded DATA accepted");
    assert_eq!(received, b"hello-255");

    // 1 (Pad Length) + 9 (payload) + 255 (padding) = 265 charged; 256 queued as pending credit.
    let s1 = srv.stream(sid(1)).expect("s1");
    assert_eq!(s1.recv_window_available(), 1_000 - 265);
    assert_eq!(s1.recv_window_unconsumed(), 9);
    assert_eq!(s1.recv_window_pending_update(), 256);
    assert_eq!(
      srv.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 265
    );
    assert_eq!(srv.conn_recv_window_unconsumed(), 9);
    assert_eq!(srv.conn_recv_window_pending_update(), 256);
  }

  // Part 3: Boundary check — a 255-byte stream window rejects empty pad_len=255 (256 wire bytes),
  // whereas a 256-byte stream window accepts it.
  {
    let limits_255 = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("cw")
      .with_initial_window_size(255)
      .expect("iw");
    let mut srv = open_server_with_limits(limits_255, &[]);
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    let _ = drain_tx(&mut srv);
    feed_all(&mut srv, &raw_padded_data(1, &[], 255, true), |_| {}).expect("stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::FlowControlError]
    );

    let limits_256 = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("cw")
      .with_initial_window_size(256)
      .expect("iw");
    let mut srv_ok = open_server_with_limits(limits_256, &[]);
    feed_all(
      &mut srv_ok,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    let _ = drain_tx(&mut srv_ok);
    feed_all(&mut srv_ok, &raw_padded_data(1, &[], 255, true), |_| {})
      .expect("256-byte window accepts pad=255");
    assert!(rst_codes_for(&drain_tx(&mut srv_ok), sid(1)).is_empty());
  }
}

#[test]
fn padded_data_credits_both_windows_across_chunks_without_double_release() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_initial_window_size(400)
    .expect("iw")
    .with_stream_update_threshold(50)
    .with_connection_update_threshold(50);
  let mut srv = open_server_with_limits(limits, &[]);
  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("POST");
  let _ = drain_tx(&mut srv);

  // 100 payload bytes + 1 Pad Length + 50 padding bytes = 151 flow-controlled bytes.
  let payload = [b'p'; 100];
  let wire_frame = raw_padded_data(1, &payload, 50, false);

  // Feed in 7-byte chunks so header, Pad Length, payload, and padding are split across reads.
  let mut got = Vec::new();
  let mut chunks = wire_frame.chunks(7).peekable();
  let mut fed = 0usize;
  while let Some(chunk) = chunks.next() {
    let is_last = chunks.peek().is_none();
    feed_all(&mut srv, chunk, |item| {
      if let InboundItem::Data(d) = item {
        got.extend_from_slice(d.payload());
      }
    })
    .expect("chunk");
    fed += chunk.len();
    if fed >= FRAME_HEADER_LEN && !is_last {
      // Once the 9-octet header is consumed, the full 151 octets are charged to both windows
      // and padding credit is not emitted before the frame ends.
      assert_eq!(
        srv.stream(sid(1)).expect("s1").recv_window_available(),
        400 - 151
      );
      assert_eq!(
        srv.conn_recv_window_available(),
        i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 151
      );
      assert!(drain_tx(&mut srv).is_empty());
    }
  }
  assert_eq!(got, payload);

  // Completion of the frame automatically credits 51 padding octets (1 + 50) to BOTH windows.
  let pad_wus = window_updates_in(&drain_tx(&mut srv));
  assert_eq!(pad_wus.len(), 2);
  assert!(pad_wus.contains(&(StreamId::ZERO, 51)));
  assert!(pad_wus.contains(&(sid(1), 51)));

  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 100
  );
  assert_eq!(srv.conn_recv_window_unconsumed(), 100);
  assert_eq!(srv.conn_recv_window_pending_update(), 0);
  let s1 = srv.stream(sid(1)).expect("s1");
  assert_eq!(s1.recv_window_available(), 300);
  assert_eq!(s1.recv_window_unconsumed(), 100);
  assert_eq!(s1.recv_window_pending_update(), 0);

  // Releasing the 100 payload bytes credits exactly 100 to both windows with no double release.
  srv.release_data(sid(1), 100).expect("release_data");
  let data_wus = window_updates_in(&drain_tx(&mut srv));
  assert_eq!(data_wus.len(), 2);
  assert!(data_wus.contains(&(StreamId::ZERO, 100)));
  assert!(data_wus.contains(&(sid(1), 100)));
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(srv.stream(sid(1)).expect("s1").recv_window_available(), 400);

  // Padding bytes are not held as unconsumed, so releasing 1 extra byte fails.
  assert!(matches!(
    srv.release_data(sid(1), 1),
    Err(Error::InvalidState(_))
  ));
}

#[test]
fn server_fails_with_goaway_flow_control_error_on_sibling_conn_window_overflow() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("iw");
  let mut srv = open_server_with_limits(limits, &[]);

  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("s1");
  feed_all(
    &mut srv,
    &raw_headers(3, &post_block(), false, true),
    |_| {},
  )
  .expect("s3");
  let _ = drain_tx(&mut srv);
  let _ = drain_events(&mut srv);

  // Drain the entire 65,535-byte connection receive window on stream 1 without releasing.
  let chunk = [b'a'; DEFAULT_MAX_FRAME_SIZE as usize];
  for len in [16_384usize, 16_384, 16_384, 16_383] {
    feed_all(&mut srv, &raw_data(1, &chunk[..len], false), |_| {}).expect("drain conn window");
  }
  assert_eq!(srv.conn_recv_window_available(), 0);
  assert_eq!(
    srv.stream(sid(3)).expect("s3").recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );

  // 1 byte on sibling stream 3 exceeds the shared connection window -> GOAWAY(FLOW_CONTROL_ERROR).
  let err = feed_all(&mut srv, &raw_data(3, b"x", false), |_| {})
    .expect_err("connection receive window overflow must fail");
  assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
  assert_eq!(srv.fatal_error(), Some(H2Error::FlowControlError));
  assert!(srv.is_closed());
  assert_eq!(
    goaways_in(&drain_tx(&mut srv)),
    vec![(sid(3), H2Error::FlowControlError)]
  );
  assert!(
    drain_events(&mut srv).contains(&Event::ConnError(ConnErrorEvent::new(
      H2Error::FlowControlError
    )))
  );
}

#[test]
fn stream_flow_control_error_preserves_sibling_unconsumed_conn_bytes() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_initial_window_size(200)
    .expect("iw")
    .with_connection_update_threshold(10)
    .with_stream_update_threshold(10);
  let mut srv = open_server_with_limits(limits, &[]);

  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("s1");
  feed_all(
    &mut srv,
    &raw_headers(3, &post_block(), false, true),
    |_| {},
  )
  .expect("s3");
  let _ = drain_tx(&mut srv);
  let _ = drain_events(&mut srv);

  // Hold 150 unread bytes on stream 1 and 100 unread bytes on stream 3.
  feed_all(&mut srv, &raw_data(1, &[b'1'; 150], false), |_| {}).expect("s1 data");
  feed_all(&mut srv, &raw_data(3, &[b'3'; 100], false), |_| {}).expect("s3 data");
  assert_eq!(srv.conn_recv_window_unconsumed(), 250);
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 250
  );

  // Send 101 bytes on stream 3 (> 100 remaining stream window) -> RST_STREAM(FLOW_CONTROL_ERROR).
  feed_all(&mut srv, &raw_data(3, &[b'x'; 101], false), |_| {}).expect("stream error");
  let wire1 = drain_tx(&mut srv);
  assert_eq!(
    rst_codes_for(&wire1, sid(3)),
    vec![H2Error::FlowControlError]
  );
  let mut conn_refunds: u32 = window_updates_in(&wire1)
    .into_iter()
    .filter_map(|(s, inc)| s.is_zero().then_some(inc))
    .sum();

  // Polling Event::StreamError releases stream 3's 100 unread bytes, never stream 1's 150.
  let events = drain_events(&mut srv);
  assert!(events.contains(&Event::StreamError(StreamErrorEvent::new(
    sid(3),
    H2Error::FlowControlError
  ))));
  let wire2 = drain_tx(&mut srv);
  conn_refunds += window_updates_in(&wire2)
    .into_iter()
    .filter_map(|(s, inc)| s.is_zero().then_some(inc))
    .sum::<u32>();

  // Only stream 3's 101 rejected bytes + 100 unread bytes = 201 were returned.
  assert_eq!(conn_refunds, 201);
  assert_eq!(srv.conn_recv_window_unconsumed(), 150);
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 150
  );
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_unconsumed(),
    150
  );

  // Releasing stream 1's 150 bytes now restores the full connection receive window.
  srv.release_data(sid(1), 150).expect("release s1");
  let final_wus = window_updates_in(&drain_tx(&mut srv));
  assert!(final_wus.contains(&(StreamId::ZERO, 150)));
  assert!(final_wus.contains(&(sid(1), 150)));
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(srv.conn_recv_window_unconsumed(), 0);
}

#[test]
fn multi_stream_releases_trigger_conn_window_update_below_stream_threshold() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("iw")
    .with_stream_update_threshold(10_000)
    .with_connection_update_threshold(12_000);
  let mut srv = open_server_with_limits(limits, &[]);

  for id in [1u32, 3, 5] {
    feed_all(
      &mut srv,
      &raw_headers(id, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    feed_all(&mut srv, &raw_data(id, &[b'm'; 5_000], false), |_| {}).expect("DATA");
  }
  let _ = drain_tx(&mut srv);

  // Release 5,000 on stream 1 and 5,000 on stream 3: both below stream (10,000) and conn (12,000).
  srv.release_data(sid(1), 5_000).expect("release s1");
  assert!(drain_tx(&mut srv).is_empty());
  srv.release_data(sid(3), 5_000).expect("release s3");
  assert!(drain_tx(&mut srv).is_empty());

  // Release 5,000 on stream 5: stream 5 stays below 10,000, but cumulative connection
  // credit (15,000) crosses 12,000 -> emits ONLY WINDOW_UPDATE(0, 15_000).
  srv.release_data(sid(5), 5_000).expect("release s5");
  let wus = window_updates_in(&drain_tx(&mut srv));
  assert_eq!(wus, vec![(StreamId::ZERO, 15_000)]);
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(srv.conn_recv_window_pending_update(), 0);
  for id in [1u32, 3, 5] {
    assert_eq!(
      srv
        .stream(sid(id))
        .expect("open")
        .recv_window_pending_update(),
      5_000
    );
  }
}

#[test]
fn server_initial_small_window_enforces_default_window_until_settings_ack() {
  let limits = Limits::for_server()
    .with_initial_window_size(1)
    .expect("iw")
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw");
  let mut srv = Connection::<Server>::new(limits);
  srv.start().expect("server start");
  let _ = drain_tx(&mut srv);

  // Client pipelines preface + SETTINGS + POST + 4,096 bytes of DATA before ACKing server SETTINGS.
  let mut pipelined = Vec::from(CLIENT_CONNECTION_PREFACE);
  pipelined.extend_from_slice(&raw_settings(&[]));
  pipelined.extend_from_slice(&raw_headers(1, &post_block(), false, true));
  pipelined.extend_from_slice(&raw_data(1, &[b'p'; 4_096], false));

  let mut received = 0usize;
  feed_all(&mut srv, &pipelined, |item| {
    if let InboundItem::Data(d) = item {
      received += d.payload().len();
    }
  })
  .expect("pipelined DATA within default 65,535 window must succeed pre-ACK");
  assert_eq!(received, 4_096);
  assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE) - 4_096
  );

  // Once client ACKs server's initial SETTINGS(1), the 1-byte window takes effect.
  feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
  assert!(drain_events(&mut srv).contains(&Event::SettingsAck));
  assert_eq!(srv.local_settings().initial_window_size(), 1);
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_available(),
    1 - 4_096
  );

  // New stream 3 starts at a 1-byte receive window: 1 byte passes, 2nd byte triggers FLOW_CONTROL_ERROR.
  feed_all(
    &mut srv,
    &raw_headers(3, &post_block(), false, true),
    |_| {},
  )
  .expect("s3");
  assert_eq!(srv.stream(sid(3)).expect("s3").recv_window_available(), 1);
  feed_all(&mut srv, &raw_data(3, b"a", false), |_| {}).expect("1st byte");
  feed_all(&mut srv, &raw_data(3, b"b", false), |_| {}).expect("2nd byte resets stream");
  assert_eq!(
    rst_codes_for(&drain_tx(&mut srv), sid(3)),
    vec![H2Error::FlowControlError]
  );
}

#[test]
fn mid_connection_local_initial_window_increase_expands_open_stream_on_ack() {
  let limits = Limits::for_server()
    .with_connection_window_size(200_000)
    .expect("cw");
  let mut srv = open_server_with_limits(limits, &[]);

  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("s1");
  let _ = drain_tx(&mut srv);
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(srv.conn_recv_window_available(), 200_000);

  // Increase local INITIAL_WINDOW_SIZE to 100,000 mid-connection.
  srv
    .update_settings(
      SettingsUpdate::new()
        .with_initial_window_size(100_000)
        .expect("iw"),
    )
    .expect("update_settings");
  let _ = drain_tx(&mut srv);

  // Before peer SETTINGS ACK, active stream 1 still has 65,535.
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );

  // Upon peer SETTINGS ACK, stream 1 expands to 100,000 without altering connection window
  // or emitting any stream WINDOW_UPDATE.
  feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
  assert!(drain_events(&mut srv).contains(&Event::SettingsAck));
  assert!(window_updates_in(&drain_tx(&mut srv)).is_empty());
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_available(),
    100_000
  );
  assert_eq!(srv.conn_recv_window_available(), 200_000);

  // Accept 80,000 bytes (> 65,535) without any stream WINDOW_UPDATE.
  let mut received = 0usize;
  let chunk = [b'k'; 16_000];
  for _ in 0..5 {
    feed_all(&mut srv, &raw_data(1, &chunk, false), |item| {
      if let InboundItem::Data(d) = item {
        received += d.payload().len();
      }
    })
    .expect("expanded stream window accepts DATA");
  }
  assert_eq!(received, 80_000);
  assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());
  assert_eq!(
    srv.stream(sid(1)).expect("s1").recv_window_available(),
    20_000
  );
  assert_eq!(srv.conn_recv_window_available(), 120_000);
}

#[test]
fn local_initial_window_decrease_goes_negative_rejects_excess_and_recovers() {
  // Part 1: Large -(2^31 - 1) local delta from MAX_WINDOW_SIZE down to 0 does not wrap around.
  {
    let limits = Limits::for_server()
      .with_initial_window_size(MAX_WINDOW_SIZE)
      .expect("iw")
      .with_connection_window_size(MAX_WINDOW_SIZE)
      .expect("cw");
    let mut srv = open_server_with_limits(limits, &[]);
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("s1");
    feed_all(&mut srv, &raw_data(1, &[b'n'; 1_024], false), |_| {}).expect("1024 bytes");
    srv
      .update_settings(
        SettingsUpdate::new()
          .with_initial_window_size(0)
          .expect("iw"),
      )
      .expect("update_settings(0)");
    let _ = drain_tx(&mut srv);
    feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
    assert_eq!(
      srv.stream(sid(1)).expect("s1").recv_window_available(),
      -1_024
    );
  }

  // Part 2: Post-ACK negative window rejects excess DATA and recovers via WINDOW_UPDATE or SETTINGS.
  {
    let limits = Limits::for_server()
      .with_connection_window_size(200_000)
      .expect("cw");
    let mut srv = open_server_with_limits(limits, &[]);

    for id in [1u32, 3, 5, 7] {
      feed_all(
        &mut srv,
        &raw_headers(id, &post_block(), false, true),
        |_| {},
      )
      .expect("POST");
      feed_all(&mut srv, &raw_data(id, &[b'd'; 4_000], false), |_| {}).expect("4000 bytes");
    }
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);

    // Reduce INITIAL_WINDOW_SIZE to 1,000; on ACK all four streams drop to -3,000.
    srv
      .update_settings(
        SettingsUpdate::new()
          .with_initial_window_size(1_000)
          .expect("iw"),
      )
      .expect("update_settings(1000)");
    let _ = drain_tx(&mut srv);
    feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
    let _ = drain_events(&mut srv);
    for id in [1u32, 3, 5, 7] {
      assert_eq!(
        srv.stream(sid(id)).expect("open").recv_window_available(),
        -3_000
      );
    }

    // Stream 1: 1-byte excess DATA into negative window -> stream FLOW_CONTROL_ERROR.
    feed_all(&mut srv, &raw_data(1, b"x", false), |_| {}).expect("s1 stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::FlowControlError]
    );
    assert!(
      drain_events(&mut srv).contains(&Event::StreamError(StreamErrorEvent::new(
        sid(1),
        H2Error::FlowControlError
      )))
    );

    // Stream 3: 0-byte non-END_STREAM DATA into negative window -> stream FLOW_CONTROL_ERROR.
    feed_all(&mut srv, &raw_data(3, &[], false), |_| {}).expect("s3 stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(3)),
      vec![H2Error::FlowControlError]
    );
    let _ = drain_events(&mut srv);

    // Stream 5: recover via release_data -> emits WINDOW_UPDATE(5, 4_000) -> window becomes +1,000.
    srv.release_data(sid(5), 4_000).expect("release s5");
    let wus = window_updates_in(&drain_tx(&mut srv));
    assert!(wus.contains(&(sid(5), 4_000)));
    assert_eq!(
      srv.stream(sid(5)).expect("s5").recv_window_available(),
      1_000
    );
    let mut s5_got = 0usize;
    feed_all(&mut srv, &raw_data(5, &[b'r'; 500], false), |item| {
      if let InboundItem::Data(d) = item {
        s5_got += d.payload().len();
      }
    })
    .expect("s5 recovered via WINDOW_UPDATE");
    assert_eq!(s5_got, 500);

    // Stream 7: recover via subsequent local SETTINGS_INITIAL_WINDOW_SIZE increase (+4,000 -> +1,000).
    srv
      .update_settings(
        SettingsUpdate::new()
          .with_initial_window_size(5_000)
          .expect("iw"),
      )
      .expect("update_settings(5000)");
    let _ = drain_tx(&mut srv);
    feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK 2");
    assert_eq!(
      srv.stream(sid(7)).expect("s7").recv_window_available(),
      1_000
    );
    let mut s7_got = 0usize;
    feed_all(&mut srv, &raw_data(7, &[b's'; 500], true), |item| {
      if let InboundItem::Data(d) = item {
        s7_got += d.payload().len();
      }
    })
    .expect("s7 recovered via SETTINGS increase");
    assert_eq!(s7_got, 500);
    assert_eq!(srv.fatal_error(), None);
  }
}

#[test]
fn padded_data_on_evicted_locally_reset_stream_replenishes_conn_window() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_connection_update_threshold(100);
  let mut srv = open_server_with_limits(limits, &[]);

  // Locally reset 65 open streams (1, 3, ..., 129) so stream 1 is evicted from the
  // 64-entry closed-stream history ring while staying tracked as an evicted local reset.
  for i in 0u32..65 {
    let id = 2 * i + 1;
    feed_all(
      &mut srv,
      &raw_headers(id, &post_block(), false, true),
      |_| {},
    )
    .expect("open");
    srv
      .reset_stream(sid(id), H2Error::Cancel)
      .expect("local reset");
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);
  }

  // Feed a padded DATA frame on evicted stream 1 (1 + 80 + 40 = 121 flow-controlled bytes).
  let mut delivered = 0usize;
  feed_all(
    &mut srv,
    &raw_padded_data(1, &[b'e'; 80], 40, false),
    |item| {
      if matches!(item, InboundItem::Data(_)) {
        delivered += 1;
      }
    },
  )
  .expect("padded DATA on evicted locally reset stream ignored cleanly");
  assert_eq!(delivered, 0);
  assert_eq!(srv.fatal_error(), None);

  let wire = drain_tx(&mut srv);
  assert!(goaways_in(&wire).is_empty());
  assert!(rst_codes_for(&wire, sid(1)).is_empty());
  assert_eq!(window_updates_in(&wire), vec![(StreamId::ZERO, 121)]);
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(srv.conn_recv_window_unconsumed(), 0);
  assert_eq!(srv.conn_recv_window_pending_update(), 0);

  // Also check chunked delivery with maximum padding (pad_len = 255, payload = 10 -> 266 bytes).
  let padded_max = raw_padded_data(1, &[b'm'; 10], 255, true);
  let split = padded_max.len() / 2;
  feed_all(&mut srv, &padded_max[..split], |item| {
    if matches!(item, InboundItem::Data(_)) {
      delivered += 1;
    }
  })
  .expect("first half");
  feed_all(&mut srv, &padded_max[split..], |item| {
    if matches!(item, InboundItem::Data(_)) {
      delivered += 1;
    }
  })
  .expect("second half");
  assert_eq!(delivered, 0);
  assert_eq!(
    window_updates_in(&drain_tx(&mut srv)),
    vec![(StreamId::ZERO, 266)]
  );
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
}

#[test]
fn data_on_half_closed_remote_resets_and_refunds_padded_conn_window() {
  // Part 1: DATA on HalfClosedRemote triggers RST_STREAM(STREAM_CLOSED) and refunds
  // full payload + padding length to the connection receive window via WINDOW_UPDATE(0).
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("cw")
      .with_connection_update_threshold(100);
    let mut srv = open_server_with_limits(limits, &[]);

    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET END_STREAM");
    assert_eq!(
      srv.stream(sid(1)).expect("s1").state(),
      StreamState::HalfClosedRemote
    );
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);

    // Padded DATA (1 + 90 + 30 = 121 flow-controlled bytes) on HalfClosedRemote stream 1.
    let mut delivered = 0usize;
    feed_all(
      &mut srv,
      &raw_padded_data(1, &[b'q'; 90], 30, false),
      |item| {
        if matches!(item, InboundItem::Data(_)) {
          delivered += 1;
        }
      },
    )
    .expect("stream-scoped STREAM_CLOSED");
    assert_eq!(delivered, 0);
    assert_eq!(srv.fatal_error(), None);

    let wire = drain_tx(&mut srv);
    assert_eq!(rst_codes_for(&wire, sid(1)), vec![H2Error::StreamClosed]);
    assert_eq!(window_updates_in(&wire), vec![(StreamId::ZERO, 121)]);
    assert_eq!(
      srv.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );
    assert_eq!(srv.conn_recv_window_unconsumed(), 0);
    assert!(
      drain_events(&mut srv).contains(&Event::StreamError(StreamErrorEvent::new(
        sid(1),
        H2Error::StreamClosed
      )))
    );

    // Connection remains alive for stream 3.
    feed_all(&mut srv, &raw_headers(3, &get_block(), true, true), |_| {}).expect("s3 alive");
    assert!(srv.stream(sid(3)).is_some());
  }

  // Part 2a: DATA on stream fully closed after END_STREAM fails with GOAWAY(STREAM_CLOSED).
  {
    let mut srv = open_server_with_limits(Limits::for_server(), &[]);
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    srv
      .send_response(sid(1), &[(":status", "200")], true)
      .expect("200");
    let _ = drain_tx(&mut srv);
    let err = feed_all(&mut srv, &raw_data(1, b"late", false), |_| {})
      .expect_err("DATA on Closed(EndStream) must fail");
    assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(1), H2Error::StreamClosed)]
    );
  }

  // Part 2b: DATA on stream fully closed after peer RST_STREAM fails with GOAWAY(STREAM_CLOSED).
  {
    let mut srv = open_server_with_limits(Limits::for_server(), &[]);
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    feed_all(&mut srv, &raw_rst_stream(1, H2Error::Cancel.code()), |_| {})
      .expect("peer RST_STREAM");
    let _ = drain_events(&mut srv);
    let _ = drain_tx(&mut srv);
    let err = feed_all(&mut srv, &raw_data(1, b"late", false), |_| {})
      .expect_err("DATA after peer RST_STREAM must fail");
    assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(1), H2Error::StreamClosed)]
    );
  }
}

#[test]
fn post_local_goaway_unpadded_and_padded_data_replenishes_conn_window() {
  // Part 1: Unpadded and padded DATA above sent GOAWAY last_stream_id are ignored
  // without delivery while replenishing the connection receive window via WINDOW_UPDATE(0).
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("cw")
      .with_connection_update_threshold(100);
    let mut srv = open_server_with_limits(limits, &[]);

    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("s1");
    srv.go_away(H2Error::NoError, b"").expect("go_away");
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);

    // Peer opens stream 3 (> last_stream_id=1) and sends unpadded and padded DATA.
    let mut delivered = 0usize;
    feed_all(
      &mut srv,
      &raw_headers(3, &post_block(), false, true),
      |it| {
        if matches!(it, InboundItem::HeadersComplete(_)) {
          delivered += 1;
        }
      },
    )
    .expect("post-GOAWAY HEADERS ignored");
    assert_eq!(delivered, 0);
    assert!(srv.stream(sid(3)).is_none());

    feed_all(&mut srv, &raw_data(3, &[b'a'; 150], false), |it| {
      if matches!(it, InboundItem::Data(_)) {
        delivered += 1;
      }
    })
    .expect("post-GOAWAY unpadded DATA ignored");
    assert_eq!(delivered, 0);
    assert_eq!(
      window_updates_in(&drain_tx(&mut srv)),
      vec![(StreamId::ZERO, 150)]
    );
    assert_eq!(
      srv.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );

    // Padded DATA (1 + 80 + 50 = 131 flow-controlled bytes).
    feed_all(&mut srv, &raw_padded_data(3, &[b'b'; 80], 50, true), |it| {
      if matches!(it, InboundItem::Data(_)) {
        delivered += 1;
      }
    })
    .expect("post-GOAWAY padded DATA ignored");
    assert_eq!(delivered, 0);
    assert_eq!(
      window_updates_in(&drain_tx(&mut srv)),
      vec![(StreamId::ZERO, 131)]
    );
    assert_eq!(
      srv.conn_recv_window_available(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
    );
    assert_eq!(srv.fatal_error(), None);
  }

  // Part 2: Post-GOAWAY DATA still counts against the connection receive window and triggers
  // GOAWAY(FLOW_CONTROL_ERROR) if it exceeds remaining connection capacity.
  {
    let limits = Limits::for_server()
      .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("cw")
      .with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
      .expect("iw");
    let mut srv = open_server_with_limits(limits, &[]);

    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("s1");
    let chunk = [b'c'; DEFAULT_MAX_FRAME_SIZE as usize];
    for len in [16_384usize, 16_384, 16_384, 16_373] {
      feed_all(&mut srv, &raw_data(1, &chunk[..len], false), |_| {}).expect("drain to 10");
    }
    assert_eq!(srv.conn_recv_window_available(), 10);

    srv.go_away(H2Error::NoError, b"").expect("go_away");
    let _ = drain_tx(&mut srv);

    let err = feed_all(&mut srv, &raw_data(3, &[b'z'; 11], false), |_| {})
      .expect_err("post-GOAWAY DATA exceeding conn window must fail");
    assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(1), H2Error::FlowControlError)]
    );
  }
}

#[test]
fn releasing_end_stream_data_emits_only_conn_window_update() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("iw")
    .with_connection_update_threshold(100)
    .with_stream_update_threshold(100);
  let mut srv = open_server_with_limits(limits, &[]);

  // Case A: Stream 1 enters HalfClosedRemote on DATA(END_STREAM).
  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("s1");
  feed_all(&mut srv, &raw_data(1, &[b'a'; 500], true), |_| {}).expect("s1 DATA END_STREAM");
  assert_eq!(
    srv.stream(sid(1)).expect("s1").state(),
    StreamState::HalfClosedRemote
  );
  let _ = drain_tx(&mut srv);

  srv.release_data(sid(1), 500).expect("release s1");
  srv.flush_window_updates().expect("flush");
  assert_eq!(
    window_updates_in(&drain_tx(&mut srv)),
    vec![(StreamId::ZERO, 500)]
  );

  // Case B: Stream 3 enters Closed(EndStream) on DATA(END_STREAM) after server END_STREAM.
  feed_all(
    &mut srv,
    &raw_headers(3, &post_block(), false, true),
    |_| {},
  )
  .expect("s3");
  srv
    .send_response(sid(3), &[(":status", "200")], true)
    .expect("200 END_STREAM");
  let _ = drain_tx(&mut srv);
  feed_all(&mut srv, &raw_data(3, &[b'b'; 400], true), |_| {}).expect("s3 DATA END_STREAM");
  assert!(srv.stream(sid(3)).is_none());

  srv.release_data(sid(3), 400).expect("release s3");
  srv.flush_window_updates().expect("flush");
  assert_eq!(
    window_updates_in(&drain_tx(&mut srv)),
    vec![(StreamId::ZERO, 400)]
  );
}

#[test]
fn empty_end_stream_data_accepted_on_zero_and_negative_recv_windows() {
  let limits = Limits::for_server()
    .with_connection_window_size(DEFAULT_INITIAL_WINDOW_SIZE)
    .expect("cw")
    .with_initial_window_size(1_000)
    .expect("iw")
    .with_connection_update_threshold(100)
    .with_stream_update_threshold(100);
  let mut srv = open_server_with_limits(limits, &[]);

  // Case 1: Zero stream receive window accepts 0-length DATA(END_STREAM).
  feed_all(
    &mut srv,
    &raw_headers(1, &post_block(), false, true),
    |_| {},
  )
  .expect("s1");
  feed_all(&mut srv, &raw_data(1, &[b'a'; 1_000], false), |_| {}).expect("drain s1 to 0");
  assert_eq!(srv.stream(sid(1)).expect("s1").recv_window_available(), 0);
  let _ = drain_tx(&mut srv);

  let mut saw_empty_end = false;
  feed_all(&mut srv, &raw_data(1, &[], true), |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == sid(1)
      && d.payload().is_empty()
      && d.end_stream()
    {
      saw_empty_end = true;
    }
  })
  .expect("0-length DATA(END_STREAM) accepted at zero window");
  assert!(saw_empty_end);
  assert_eq!(
    srv.stream(sid(1)).expect("s1").state(),
    StreamState::HalfClosedRemote
  );
  srv.release_data(sid(1), 1_000).expect("release s1");
  srv.flush_window_updates().expect("flush");
  assert_eq!(
    window_updates_in(&drain_tx(&mut srv)),
    vec![(StreamId::ZERO, 1_000)]
  );

  // Case 2: Negative stream receive window (after local SETTINGS reduction) accepts 0-length DATA(END_STREAM).
  feed_all(
    &mut srv,
    &raw_headers(3, &post_block(), false, true),
    |_| {},
  )
  .expect("s3");
  feed_all(&mut srv, &raw_data(3, &[b'b'; 600], false), |_| {}).expect("600 bytes on s3");
  srv
    .update_settings(
      SettingsUpdate::new()
        .with_initial_window_size(100)
        .expect("iw"),
    )
    .expect("reduce initial window");
  let _ = drain_tx(&mut srv);
  feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
  assert_eq!(
    srv.stream(sid(3)).expect("s3").recv_window_available(),
    -500
  );
  let _ = drain_tx(&mut srv);

  let mut saw_neg_end = false;
  feed_all(&mut srv, &raw_data(3, &[], true), |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == sid(3)
      && d.payload().is_empty()
      && d.end_stream()
    {
      saw_neg_end = true;
    }
  })
  .expect("0-length DATA(END_STREAM) accepted at negative window");
  assert!(saw_neg_end);
  assert_eq!(
    srv.stream(sid(3)).expect("s3").state(),
    StreamState::HalfClosedRemote
  );
  srv.release_data(sid(3), 600).expect("release s3");
  srv.flush_window_updates().expect("flush");
  assert_eq!(
    window_updates_in(&drain_tx(&mut srv)),
    vec![(StreamId::ZERO, 600)]
  );

  // Case 3: Late DATA on a locally reset closed stream still accounts against connection window.
  feed_all(
    &mut srv,
    &raw_headers(5, &post_block(), false, true),
    |_| {},
  )
  .expect("s5");
  srv.reset_stream(sid(5), H2Error::Cancel).expect("reset s5");
  let _ = drain_tx(&mut srv);
  feed_all(&mut srv, &raw_data(5, &[b'c'; 200], false), |_| {}).expect("late DATA ignored");
  assert_eq!(
    window_updates_in(&drain_tx(&mut srv)),
    vec![(StreamId::ZERO, 200)]
  );
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
}

// =========================================================================
// RFC 9113 §8.5 & RFC 8441: CONNECT and Extended CONNECT
// =========================================================================

#[test]
fn server_rejects_plain_connect_missing_authority_with_protocol_error() {
  for enable_extended in [false, true] {
    let limits = Limits::for_server().with_enable_connect_protocol(enable_extended);
    let mut srv = open_server_with_limits(limits, &[]);

    let cases = [
      hpack_block(&[(b":method", b"CONNECT")]),
      hpack_block(&[(b":method", b"CONNECT"), (b"host", b"tunnel.example:443")]),
    ];
    for (idx, block) in cases.iter().enumerate() {
      let id = (idx as u32) * 2 + 1;
      let mut rejected = None;
      let mut completed = false;
      feed_all(
        &mut srv,
        &raw_headers(id, block, false, true),
        |item| match item {
          InboundItem::HeadersRejected(ev) => rejected = Some(ev),
          InboundItem::HeadersComplete(_) => completed = true,
          _ => {}
        },
      )
      .expect("stream-scoped rejection");
      assert!(!completed);
      assert_eq!(
        rejected,
        Some(StreamErrorEvent::new(sid(id), H2Error::ProtocolError))
      );
      assert_eq!(
        rst_codes_for(&drain_tx(&mut srv), sid(id)),
        vec![H2Error::ProtocolError]
      );
      assert!(
        drain_events(&mut srv).contains(&Event::StreamError(StreamErrorEvent::new(
          sid(id),
          H2Error::ProtocolError
        )))
      );
      assert!(srv.stream(sid(id)).is_none());
    }

    // Connection remains healthy for subsequent valid requests.
    let mut saw_ok = false;
    feed_all(
      &mut srv,
      &raw_headers(5, &get_block(), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(5)) {
          saw_ok = true;
        }
      },
    )
    .expect("valid GET");
    assert!(saw_ok);
    assert_eq!(srv.fatal_error(), None);
  }
}

#[test]
fn server_rejects_plain_connect_malformed_authority_with_protocol_error() {
  let mut srv = open_server_with_limits(Limits::for_server(), &[]);

  let bad_authorities: &[&[u8]] = &[
    b"",
    b"tunnel.example",
    b"tunnel.example:",
    b"tunnel.example:0",
    b"tunnel.example:65536",
    b"tunnel.example:999999",
    b":443",
    b"user@tunnel.example:443",
    b"user:secret@tunnel.example:443",
    b"tunnel.example:443/path",
    b"tunnel.example:443#frag",
    b"tunnel.example:443?q=1",
    b"[::1:443",
    b"bad host:443",
    b"tunnel.example:abc",
  ];

  for (idx, &authority) in bad_authorities.iter().enumerate() {
    let id = (idx as u32) * 2 + 1;
    let block = hpack_block(&[(b":method", b"CONNECT"), (b":authority", authority)]);
    let mut rejected = None;
    let mut completed = false;
    feed_all(
      &mut srv,
      &raw_headers(id, &block, false, true),
      |item| match item {
        InboundItem::HeadersRejected(ev) => rejected = Some(ev),
        InboundItem::HeadersComplete(_) => completed = true,
        _ => {}
      },
    )
    .expect("stream-scoped PROTOCOL_ERROR");
    assert!(!completed, "malformed authority {authority:?} must fail");
    assert_eq!(
      rejected,
      Some(StreamErrorEvent::new(sid(id), H2Error::ProtocolError))
    );
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(id)),
      vec![H2Error::ProtocolError]
    );
    assert!(
      drain_events(&mut srv).contains(&Event::StreamError(StreamErrorEvent::new(
        sid(id),
        H2Error::ProtocolError
      )))
    );
    assert!(srv.stream(sid(id)).is_none());
  }

  // Valid plain CONNECT authorities (hostname:port and IPv6-literal:port) succeed on the same connection.
  let next_base = (bad_authorities.len() as u32) * 2 + 1;
  for (offset, &authority) in [
    b"tunnel.example:443".as_slice(),
    b"[2001:db8::1]:8443".as_slice(),
  ]
  .iter()
  .enumerate()
  {
    let id = next_base + (offset as u32) * 2;
    let block = hpack_block(&[(b":method", b"CONNECT"), (b":authority", authority)]);
    let mut accepted = false;
    feed_all(&mut srv, &raw_headers(id, &block, false, true), |item| {
      if let InboundItem::HeadersComplete(hc) = item
        && hc.stream_id() == sid(id)
        && hc.meta().is_connect()
      {
        accepted = true;
      }
    })
    .expect("valid plain CONNECT");
    assert!(accepted);
  }
  assert_eq!(srv.fatal_error(), None);
}

#[test]
fn server_rejects_non_connect_with_protocol_pseudo_even_when_enabled() {
  let limits = Limits::for_server().with_enable_connect_protocol(true);
  let mut srv = open_server_with_limits(limits, &[]);

  for (id, method, end_stream) in [
    (1u32, b"GET".as_slice(), true),
    (3u32, b"POST".as_slice(), false),
  ] {
    let block = hpack_block(&[
      (b":method", method),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/socket"),
      (b":protocol", b"websocket"),
    ]);
    let mut rejected = None;
    let mut completed = false;
    feed_all(
      &mut srv,
      &raw_headers(id, &block, end_stream, true),
      |item| match item {
        InboundItem::HeadersRejected(ev) => rejected = Some(ev),
        InboundItem::HeadersComplete(_) => completed = true,
        _ => {}
      },
    )
    .expect("stream-scoped PROTOCOL_ERROR");
    assert!(!completed);
    assert_eq!(
      rejected,
      Some(StreamErrorEvent::new(sid(id), H2Error::ProtocolError))
    );
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(id)),
      vec![H2Error::ProtocolError]
    );
    assert!(
      drain_events(&mut srv).contains(&Event::StreamError(StreamErrorEvent::new(
        sid(id),
        H2Error::ProtocolError
      )))
    );
    assert!(srv.stream(sid(id)).is_none());
  }

  // Confirm Extended CONNECT itself is genuinely enabled on this server.
  let ext_connect = hpack_block(&[
    (b":method", b"CONNECT"),
    (b":protocol", b"websocket"),
    (b":scheme", b"https"),
    (b":authority", b"ws.example"),
    (b":path", b"/socket"),
  ]);
  let mut ext_ok = false;
  feed_all(
    &mut srv,
    &raw_headers(5, &ext_connect, false, true),
    |item| {
      if let InboundItem::HeadersComplete(hc) = item
        && hc.stream_id() == sid(5)
        && hc.meta().is_extended_connect()
      {
        ext_ok = true;
      }
    },
  )
  .expect("valid Extended CONNECT");
  assert!(ext_ok);
  assert_eq!(srv.fatal_error(), None);
}

#[test]
fn client_rejects_response_with_protocol_pseudo_as_stream_protocol_error() {
  let mut cli = open_client_with_limits(
    Limits::for_client(),
    &[(SETTING_ENABLE_CONNECT_PROTOCOL, 1)],
  );

  // Stream 1: normal GET request.
  let s1 = cli.send_request(&GET_REQ, true).expect("s1");
  // Stream 3: Extended CONNECT request.
  let ext_req = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "ws.example"),
    (":path", "/chat"),
  ];
  let s3 = cli.send_request(&ext_req, false).expect("s3");
  let _ = drain_tx(&mut cli);

  let bad_resp = hpack_block(&[(b":status", b"200"), (b":protocol", b"websocket")]);
  for (target, end_stream) in [(s1, true), (s3, false)] {
    let mut rejected = None;
    let mut completed = false;
    feed_all(
      &mut cli,
      &raw_headers(target.get(), &bad_resp, end_stream, true),
      |item| match item {
        InboundItem::HeadersRejected(ev) => rejected = Some(ev),
        InboundItem::HeadersComplete(_) => completed = true,
        _ => {}
      },
    )
    .expect("stream-scoped PROTOCOL_ERROR");
    assert!(!completed);
    assert_eq!(
      rejected,
      Some(StreamErrorEvent::new(target, H2Error::ProtocolError))
    );
    let wire = drain_tx(&mut cli);
    assert!(goaways_in(&wire).is_empty());
    assert_eq!(rst_codes_for(&wire, target), vec![H2Error::ProtocolError]);
    assert!(
      drain_events(&mut cli).contains(&Event::StreamError(StreamErrorEvent::new(
        target,
        H2Error::ProtocolError
      )))
    );
    assert!(cli.stream(target).is_none());
  }

  // Connection remains healthy for a subsequent valid GET/200 exchange.
  let s5 = cli.send_request(&GET_REQ, true).expect("s5");
  let _ = drain_tx(&mut cli);
  let mut s5_ok = false;
  feed_all(
    &mut cli,
    &raw_headers(s5.get(), &status_200_block(), true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s5) {
        s5_ok = true;
      }
    },
  )
  .expect("s5 200");
  assert!(s5_ok);
  assert_eq!(cli.fatal_error(), None);
}

#[test]
fn content_length_ignored_for_connect_2xx_and_304_enforced_for_non_2xx() {
  // Part 1: Server ignores Content-Length mismatch on plain CONNECT and Extended CONNECT requests.
  {
    let limits = Limits::for_server().with_enable_connect_protocol(true);
    let mut srv = open_server_with_limits(limits, &[]);

    let plain_connect = hpack_block(&[
      (b":method", b"CONNECT"),
      (b":authority", b"tunnel.example:443"),
      (b"content-length", b"5"),
    ]);
    let ext_connect = hpack_block(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/tunnel"),
      (b"content-length", b"5"),
    ]);

    for (id, block) in [(1u32, &plain_connect), (3u32, &ext_connect)] {
      feed_all(&mut srv, &raw_headers(id, block, false, true), |_| {}).expect("CONNECT request");
      // Send 12 bytes (> declared 5) with END_STREAM -> accepted cleanly.
      let mut got = Vec::new();
      feed_all(&mut srv, &raw_data(id, b"twelve-bytes", true), |item| {
        if let InboundItem::Data(d) = item {
          got.extend_from_slice(d.payload());
        }
      })
      .expect("tunnel DATA ignores content-length");
      assert_eq!(got, b"twelve-bytes");
      assert!(rst_codes_for(&drain_tx(&mut srv), sid(id)).is_empty());
    }

    // Immediate END_STREAM (0 bytes != declared 5) on plain CONNECT is also accepted.
    feed_all(
      &mut srv,
      &raw_headers(5, &plain_connect, true, true),
      |_| {},
    )
    .expect("empty CONNECT with content-length");
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(5)).is_empty());
  }

  // Part 2: Client ignores Content-Length on 2xx CONNECT / Extended CONNECT responses and 304 responses,
  // while enforcing Content-Length on non-2xx CONNECT / Extended CONNECT responses.
  {
    let mut cli = open_client_with_limits(
      Limits::for_client(),
      &[(SETTING_ENABLE_CONNECT_PROTOCOL, 1)],
    );
    let plain_req = [(":method", "CONNECT"), (":authority", "tunnel.example:443")];
    let ext_req = [
      (":method", "CONNECT"),
      (":protocol", "websocket"),
      (":scheme", "https"),
      (":authority", "ws.example"),
      (":path", "/tunnel"),
    ];

    // 2xx responses to plain CONNECT (s1) and Extended CONNECT (s3) ignore Content-Length.
    let s1 = cli.send_request(&plain_req, false).expect("s1");
    let s3 = cli.send_request(&ext_req, false).expect("s3");
    let _ = drain_tx(&mut cli);
    let resp_200_cl5 = hpack_block(&[(b":status", b"200"), (b"content-length", b"5")]);
    for target in [s1, s3] {
      feed_all(
        &mut cli,
        &raw_headers(target.get(), &resp_200_cl5, false, true),
        |_| {},
      )
      .expect("200 CONNECT");
      let mut got = Vec::new();
      feed_all(
        &mut cli,
        &raw_data(target.get(), b"twelve-bytes", true),
        |item| {
          if let InboundItem::Data(d) = item {
            got.extend_from_slice(d.payload());
          }
        },
      )
      .expect("2xx CONNECT DATA ignores content-length");
      assert_eq!(got, b"twelve-bytes");
      assert!(rst_codes_for(&drain_tx(&mut cli), target).is_empty());
    }

    // 304 responses to GET ignore Content-Length (both HEADERS(END_STREAM) and empty DATA(END_STREAM)).
    let s5 = cli.send_request(&GET_REQ, true).expect("s5");
    let s7 = cli.send_request(&GET_REQ, true).expect("s7");
    let _ = drain_tx(&mut cli);
    let resp_304_cl500 = hpack_block(&[(b":status", b"304"), (b"content-length", b"500")]);
    feed_all(
      &mut cli,
      &raw_headers(s5.get(), &resp_304_cl500, true, true),
      |_| {},
    )
    .expect("304 END_STREAM");
    assert!(rst_codes_for(&drain_tx(&mut cli), s5).is_empty());

    feed_all(
      &mut cli,
      &raw_headers(s7.get(), &resp_304_cl500, false, true),
      |_| {},
    )
    .expect("304 no END_STREAM");
    feed_all(&mut cli, &raw_data(s7.get(), &[], true), |_| {}).expect("304 empty DATA END_STREAM");
    assert!(rst_codes_for(&drain_tx(&mut cli), s7).is_empty());

    // Non-2xx (403) CONNECT responses MUST enforce Content-Length:
    // (a) too many bytes on plain CONNECT -> RST_STREAM(PROTOCOL_ERROR)
    let s9 = cli.send_request(&plain_req, false).expect("s9");
    // (b) too few bytes at END_STREAM on Extended CONNECT -> RST_STREAM(PROTOCOL_ERROR)
    let s11 = cli.send_request(&ext_req, false).expect("s11");
    // (c) HEADERS(END_STREAM) with non-zero Content-Length on plain CONNECT -> RST_STREAM(PROTOCOL_ERROR)
    let s13 = cli.send_request(&plain_req, false).expect("s13");
    // (d) exact Content-Length match on Extended CONNECT -> accepted cleanly
    let s15 = cli.send_request(&ext_req, false).expect("s15");
    let _ = drain_tx(&mut cli);
    let _ = drain_events(&mut cli);

    let resp_403_cl5 = hpack_block(&[(b":status", b"403"), (b"content-length", b"5")]);

    feed_all(
      &mut cli,
      &raw_headers(s9.get(), &resp_403_cl5, false, true),
      |_| {},
    )
    .expect("403 s9");
    feed_all(&mut cli, &raw_data(s9.get(), b"123456", false), |_| {}).expect("overlong DATA");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s9),
      vec![H2Error::ProtocolError]
    );

    feed_all(
      &mut cli,
      &raw_headers(s11.get(), &resp_403_cl5, false, true),
      |_| {},
    )
    .expect("403 s11");
    feed_all(&mut cli, &raw_data(s11.get(), b"123", true), |_| {}).expect("short DATA END_STREAM");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s11),
      vec![H2Error::ProtocolError]
    );

    let mut s13_rejected = None;
    feed_all(
      &mut cli,
      &raw_headers(s13.get(), &resp_403_cl5, true, true),
      |item| {
        if let InboundItem::HeadersRejected(ev) = item {
          s13_rejected = Some(ev);
        }
      },
    )
    .expect("403 empty body mismatch");
    assert_eq!(
      s13_rejected,
      Some(StreamErrorEvent::new(s13, H2Error::ProtocolError))
    );
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s13),
      vec![H2Error::ProtocolError]
    );

    feed_all(
      &mut cli,
      &raw_headers(s15.get(), &resp_403_cl5, false, true),
      |_| {},
    )
    .expect("403 s15");
    let mut s15_body = Vec::new();
    feed_all(&mut cli, &raw_data(s15.get(), b"exact", true), |item| {
      if let InboundItem::Data(d) = item {
        s15_body.extend_from_slice(d.payload());
      }
    })
    .expect("exact 403 body");
    assert_eq!(s15_body, b"exact");
    assert!(rst_codes_for(&drain_tx(&mut cli), s15).is_empty());
    assert_eq!(cli.fatal_error(), None);
  }
}

// =========================================================================
// RFC 9113 §§6.6, 6.10: PUSH_PROMISE decoding, monotonicity, and lifecycle
// =========================================================================

#[test]
fn push_promise_decodes_empty_fragment_max_padding_and_continuations() {
  // Part 1: Frame codec decoding of empty fragment, pad_len=0, and pad_len=255 (256 wire octets).
  {
    let empty_unpadded = raw_push_promise(1, 2, &[], false);
    let (consumed, raw) =
      decode_frame(&empty_unpadded, DEFAULT_MAX_FRAME_SIZE).expect("empty PUSH_PROMISE");
    assert_eq!(consumed, empty_unpadded.len());
    let RawFrame::PushPromise(pp) = raw else {
      panic!("expected PUSH_PROMISE");
    };
    assert_eq!(pp.stream_id(), sid(1));
    assert_eq!(pp.promised_stream_id(), sid(2));
    assert_eq!(pp.pad_len(), None);
    assert!(pp.fragment().is_empty());
    assert!(!pp.end_headers());

    let pad_zero = raw_padded_push_promise(1, 2, &[0x82, 0x87], 0, true);
    let (_, raw) = decode_frame(&pad_zero, DEFAULT_MAX_FRAME_SIZE).expect("pad=0 PUSH_PROMISE");
    let RawFrame::PushPromise(pp) = raw else {
      panic!("expected PUSH_PROMISE");
    };
    assert_eq!(pp.pad_len(), Some(0));
    assert_eq!(pp.fragment(), [0x82u8, 0x87].as_slice());
    assert!(pp.end_headers());

    let pad_max_empty = raw_padded_push_promise(1, 4, &[], 255, false);
    let (_, raw) =
      decode_frame(&pad_max_empty, DEFAULT_MAX_FRAME_SIZE).expect("pad=255 empty PUSH_PROMISE");
    let RawFrame::PushPromise(pp) = raw else {
      panic!("expected PUSH_PROMISE");
    };
    assert_eq!(pp.promised_stream_id(), sid(4));
    assert_eq!(pp.pad_len(), Some(255));
    assert!(pp.fragment().is_empty());
    assert!(!pp.end_headers());

    let pad_max_data = raw_padded_push_promise(1, 6, &[0x82, 0x87, 0x84], 255, true);
    let (_, raw) =
      decode_frame(&pad_max_data, DEFAULT_MAX_FRAME_SIZE).expect("pad=255 non-empty PUSH_PROMISE");
    let RawFrame::PushPromise(pp) = raw else {
      panic!("expected PUSH_PROMISE");
    };
    assert_eq!(pp.promised_stream_id(), sid(6));
    assert_eq!(pp.pad_len(), Some(255));
    assert_eq!(pp.fragment(), [0x82u8, 0x87, 0x84].as_slice());
    assert!(pp.end_headers());
  }

  // Part 2: Connection<Client> reassembles padded empty-fragment PUSH_PROMISE + CONTINUATION frames.
  {
    let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let s1 = cli.send_request(&GET_REQ, true).expect("s1");
    let _ = drain_tx(&mut cli);

    let mut full_block = get_block();
    hpack_literal(&mut full_block, b"x-pp-cont", b"reassembled", true);
    let mid = full_block.len() / 2;

    let mut wire = raw_padded_push_promise(s1.get(), 2, &[], 255, false);
    wire.extend_from_slice(&raw_continuation(s1.get(), &full_block[..mid], false));
    wire.extend_from_slice(&raw_continuation(s1.get(), &full_block[mid..], true));

    feed_all(&mut cli, &wire, |_| {}).expect("padded PUSH_PROMISE + CONTINUATIONs");
    assert_eq!(cli.fatal_error(), None);
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), sid(2)),
      vec![H2Error::RefusedStream]
    );

    // Response on stream 1 referencing dynamic index 62 verifies the reassembled block was decoded.
    let mut resp = status_200_block();
    resp.push(0x80 | 62);
    let mut saw_dynamic = false;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &resp, true, true),
      |item| {
        if let InboundItem::HeaderField(hf) = item
          && hf.field().name() == b"x-pp-cont"
          && hf.field().value() == b"reassembled"
        {
          saw_dynamic = true;
        }
      },
    )
    .expect("response using dynamic entry from CONTINUATION");
    assert!(saw_dynamic);
  }
}

#[test]
fn push_promise_non_increasing_promised_stream_id_triggers_goaway() {
  // Duplicate (equal: 4 then 4) and strictly lower (4 then 2) promised IDs both fail with GOAWAY(PROTOCOL_ERROR).
  for second_promised in [4u32, 2u32] {
    let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let s1 = cli.send_request(&GET_REQ, false).expect("s1");
    let _ = drain_tx(&mut cli);

    feed_all(
      &mut cli,
      &raw_push_promise(s1.get(), 4, &get_block(), true),
      |_| {},
    )
    .expect("first PUSH_PROMISE(4) refused cleanly");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), sid(4)),
      vec![H2Error::RefusedStream]
    );
    assert_eq!(cli.last_peer_stream_id(), sid(4));

    let err = feed_all(
      &mut cli,
      &raw_push_promise(s1.get(), second_promised, &get_block(), true),
      |_| {},
    )
    .expect_err("non-increasing promised stream ID must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert_eq!(cli.fatal_error(), Some(H2Error::ProtocolError));
    assert!(cli.is_closed());
    assert_eq!(
      goaways_in(&drain_tx(&mut cli)),
      vec![(sid(4), H2Error::ProtocolError)]
    );
  }
}

#[test]
fn push_promise_on_idle_associated_stream_triggers_goaway_protocol_error() {
  // Case 1: enable_push(true), no streams opened at all (associated stream 1 is idle).
  {
    let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let err = feed_all(
      &mut cli,
      &raw_push_promise(1, 2, &get_block(), true),
      |_| {},
    )
    .expect_err("PUSH_PROMISE on idle stream 1 must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert_eq!(
      goaways_in(&drain_tx(&mut cli)),
      vec![(StreamId::ZERO, H2Error::ProtocolError)]
    );
  }

  // Case 2: enable_push(true), stream 1 open, associated stream 3 never opened (idle).
  {
    let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let _ = cli.send_request(&GET_REQ, false).expect("s1");
    let _ = drain_tx(&mut cli);
    let err = feed_all(
      &mut cli,
      &raw_push_promise(3, 2, &get_block(), true),
      |_| {},
    )
    .expect_err("PUSH_PROMISE on idle stream 3 must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert_eq!(
      goaways_in(&drain_tx(&mut cli)),
      vec![(StreamId::ZERO, H2Error::ProtocolError)]
    );
  }

  // Case 3: pre-ACK client (default ENABLE_PUSH=0 not yet ACKed), associated stream 1 is idle.
  {
    let mut cli = Connection::<Client>::new(Limits::for_client());
    cli.start().expect("start");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_settings(&[]), |_| {}).expect("server settings");
    let _ = drain_tx(&mut cli);
    let err = feed_all(
      &mut cli,
      &raw_push_promise(1, 2, &get_block(), true),
      |_| {},
    )
    .expect_err("pre-ACK PUSH_PROMISE on idle stream 1 must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert_eq!(
      goaways_in(&drain_tx(&mut cli)),
      vec![(StreamId::ZERO, H2Error::ProtocolError)]
    );
  }
}

#[test]
fn post_goaway_push_promise_above_cutoff_keeps_hpack_sync_without_reserving() {
  // Case 1: GOAWAY(last_stream_id = 0), incoming PUSH_PROMISE(promised = 2).
  {
    let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let s1 = cli.send_request(&GET_REQ, true).expect("s1");
    let _ = drain_tx(&mut cli);

    cli.go_away(H2Error::NoError, b"").expect("go_away");
    assert_eq!(
      goaways_in(&drain_tx(&mut cli)),
      vec![(StreamId::ZERO, H2Error::NoError)]
    );
    let _ = drain_events(&mut cli);
    assert_eq!(cli.last_peer_stream_id(), StreamId::ZERO);

    let mut pp_block = get_block();
    hpack_literal(&mut pp_block, b"x-post-goaway-push", b"hpack-kept", true);
    feed_all(
      &mut cli,
      &raw_push_promise(s1.get(), 2, &pp_block, true),
      |_| {},
    )
    .expect("post-GOAWAY PUSH_PROMISE discarded cleanly");

    assert!(drain_tx(&mut cli).is_empty());
    assert!(drain_events(&mut cli).is_empty());
    assert!(cli.stream(sid(2)).is_none());
    assert_eq!(cli.last_peer_stream_id(), StreamId::ZERO);

    // Surviving stream 1 decodes a response referencing dynamic index 62 inserted by the discarded push.
    let mut resp = status_200_block();
    resp.push(0x80 | 62);
    let mut saw_synced = false;
    let mut completed = false;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &resp, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.field().name() == b"x-post-goaway-push" && hf.field().value() == b"hpack-kept" =>
        {
          saw_synced = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => completed = true,
        _ => {}
      },
    )
    .expect("HPACK dynamic table must stay synchronized");
    assert!(saw_synced);
    assert!(completed);
  }

  // Case 2: Non-zero cutoff GOAWAY(last_stream_id = 2), incoming PUSH_PROMISE(promised = 4).
  {
    let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let s1 = cli.send_request(&GET_REQ, true).expect("s1");
    let _ = drain_tx(&mut cli);

    feed_all(
      &mut cli,
      &raw_push_promise(s1.get(), 2, &get_block(), true),
      |_| {},
    )
    .expect("pre-GOAWAY push 2");
    let _ = drain_tx(&mut cli);
    let _ = drain_events(&mut cli);
    assert_eq!(cli.last_peer_stream_id(), sid(2));

    cli.go_away(H2Error::NoError, b"").expect("go_away(2)");
    assert_eq!(
      goaways_in(&drain_tx(&mut cli)),
      vec![(sid(2), H2Error::NoError)]
    );

    let mut pp_block = get_block();
    hpack_literal(&mut pp_block, b"x-after-cutoff", b"still-synced", true);
    feed_all(
      &mut cli,
      &raw_push_promise(s1.get(), 4, &pp_block, true),
      |_| {},
    )
    .expect("post-GOAWAY push 4 discarded");
    assert!(drain_tx(&mut cli).is_empty());
    assert!(cli.stream(sid(4)).is_none());
    assert_eq!(cli.last_peer_stream_id(), sid(2));

    let mut resp = status_200_block();
    resp.push(0x80 | 62);
    let mut saw_synced = false;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &resp, true, true),
      |item| {
        if let InboundItem::HeaderField(hf) = item
          && hf.field().name() == b"x-after-cutoff"
          && hf.field().value() == b"still-synced"
        {
          saw_synced = true;
        }
      },
    )
    .expect("HPACK sync after cutoff");
    assert!(saw_synced);
  }
}

#[test]
fn racing_headers_on_refused_promised_stream_stay_hpack_synchronized() {
  let mut cli = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
  let s1 = cli.send_request(&GET_REQ, true).expect("s1");
  let _ = drain_tx(&mut cli);

  // Server sends PUSH_PROMISE(assoc=1, promised=2) inserting dynamic index 62.
  let mut pp_block = get_block();
  hpack_literal(&mut pp_block, b"x-push-promise", b"entry-1", true);
  feed_all(
    &mut cli,
    &raw_push_promise(s1.get(), 2, &pp_block, true),
    |_| {},
  )
  .expect("push refused");
  assert_eq!(
    rst_codes_for(&drain_tx(&mut cli), sid(2)),
    vec![H2Error::RefusedStream]
  );
  let _ = drain_events(&mut cli);

  // Racing push response HEADERS + CONTINUATION + DATA arrives on refused stream 2:
  // references index 62 and inserts a new entry (shifting entry-1 to index 63).
  let mut part1 = status_200_block();
  part1.push(0x80 | 62);
  let mut part2 = Vec::new();
  hpack_literal(&mut part2, b"x-push-response", b"entry-2", true);

  let mut racing = raw_headers(2, &part1, false, false);
  racing.extend_from_slice(&raw_continuation(2, &part2, true));
  racing.extend_from_slice(&raw_data(2, b"racing-push-body", true));

  let mut delivered_for_s2 = 0usize;
  feed_all(&mut cli, &racing, |item| match item {
    InboundItem::HeaderField(hf) if hf.stream_id() == sid(2) => delivered_for_s2 += 1,
    InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(2) => delivered_for_s2 += 1,
    InboundItem::Data(d) if d.stream_id() == sid(2) => delivered_for_s2 += 1,
    _ => {}
  })
  .expect("racing frames on refused promised stream must not fail connection");
  assert_eq!(delivered_for_s2, 0);
  assert_eq!(cli.fatal_error(), None);
  let racing_tx = drain_tx(&mut cli);
  assert!(goaways_in(&racing_tx).is_empty());
  assert!(rst_codes_for(&racing_tx, sid(2)).is_empty());

  // Response on stream 1 references both dynamic index 62 (entry-2) and 63 (entry-1).
  let mut resp = status_200_block();
  resp.push(0x80 | 62);
  resp.push(0x80 | 63);
  let mut saw_entry_1 = false;
  let mut saw_entry_2 = false;
  let mut completed = false;
  feed_all(
    &mut cli,
    &raw_headers(s1.get(), &resp, true, true),
    |item| match item {
      InboundItem::HeaderField(hf) => {
        if hf.field().name() == b"x-push-promise" && hf.field().value() == b"entry-1" {
          saw_entry_1 = true;
        }
        if hf.field().name() == b"x-push-response" && hf.field().value() == b"entry-2" {
          saw_entry_2 = true;
        }
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => completed = true,
      _ => {}
    },
  )
  .expect("HPACK table must stay in sync across racing push response");
  assert!(saw_entry_1);
  assert!(saw_entry_2);
  assert!(completed);
}

// =========================================================================
// RFC 9113 §10.5: Control-frame queue caps and reset DoS accounting
// =========================================================================

#[test]
fn undrained_settings_and_ping_floods_trigger_goaway_enhance_your_calm() {
  // Part 1: Server SETTINGS flood while TX is undrained -> GOAWAY(ENHANCE_YOUR_CALM).
  {
    let limits = Limits::for_server().with_max_pending_control_frames(4);
    let mut srv = open_server_with_limits(limits, &[]);

    for _ in 0..4 {
      feed_all(&mut srv, &raw_settings(&[]), |_| {}).expect("within pending reply cap");
    }
    assert_eq!(srv.fatal_error(), None);

    let err = feed_all(&mut srv, &raw_settings(&[]), |_| {})
      .expect_err("5th undrained SETTINGS must trigger ENHANCE_YOUR_CALM");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(srv.fatal_error(), Some(H2Error::EnhanceYourCalm));
    assert!(srv.is_closed());

    let wire = drain_tx(&mut srv);
    assert_eq!(
      goaways_in(&wire),
      vec![(StreamId::ZERO, H2Error::EnhanceYourCalm)]
    );
    assert!(
      drain_events(&mut srv).contains(&Event::ConnError(ConnErrorEvent::new(
        H2Error::EnhanceYourCalm
      )))
    );
  }

  // Part 2: Client SETTINGS flood and PING flood while TX is undrained -> GOAWAY(ENHANCE_YOUR_CALM).
  {
    let limits = Limits::for_client().with_max_pending_control_frames(3);
    let mut cli_settings = open_client_with_limits(limits, &[]);
    for _ in 0..3 {
      feed_all(&mut cli_settings, &raw_settings(&[]), |_| {}).expect("within cap");
    }
    let err = feed_all(&mut cli_settings, &raw_settings(&[]), |_| {})
      .expect_err("client SETTINGS flood must trigger ENHANCE_YOUR_CALM");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(
      goaways_in(&drain_tx(&mut cli_settings)),
      vec![(StreamId::ZERO, H2Error::EnhanceYourCalm)]
    );

    let mut cli_ping = open_client_with_limits(limits, &[]);
    for i in 0u8..3 {
      feed_all(&mut cli_ping, &raw_ping([i; 8], false), |_| {}).expect("within cap");
    }
    let err = feed_all(&mut cli_ping, &raw_ping([9u8; 8], false), |_| {})
      .expect_err("client PING flood must trigger ENHANCE_YOUR_CALM");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(
      goaways_in(&drain_tx(&mut cli_ping)),
      vec![(StreamId::ZERO, H2Error::EnhanceYourCalm)]
    );
  }

  // Part 3: Draining replies prevents triggering the cap across many frames.
  {
    let limits = Limits::for_server().with_max_pending_control_frames(3);
    let mut srv = open_server_with_limits(limits, &[]);
    for i in 0u8..10 {
      feed_all(&mut srv, &raw_settings(&[]), |_| {}).expect("drained SETTINGS");
      assert!(has_settings_ack(&drain_tx(&mut srv)));
      feed_all(&mut srv, &raw_ping([i; 8], false), |_| {}).expect("drained PING");
      let _ = drain_tx(&mut srv);
      let _ = drain_events(&mut srv);
    }
    assert_eq!(srv.fatal_error(), None);
  }
}

#[test]
fn queued_rst_stream_and_mixed_control_replies_share_pending_queue_cap() {
  let bad_headers = hpack_block(&[
    (b":method", b"GET"),
    (b":authority", b"flow.example"),
    (b":path", b"/missing-scheme"),
  ]);

  // Part 1: Peer-provoked RST_STREAM replies alone saturate max_pending_control_frames.
  {
    let limits = Limits::for_server()
      .with_max_pending_control_frames(4)
      .with_max_peer_stream_errors(100);
    let mut srv = open_server_with_limits(limits, &[]);

    for i in 0u32..4 {
      let id = 2 * i + 1;
      feed_all(&mut srv, &raw_headers(id, &bad_headers, true, true), |_| {})
        .expect("within reply queue cap");
    }
    assert_eq!(srv.fatal_error(), None);

    let err = feed_all(&mut srv, &raw_headers(9, &bad_headers, true, true), |_| {})
      .expect_err("5th queued RST_STREAM must overflow pending control-frame cap");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(srv.fatal_error(), Some(H2Error::EnhanceYourCalm));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(9), H2Error::EnhanceYourCalm)]
    );
  }

  // Part 2: Concurrency-refused RST_STREAM(REFUSED_STREAM) replies also obey the cap.
  {
    let limits = Limits::for_server()
      .with_max_concurrent_streams(1)
      .with_max_pending_control_frames(3)
      .with_max_peer_stream_errors(100);
    let mut srv = open_server_with_limits(limits, &[]);
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("s1");
    let _ = drain_tx(&mut srv);

    for id in [3u32, 5, 7] {
      feed_all(&mut srv, &raw_headers(id, &get_block(), true, true), |_| {})
        .expect("refused within queue cap");
    }
    let err = feed_all(&mut srv, &raw_headers(9, &get_block(), true, true), |_| {})
      .expect_err("4th queued REFUSED_STREAM must overflow pending control-frame cap");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(9), H2Error::EnhanceYourCalm)]
    );
  }

  // Part 3: Combined mix of RST_STREAM + PING ACK + SETTINGS ACK shares the same cap.
  {
    let limits = Limits::for_server()
      .with_max_pending_control_frames(5)
      .with_max_peer_stream_errors(100);
    let mut srv = open_server_with_limits(limits, &[]);

    // 2 RST_STREAM + 1 PING ACK + 2 SETTINGS ACK = 5 queued replies (at cap).
    feed_all(&mut srv, &raw_headers(1, &bad_headers, true, true), |_| {}).expect("rst 1");
    feed_all(&mut srv, &raw_headers(3, &bad_headers, true, true), |_| {}).expect("rst 2");
    feed_all(&mut srv, &raw_ping(*b"mix-ping", false), |_| {}).expect("ping ack");
    feed_all(&mut srv, &raw_settings(&[]), |_| {}).expect("settings ack 1");
    feed_all(&mut srv, &raw_settings(&[]), |_| {}).expect("settings ack 2");
    assert_eq!(srv.fatal_error(), None);

    // Next peer-provoked RST_STREAM overflows the shared 5-entry cap.
    let err = feed_all(&mut srv, &raw_headers(5, &bad_headers, true, true), |_| {})
      .expect_err("mixed control replies over cap must fail");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(5), H2Error::EnhanceYourCalm)]
    );
  }
}

#[test]
fn local_no_error_and_cancel_resets_do_not_count_toward_peer_error_limit() {
  // Server side: 10 local NO_ERROR / CANCEL resets must not consume max_peer_stream_errors(3).
  {
    let limits = Limits::for_server().with_max_peer_stream_errors(3);
    let mut srv = open_server_with_limits(limits, &[]);

    for i in 0u32..10 {
      let id = 2 * i + 1;
      feed_all(
        &mut srv,
        &raw_headers(id, &post_block(), false, true),
        |_| {},
      )
      .expect("open");
      if i < 5 {
        // RFC 9113 §8.1 early response followed by RST_STREAM(NO_ERROR).
        srv
          .send_response(sid(id), &[(":status", "200")], true)
          .expect("early 200");
        srv
          .reset_stream(sid(id), H2Error::NoError)
          .expect("reset NO_ERROR");
        assert_eq!(
          rst_codes_for(&drain_tx(&mut srv), sid(id)),
          vec![H2Error::NoError]
        );
      } else {
        srv
          .reset_stream(sid(id), H2Error::Cancel)
          .expect("reset CANCEL");
        assert_eq!(
          rst_codes_for(&drain_tx(&mut srv), sid(id)),
          vec![H2Error::Cancel]
        );
      }
      let _ = drain_events(&mut srv);
    }
    assert_eq!(srv.fatal_error(), None);
    assert!(!srv.is_closed());

    // Verify the entire max_peer_stream_errors(3) budget is still untouched:
    // 3 malformed requests produce stream errors, and only the 4th aborts with ENHANCE_YOUR_CALM.
    let bad = hpack_block(&[
      (b":method", b"GET"),
      (b":authority", b"flow.example"),
      (b":path", b"/bad"),
    ]);
    for id in [21u32, 23, 25] {
      feed_all(&mut srv, &raw_headers(id, &bad, true, true), |_| {}).expect("peer error 1..=3");
      assert_eq!(
        rst_codes_for(&drain_tx(&mut srv), sid(id)),
        vec![H2Error::ProtocolError]
      );
      let _ = drain_events(&mut srv);
    }
    let err = feed_all(&mut srv, &raw_headers(27, &bad, true, true), |_| {})
      .expect_err("4th peer stream error must exceed limit of 3");
    assert_eq!(err, Error::Protocol(H2Error::EnhanceYourCalm));
    assert_eq!(
      goaways_in(&drain_tx(&mut srv)),
      vec![(sid(27), H2Error::EnhanceYourCalm)]
    );
  }

  // Client side: local CANCEL and NO_ERROR resets well above max_peer_stream_errors(3) succeed.
  {
    let limits = Limits::for_client().with_max_peer_stream_errors(3);
    let mut cli = open_client_with_limits(limits, &[]);

    for i in 0u32..8 {
      let s = cli.send_request(&POST_REQ, false).expect("open");
      let code = if i < 4 {
        H2Error::Cancel
      } else {
        H2Error::NoError
      };
      cli.reset_stream(s, code).expect("local reset");
      assert_eq!(rst_codes_for(&drain_tx(&mut cli), s), vec![code]);
    }
    assert_eq!(cli.fatal_error(), None);

    let final_s = cli.send_request(&GET_REQ, true).expect("final request");
    let _ = drain_tx(&mut cli);
    let mut ok = false;
    feed_all(
      &mut cli,
      &raw_headers(final_s.get(), &status_200_block(), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == final_s) {
          ok = true;
        }
      },
    )
    .expect("connection stays healthy");
    assert!(ok);
  }
}
