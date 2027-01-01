//! Wire-level conformance tests for normative HTTP/2 requirements across RFC 9113,
//! RFC 7541, RFC 8441, and RFC 9218 on `h2_proto::Connection`.
#![cfg(any(feature = "alloc", feature = "std"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, DEFAULT_MAX_FRAME_SIZE, Error, Event,
  FRAME_HEADER_LEN, FrameType, H2Error, HeaderField, Headers, InboundItem, Limits, Priority, Role,
  Server, SettingsUpdate, StreamId,
  frame::{
    Flags, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_ENABLE_PUSH, SETTING_INITIAL_WINDOW_SIZE,
    SETTING_MAX_CONCURRENT_STREAMS, SETTING_MAX_FRAME_SIZE, SETTING_NO_RFC7540_PRIORITIES,
    decode_frame, decode_header, encode_ping, encode_settings_ack,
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

/// Builds a raw HTTP/2 frame with arbitrary type, flags, 32-bit stream field, and payload.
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

fn raw_priority_update(stream_header: u32, prioritized_id: u32, value: &[u8]) -> Vec<u8> {
  let mut payload = Vec::with_capacity(4 + value.len());
  payload.extend_from_slice(&prioritized_id.to_be_bytes());
  payload.extend_from_slice(value);
  raw_frame(0x10, 0x00, stream_header, &payload)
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

fn hpack_size_update(out: &mut Vec<u8>, new_size: usize) {
  hpack_push_int(out, 0x20, 5, new_size);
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
    (b":authority", b"a.example"),
    (b":path", b"/"),
  ])
}

fn status_200_block() -> Vec<u8> {
  hpack_block(&[(b":status", b"200")])
}

fn get_headers() -> SliceHeaders<'static> {
  SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/"),
  ])
}

fn head_headers() -> SliceHeaders<'static> {
  SliceHeaders(&[
    (b":method", b"HEAD"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/"),
  ])
}

fn drain_tx<R: Role>(conn: &mut Connection<R>) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(tx) = conn.poll_transmit() {
    let bytes = tx.bytes().to_vec();
    let len = bytes.len();
    out.extend_from_slice(&bytes);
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

fn parse_wire_frames(mut bytes: &[u8]) -> Vec<(h2_proto::FrameHeader, Vec<u8>)> {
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

fn has_goaway(wire: &[u8], expected_code: H2Error) -> bool {
  for (hdr, payload) in parse_wire_frames(wire) {
    if hdr.frame_type() == FrameType::GoAway && payload.len() >= 8 {
      let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
      if H2Error::from_code(code) == expected_code {
        return true;
      }
    }
  }
  false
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

// =========================================================================
// RFC 9113 §4.3.1: HPACK dynamic table size reduction enforcement
// =========================================================================

#[test]
fn rfc9113_s4_3_1_server_enforces_initial_and_mid_connection_table_size_reduction() {
  for mid_connection in [false, true] {
    let make_reduced_server = || {
      if !mid_connection {
        open_server_with_limits(Limits::for_server().with_header_table_size(128), &[])
      } else {
        let mut srv = open_server();
        let req1 = raw_headers(1, &get_block(), true, true);
        feed_all(&mut srv, &req1, |_| {}).expect("initial request");
        srv
          .send_response(sid(1), &SliceHeaders(&[(b":status", b"200")]), true)
          .expect("response 1");
        srv
          .update_settings(SettingsUpdate::new().with_header_table_size(128))
          .expect("update_settings");
        let _ = drain_tx(&mut srv);
        feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("settings ack");
        let _ = drain_tx(&mut srv);
        let _ = drain_events(&mut srv);
        srv
      }
    };
    let next_sid = if mid_connection { 3 } else { 1 };

    // 1. Missing dynamic table size update -> COMPRESSION_ERROR.
    {
      let mut srv = make_reduced_server();
      let err = feed_all(
        &mut srv,
        &raw_headers(next_sid, &get_block(), true, true),
        |_| {},
      )
      .expect_err("missing size update must fail");
      assert_eq!(err, Error::Protocol(H2Error::CompressionError));
      assert!(has_goaway(&drain_tx(&mut srv), H2Error::CompressionError));
    }

    // 2. Dynamic table size update larger than reduced limit (256 > 128) -> COMPRESSION_ERROR.
    {
      let mut srv = make_reduced_server();
      let mut block = Vec::new();
      hpack_size_update(&mut block, 256);
      block.extend_from_slice(&get_block());
      let err = feed_all(&mut srv, &raw_headers(next_sid, &block, true, true), |_| {})
        .expect_err("oversized size update must fail");
      assert_eq!(err, Error::Protocol(H2Error::CompressionError));
      assert!(has_goaway(&drain_tx(&mut srv), H2Error::CompressionError));
    }

    // 3. Empty field block without size update -> COMPRESSION_ERROR.
    {
      let mut srv = make_reduced_server();
      let err = feed_all(&mut srv, &raw_headers(next_sid, &[], true, true), |_| {})
        .expect_err("empty block omitting size update must fail");
      assert_eq!(err, Error::Protocol(H2Error::CompressionError));
      assert!(has_goaway(&drain_tx(&mut srv), H2Error::CompressionError));
    }

    // 4. Conformant dynamic table size update (128 <= 128) -> accepted.
    {
      let mut srv = make_reduced_server();
      let mut block = Vec::new();
      hpack_size_update(&mut block, 128);
      block.extend_from_slice(&get_block());
      let mut completed = false;
      feed_all(
        &mut srv,
        &raw_headers(next_sid, &block, true, true),
        |item| {
          if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(next_sid)) {
            completed = true;
          }
        },
      )
      .expect("conformant update must succeed");
      assert!(completed);
    }
  }
}

#[test]
fn rfc9113_s4_3_1_client_enforces_initial_and_mid_connection_table_size_reduction() {
  for mid_connection in [false, true] {
    let make_reduced_client = || -> (Connection<Client>, StreamId) {
      if !mid_connection {
        let mut cli =
          open_client_with_limits(Limits::for_client().with_header_table_size(128), &[]);
        let s1 = cli.send_request(&get_headers(), true).expect("s1");
        let _ = drain_tx(&mut cli);
        (cli, s1)
      } else {
        let mut cli = open_client();
        let s1 = cli.send_request(&get_headers(), true).expect("s1");
        let _ = drain_tx(&mut cli);
        feed_all(
          &mut cli,
          &raw_headers(s1.get(), &status_200_block(), true, true),
          |_| {},
        )
        .expect("resp 1");
        cli
          .update_settings(SettingsUpdate::new().with_header_table_size(128))
          .expect("update_settings");
        let _ = drain_tx(&mut cli);
        feed_all(&mut cli, &raw_settings_ack(), |_| {}).expect("settings ack");
        let s3 = cli.send_request(&get_headers(), true).expect("s3");
        let _ = drain_tx(&mut cli);
        let _ = drain_events(&mut cli);
        (cli, s3)
      }
    };

    // 1. Missing update -> COMPRESSION_ERROR.
    {
      let (mut cli, s) = make_reduced_client();
      let err = feed_all(
        &mut cli,
        &raw_headers(s.get(), &status_200_block(), true, true),
        |_| {},
      )
      .expect_err("missing size update must fail");
      assert_eq!(err, Error::Protocol(H2Error::CompressionError));
      assert!(has_goaway(&drain_tx(&mut cli), H2Error::CompressionError));
    }

    // 2. Oversized update (256 > 128) -> COMPRESSION_ERROR.
    {
      let (mut cli, s) = make_reduced_client();
      let mut block = Vec::new();
      hpack_size_update(&mut block, 256);
      block.extend_from_slice(&status_200_block());
      let err = feed_all(&mut cli, &raw_headers(s.get(), &block, true, true), |_| {})
        .expect_err("oversized update must fail");
      assert_eq!(err, Error::Protocol(H2Error::CompressionError));
      assert!(has_goaway(&drain_tx(&mut cli), H2Error::CompressionError));
    }

    // 3. Empty block -> COMPRESSION_ERROR.
    {
      let (mut cli, s) = make_reduced_client();
      let err = feed_all(&mut cli, &raw_headers(s.get(), &[], true, true), |_| {})
        .expect_err("empty block must fail");
      assert_eq!(err, Error::Protocol(H2Error::CompressionError));
      assert!(has_goaway(&drain_tx(&mut cli), H2Error::CompressionError));
    }

    // 4. Conformant update (128) -> accepted.
    {
      let (mut cli, s) = make_reduced_client();
      let mut block = Vec::new();
      hpack_size_update(&mut block, 128);
      block.extend_from_slice(&status_200_block());
      let mut completed = false;
      feed_all(
        &mut cli,
        &raw_headers(s.get(), &block, true, true),
        |item| {
          if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s) {
            completed = true;
          }
        },
      )
      .expect("conformant update must succeed");
      assert!(completed);
    }
  }
}

// =========================================================================
// RFC 9113 §6.5.2 / §6.6: PUSH_PROMISE rejection and wire rules
// =========================================================================

#[test]
fn rfc9113_s6_6_push_promise_rules_on_client_and_server() {
  // 1. Client after SETTINGS(ENABLE_PUSH=0) ACK rejects PUSH_PROMISE with PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let pp = raw_push_promise(s1.get(), 2, &get_block(), true);
    let err = feed_all(&mut cli, &pp, |_| {}).expect_err("post-ACK PUSH_PROMISE must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }

  // 2. Server rejects any PUSH_PROMISE with PROTOCOL_ERROR.
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), false, true), |_| {}).expect("s1");
    let _ = drain_tx(&mut srv);
    let pp = raw_push_promise(1, 2, &get_block(), true);
    let err = feed_all(&mut srv, &pp, |_| {}).expect_err("server PUSH_PROMISE must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut srv), H2Error::ProtocolError));
  }

  // Helper: client that received server SETTINGS but NOT yet SETTINGS ACK, with stream 1 open.
  let make_pre_ack_client = || {
    let mut cli = Connection::<Client>::new(Limits::for_client());
    cli.start().expect("start");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_settings(&[]), |_| {}).expect("server settings");
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    assert_eq!(s1, sid(1));
    let _ = drain_tx(&mut cli);
    let _ = drain_events(&mut cli);
    cli
  };

  // 3. Pre-ACK PUSH_PROMISE with associated stream 0 -> PROTOCOL_ERROR.
  {
    let mut cli = make_pre_ack_client();
    let err = feed_all(
      &mut cli,
      &raw_push_promise(0, 2, &get_block(), true),
      |_| {},
    )
    .expect_err("stream 0 PUSH_PROMISE must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 4. Pre-ACK PUSH_PROMISE with promised stream 0 or odd promised stream 3 -> PROTOCOL_ERROR.
  for bad_promised in [0u32, 3u32] {
    let mut cli = make_pre_ack_client();
    let err = feed_all(
      &mut cli,
      &raw_push_promise(1, bad_promised, &get_block(), true),
      |_| {},
    )
    .expect_err("invalid promised stream id must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 5. Pre-ACK non-monotonic promised stream IDs (4 then 2) -> PROTOCOL_ERROR.
  {
    let mut cli = make_pre_ack_client();
    feed_all(
      &mut cli,
      &raw_push_promise(1, 4, &get_block(), true),
      |_| {},
    )
    .expect("first pre-ACK push refused cleanly");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), sid(4)),
      vec![H2Error::RefusedStream]
    );
    let err = feed_all(
      &mut cli,
      &raw_push_promise(1, 2, &get_block(), true),
      |_| {},
    )
    .expect_err("non-monotonic promised id must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 6. Pre-ACK PUSH_PROMISE with pad_len >= remaining payload -> PROTOCOL_ERROR.
  {
    let mut cli = make_pre_ack_client();
    // PADDED flag: [pad_len=5, promised=2 (4 bytes), 0 fragment bytes] -> pad_len >= 4.
    let payload = [5u8, 0, 0, 0, 2];
    let frame = raw_frame(0x05, Flags::PADDED | Flags::END_HEADERS, 1, &payload);
    let err = feed_all(&mut cli, &frame, |_| {}).expect_err("invalid PUSH_PROMISE pad must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 7. Pre-ACK PUSH_PROMISE without END_HEADERS followed by PING -> PROTOCOL_ERROR.
  {
    let mut cli = make_pre_ack_client();
    let mut wire = raw_push_promise(1, 2, &get_block(), false);
    wire.extend_from_slice(&raw_ping(*b"12345678", false));
    let err = feed_all(&mut cli, &wire, |_| {}).expect_err("interleaved PING must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 8. Pre-ACK PUSH_PROMISE racing local reset of associated stream keeps HPACK table in sync.
  {
    let mut cli = make_pre_ack_client();
    cli
      .reset_stream(sid(1), H2Error::Cancel)
      .expect("local reset s1");
    let _ = drain_tx(&mut cli);
    let mut pp_block = get_block();
    // Insert custom header at dynamic index 62.
    hpack_literal(&mut pp_block, b"x-pushed", b"synced-value", true);
    feed_all(&mut cli, &raw_push_promise(1, 2, &pp_block, true), |_| {})
      .expect("racing push on locally reset stream must be handled cleanly");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), sid(2)),
      vec![H2Error::RefusedStream]
    );

    // Open stream 3 and decode a response referencing dynamic index 62 (0x80 | 62 = 0xbe).
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut resp_block = status_200_block();
    resp_block.push(0x80 | 62);
    let mut saw_synced = false;
    feed_all(
      &mut cli,
      &raw_headers(s3.get(), &resp_block, true, true),
      |item| {
        if let InboundItem::HeaderField(hf) = item
          && hf.field().name() == b"x-pushed"
          && hf.field().value() == b"synced-value"
        {
          saw_synced = true;
        }
      },
    )
    .expect("response using HPACK entry from refused push must decode");
    assert!(saw_synced);
  }
}

// =========================================================================
// RFC 9113 §5.1 / §5.1.1: Client rejects HEADERS on idle streams
// =========================================================================

#[test]
fn rfc9113_s5_1_client_rejects_headers_on_idle_even_and_odd_streams() {
  for idle_stream in [2u32, 3u32] {
    let mut cli = open_client();
    let err = feed_all(
      &mut cli,
      &raw_headers(idle_stream, &status_200_block(), true, true),
      |_| {},
    )
    .expect_err("HEADERS on idle stream must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }
}

// =========================================================================
// RFC 9113 §3.4: First peer frame MUST be non-ACK SETTINGS
// =========================================================================

#[test]
fn rfc9113_s3_4_first_peer_frame_must_be_non_ack_settings() {
  let bad_first_frames = [
    raw_ping(*b"abcdefgh", false),
    raw_window_update(0, 1024),
    raw_settings_ack(),
  ];

  // Client receiving bad first frame from server.
  for frame in &bad_first_frames {
    let mut cli = Connection::<Client>::new(Limits::for_client());
    cli.start().expect("client start");
    let _ = drain_tx(&mut cli);
    let err = feed_all(&mut cli, frame, |_| {})
      .expect_err("client must reject non-SETTINGS or ACK first frame");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }

  // Server receiving valid 24-byte magic followed by bad first frame.
  for frame in &bad_first_frames {
    let mut srv = Connection::<Server>::new(Limits::for_server());
    srv.start().expect("server start");
    let _ = drain_tx(&mut srv);
    let mut wire = Vec::from(CLIENT_CONNECTION_PREFACE);
    wire.extend_from_slice(frame);
    let err = feed_all(&mut srv, &wire, |_| {})
      .expect_err("server must reject non-SETTINGS or ACK first frame");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut srv), H2Error::ProtocolError));
  }
}

// =========================================================================
// RFC 9113 §6.8: GOAWAY last_stream_id MUST NOT increase
// =========================================================================

#[test]
fn rfc9113_s6_8_goaway_last_stream_id_must_not_increase() {
  // Inbound decreasing GOAWAY succeeds on Client and Server.
  {
    let mut cli = open_client();
    feed_all(&mut cli, &raw_goaway(3, 0), |_| {}).expect("GOAWAY(3)");
    feed_all(&mut cli, &raw_goaway(1, 0), |_| {}).expect("GOAWAY(1) <= 3");
  }
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_goaway(3, 0), |_| {}).expect("GOAWAY(3)");
    feed_all(&mut srv, &raw_goaway(1, 0), |_| {}).expect("GOAWAY(1) <= 3");
  }

  // Inbound increasing GOAWAY (1 then 3) fails with PROTOCOL_ERROR on Client and Server.
  {
    let mut cli = open_client();
    feed_all(&mut cli, &raw_goaway(1, 0), |_| {}).expect("GOAWAY(1)");
    let err = feed_all(&mut cli, &raw_goaway(3, 0), |_| {})
      .expect_err("client must reject increasing GOAWAY last_stream_id");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_goaway(1, 0), |_| {}).expect("GOAWAY(1)");
    let err = feed_all(&mut srv, &raw_goaway(3, 0), |_| {})
      .expect_err("server must reject increasing GOAWAY last_stream_id");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut srv), H2Error::ProtocolError));
  }

  // Outbound server GOAWAY clamps last_stream_id monotonically across graceful + fatal GOAWAY.
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("s1");
    let _ = drain_tx(&mut srv);
    srv
      .begin_graceful_shutdown(*b"drain123")
      .expect("begin_graceful_shutdown");
    let _ = drain_tx(&mut srv);
    srv
      .finish_graceful_shutdown()
      .expect("finish_graceful_shutdown");
    let wire1 = drain_tx(&mut srv);
    let goaway1 = parse_wire_frames(&wire1)
      .into_iter()
      .find(|(h, _)| h.frame_type() == FrameType::GoAway)
      .expect("phase-2 GOAWAY");
    let last1 = u32::from_be_bytes([goaway1.1[0], goaway1.1[1], goaway1.1[2], goaway1.1[3]]);
    assert_eq!(last1, 1);

    // Racing stream 3 arrives after phase-2 GOAWAY, then peer triggers fatal error.
    feed_all(&mut srv, &raw_headers(3, &get_block(), true, true), |_| {})
      .expect("post-goaway racing stream 3 ignored");
    let _ = feed_all(&mut srv, &raw_frame(0x06, 0x00, 1, &[0u8; 8]), |_| {});
    let wire2 = drain_tx(&mut srv);
    let goaway2 = parse_wire_frames(&wire2)
      .into_iter()
      .find(|(h, _)| h.frame_type() == FrameType::GoAway)
      .expect("fatal GOAWAY");
    let last2 = u32::from_be_bytes([goaway2.1[0], goaway2.1[1], goaway2.1[2], goaway2.1[3]]);
    assert!(
      last2 <= last1,
      "outbound GOAWAY last_stream_id must never increase"
    );
  }
}

// =========================================================================
// RFC 9113 §6.5: Unsolicited SETTINGS ACK and client SETTINGS validation
// =========================================================================

#[test]
fn rfc9113_s6_5_unsolicited_settings_ack_and_client_settings_matrix() {
  // Unsolicited SETTINGS ACK on Client and Server -> PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let err = feed_all(&mut cli, &raw_settings_ack(), |_| {})
      .expect_err("client must reject unsolicited SETTINGS ACK");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }
  {
    let mut srv = open_server();
    let err = feed_all(&mut srv, &raw_settings_ack(), |_| {})
      .expect_err("server must reject unsolicited SETTINGS ACK");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut srv), H2Error::ProtocolError));
  }

  // Client SETTINGS error matrix.
  let cases: &[(&str, Vec<u8>, H2Error)] = &[
    (
      "stream_nonzero",
      raw_frame(0x04, 0x00, 1, &[]),
      H2Error::ProtocolError,
    ),
    (
      "len_not_mult_6",
      raw_frame(0x04, 0x00, 0, &[0u8; 5]),
      H2Error::FrameSizeError,
    ),
    (
      "ack_nonzero_len",
      raw_frame(0x04, Flags::ACK, 0, &[0u8; 6]),
      H2Error::FrameSizeError,
    ),
    (
      "enable_push_2",
      raw_settings(&[(SETTING_ENABLE_PUSH, 2)]),
      H2Error::ProtocolError,
    ),
    (
      "initial_window_overflow",
      raw_settings(&[(SETTING_INITIAL_WINDOW_SIZE, 0x8000_0000)]),
      H2Error::FlowControlError,
    ),
    (
      "max_frame_too_small",
      raw_settings(&[(SETTING_MAX_FRAME_SIZE, 16_383)]),
      H2Error::ProtocolError,
    ),
    (
      "max_frame_too_large",
      raw_settings(&[(SETTING_MAX_FRAME_SIZE, 16_777_216)]),
      H2Error::ProtocolError,
    ),
  ];
  for (label, frame, expected) in cases {
    let mut cli = open_client();
    let Err(err) = feed_all(&mut cli, frame, |_| {}) else {
      panic!("client must reject SETTINGS case {label}");
    };
    assert_eq!(err, Error::Protocol(*expected), "case {label}");
    assert!(has_goaway(&drain_tx(&mut cli), *expected), "case {label}");
  }

  // Unknown setting identifier MUST be ignored and ACKed on Client.
  {
    let mut cli = open_client();
    feed_all(&mut cli, &raw_settings(&[(0x00ff, 12_345)]), |_| {})
      .expect("unknown setting must be ignored");
    let wire = drain_tx(&mut cli);
    let mut expected_ack = [0u8; FRAME_HEADER_LEN];
    let n = encode_settings_ack(&mut expected_ack).expect("encode ack");
    assert_eq!(wire, expected_ack[..n]);
  }
}

// =========================================================================
// RFC 9113 §§8.1-8.3: Malformed HTTP responses and response framing on Client
// =========================================================================

#[test]
fn rfc9113_s8_client_rejects_malformed_response_headers_and_stays_in_sync() {
  let bad_blocks: &[(&str, Vec<u8>)] = &[
    ("missing_status", hpack_block(&[(b"x-a", b"1")])),
    (
      "duplicate_status",
      hpack_block(&[(b":status", b"200"), (b":status", b"200")]),
    ),
    ("status_101", hpack_block(&[(b":status", b"101")])),
    ("status_two_digits", hpack_block(&[(b":status", b"20")])),
    (
      "request_pseudo_in_response",
      hpack_block(&[(b":status", b"200"), (b":method", b"GET")]),
    ),
    (
      "unknown_pseudo",
      hpack_block(&[(b":status", b"200"), (b":unknown", b"x")]),
    ),
    (
      "pseudo_after_regular",
      hpack_block(&[(b"x-a", b"1"), (b":status", b"200")]),
    ),
    (
      "connection_header",
      hpack_block(&[(b":status", b"200"), (b"connection", b"close")]),
    ),
    (
      "keep_alive_header",
      hpack_block(&[(b":status", b"200"), (b"keep-alive", b"timeout=5")]),
    ),
    (
      "proxy_connection_header",
      hpack_block(&[(b":status", b"200"), (b"proxy-connection", b"keep-alive")]),
    ),
    (
      "transfer_encoding_header",
      hpack_block(&[(b":status", b"200"), (b"transfer-encoding", b"chunked")]),
    ),
    (
      "upgrade_header",
      hpack_block(&[(b":status", b"200"), (b"upgrade", b"h2c")]),
    ),
    (
      "te_trailers_in_response",
      hpack_block(&[(b":status", b"200"), (b"te", b"trailers")]),
    ),
    (
      "uppercase_name",
      hpack_block(&[(b":status", b"200"), (b"X-Bad", b"1")]),
    ),
    (
      "colon_in_name",
      hpack_block(&[(b":status", b"200"), (b"a:b", b"1")]),
    ),
    (
      "nul_in_value",
      hpack_block(&[(b":status", b"200"), (b"x-v", b"a\0b")]),
    ),
    (
      "cr_in_value",
      hpack_block(&[(b":status", b"200"), (b"x-v", b"a\rb")]),
    ),
    (
      "lf_in_value",
      hpack_block(&[(b":status", b"200"), (b"x-v", b"a\nb")]),
    ),
    (
      "leading_sp_in_value",
      hpack_block(&[(b":status", b"200"), (b"x-v", b" leading")]),
    ),
    (
      "trailing_htab_in_value",
      hpack_block(&[(b":status", b"200"), (b"x-v", b"trailing\t")]),
    ),
  ];

  for (label, bad_block) in bad_blocks {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);

    // Prepend an indexed entry so we also verify HPACK stays synchronized after stream reset.
    let mut block = bad_block.clone();
    hpack_literal(&mut block, b"x-sync", b"ok", true);

    let mut delivered_complete = false;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &block, true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s1) {
          delivered_complete = true;
        }
      },
    )
    .unwrap_or_else(|e| panic!("malformed response {label} must be stream error, got {e:?}"));

    assert!(
      !delivered_complete,
      "malformed response {label} must not emit HeadersComplete"
    );
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError],
      "case {label}"
    );
    let _ = drain_events(&mut cli);

    // Connection stays open and dynamic table index 62 decodes cleanly on stream 3.
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut ok_block = status_200_block();
    ok_block.push(0x80 | 62);
    let mut saw_sync = false;
    let mut saw_ok = false;
    feed_all(
      &mut cli,
      &raw_headers(s3.get(), &ok_block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == s3
            && hf.field().name() == b"x-sync"
            && hf.field().value() == b"ok" =>
        {
          saw_sync = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s3 => {
          saw_ok = true;
        }
        _ => {}
      },
    )
    .unwrap_or_else(|e| panic!("subsequent stream after {label} must succeed: {e:?}"));
    assert!(saw_ok && saw_sync, "HPACK sync after {label}");
  }
}

#[test]
fn rfc9113_s8_1_client_rejects_malformed_response_framing_and_trailers() {
  // 1. 103 interim with END_STREAM -> stream PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let b = hpack_block(&[(b":status", b"103")]);
    let mut completed = false;
    feed_all(&mut cli, &raw_headers(s1.get(), &b, true, true), |item| {
      if matches!(item, InboundItem::HeadersComplete(_)) {
        completed = true;
      }
    })
    .expect("stream error");
    assert!(!completed);
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 2. Second HEADERS without END_STREAM after final 200 -> stream PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    let _ = drain_tx(&mut cli);
    let tr = hpack_block(&[(b"x-t", b"1")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &tr, false, true), |_| {})
      .expect("trailers without END_STREAM -> stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 3. Pseudo-header in response trailers -> stream PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    let _ = drain_tx(&mut cli);
    let bad_tr = hpack_block(&[(b":status", b"200")]);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &bad_tr, true, true),
      |_| {},
    )
    .expect("pseudo in trailers -> stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 4. Response DATA exceeding Content-Length (6 > 5) -> stream PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"5")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &resp, false, true), |_| {}).expect("200");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_data(s1.get(), b"123456", true), |_| {})
      .expect("over-length DATA -> stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 5. Response END_STREAM shorter than Content-Length (3 < 5) -> stream PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"5")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &resp, false, true), |_| {}).expect("200");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_data(s1.get(), b"123", true), |_| {})
      .expect("under-length DATA -> stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 6. Non-empty DATA on HEAD response -> stream PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&head_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"5")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &resp, false, true), |_| {}).expect("200 HEAD");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_data(s1.get(), b"x", true), |_| {}).expect("HEAD body -> stream error");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 7. Non-empty DATA or trailers on 204 and 304 -> stream PROTOCOL_ERROR.
  for status in [b"204".as_slice(), b"304".as_slice()] {
    // Non-empty DATA.
    {
      let mut cli = open_client();
      let s1 = cli.send_request(&get_headers(), true).expect("s1");
      let _ = drain_tx(&mut cli);
      let resp = hpack_block(&[(b":status", status)]);
      feed_all(&mut cli, &raw_headers(s1.get(), &resp, false, true), |_| {}).expect("head");
      let _ = drain_tx(&mut cli);
      feed_all(&mut cli, &raw_data(s1.get(), b"x", true), |_| {})
        .expect("body on 204/304 -> stream error");
      assert_eq!(
        rst_codes_for(&drain_tx(&mut cli), s1),
        vec![H2Error::ProtocolError]
      );
    }

    // Trailers on 204/304.
    {
      let mut cli = open_client();
      let s1 = cli.send_request(&get_headers(), true).expect("s1");
      let _ = drain_tx(&mut cli);
      let resp = hpack_block(&[(b":status", status)]);
      feed_all(&mut cli, &raw_headers(s1.get(), &resp, false, true), |_| {}).expect("head");
      let _ = drain_tx(&mut cli);
      let tr = hpack_block(&[(b"x-tr", b"1")]);
      feed_all(&mut cli, &raw_headers(s1.get(), &tr, true, true), |_| {})
        .expect("trailers on 204/304 -> stream error");
      assert_eq!(
        rst_codes_for(&drain_tx(&mut cli), s1),
        vec![H2Error::ProtocolError]
      );
    }
  }
}

// =========================================================================
// RFC 9113 §§4-7 & RFC 7541: Client wire conformance, HPACK, no-looping
// =========================================================================

#[test]
fn rfc9113_client_framing_stream_state_continuation_and_flow_control() {
  // 1. Idle stream frames on Client -> conn PROTOCOL_ERROR.
  for frame in [
    raw_data(3, b"x", true),
    raw_rst_stream(3, 0),
    raw_window_update(3, 10),
    raw_continuation(3, &status_200_block(), true),
  ] {
    let mut cli = open_client();
    let err = feed_all(&mut cli, &frame, |_| {}).expect_err("idle stream frame must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }

  // 2. DATA / HEADERS / CONTINUATION on half-closed (remote) -> stream STREAM_CLOSED;
  //    on closed (after remote END_STREAM + local END_STREAM) -> conn STREAM_CLOSED.
  {
    // half-closed (remote): open request without END_STREAM, receive 200 with END_STREAM.
    for extra in [
      raw_data(1, b"late", false),
      raw_headers(1, &status_200_block(), true, true),
    ] {
      let mut cli = open_client();
      let s1 = cli.send_request(&get_headers(), false).expect("s1");
      let _ = drain_tx(&mut cli);
      feed_all(
        &mut cli,
        &raw_headers(s1.get(), &status_200_block(), true, true),
        |_| {},
      )
      .expect("200 ES");
      let _ = drain_tx(&mut cli);
      feed_all(&mut cli, &extra, |_| {}).expect("half-closed remote error is stream-scoped");
      assert_eq!(
        rst_codes_for(&drain_tx(&mut cli), s1),
        vec![H2Error::StreamClosed]
      );
    }

    // closed (both ends sent END_STREAM): subsequent DATA / HEADERS -> conn STREAM_CLOSED.
    for extra in [
      raw_data(1, b"late", false),
      raw_headers(1, &status_200_block(), true, true),
    ] {
      let mut cli = open_client();
      let s1 = cli.send_request(&get_headers(), true).expect("s1");
      let _ = drain_tx(&mut cli);
      feed_all(
        &mut cli,
        &raw_headers(s1.get(), &status_200_block(), true, true),
        |_| {},
      )
      .expect("200 ES");
      let _ = drain_tx(&mut cli);
      let err = feed_all(&mut cli, &extra, |_| {}).expect_err("closed stream frame must fail");
      assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
      assert!(has_goaway(&drain_tx(&mut cli), H2Error::StreamClosed));
    }
  }

  // 3. Stream-0 illegal frames and non-zero PING/GOAWAY on Client -> conn PROTOCOL_ERROR.
  for frame in [
    raw_data(0, b"x", false),
    raw_headers(0, &status_200_block(), true, true),
    raw_frame(0x02, 0x00, 0, &[0u8; 5]),
    raw_rst_stream(0, 0),
    raw_continuation(0, &status_200_block(), true),
    raw_frame(0x06, 0x00, 1, &[0u8; 8]),
    raw_frame(0x07, 0x00, 1, &[0u8; 8]),
  ] {
    let mut cli = open_client();
    let err = feed_all(&mut cli, &frame, |_| {}).expect_err("stream-id mismatch must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }

  // 4. Frame size errors on Client.
  for frame in [
    raw_frame(0x06, 0x00, 0, &[0u8; 7]),
    raw_frame(0x07, 0x00, 0, &[0u8; 7]),
    raw_frame(0x03, 0x00, 1, &[0u8; 3]),
    raw_frame(0x08, 0x00, 0, &[0u8; 3]),
    raw_frame(0x02, 0x00, 3, &[0u8; 4]), // PRIORITY bad len on absent stream -> conn error
    raw_frame(0x00, 0x00, 1, &[0u8; 16_385]),
  ] {
    let mut cli = open_client();
    let _ = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let err = feed_all(&mut cli, &frame, |_| {}).expect_err("bad frame size must fail");
    assert_eq!(err, Error::Protocol(H2Error::FrameSizeError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::FrameSizeError));
  }

  // PRIORITY bad length on active stream -> stream FRAME_SIZE_ERROR, connection stays open.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_frame(0x02, 0x00, s1.get(), &[0u8; 4]),
      |_| {},
    )
    .expect("active PRIORITY size error is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::FrameSizeError]
    );
    assert!(cli.send_request(&get_headers(), true).is_ok());
  }

  // 5. Invalid padding on DATA and HEADERS on Client -> conn PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    let bad_data = raw_frame(0x00, Flags::PADDED, s1.get(), &[4, 0, 0, 0]);
    let err = feed_all(&mut cli, &bad_data, |_| {}).expect_err("bad DATA pad must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let bad_hdrs = raw_frame(
      0x01,
      Flags::PADDED | Flags::END_HEADERS,
      s1.get(),
      &[4, 0, 0, 0],
    );
    let err = feed_all(&mut cli, &bad_hdrs, |_| {}).expect_err("bad HEADERS pad must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 6. Interleaved frames mid-CONTINUATION (PING, other-stream HEADERS, unknown 0xfe) and
  //    unsolicited CONTINUATION on Client -> conn PROTOCOL_ERROR.
  for interleave in [
    raw_ping(*b"12345678", false),
    raw_headers(3, &status_200_block(), true, true),
    raw_frame(0xfe, 0x00, 0, &[1, 2, 3]),
  ] {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut wire = raw_headers(s1.get(), &status_200_block(), true, false);
    wire.extend_from_slice(&interleave);
    let err = feed_all(&mut cli, &wire, |_| {}).expect_err("interleaved frame must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let err = feed_all(
      &mut cli,
      &raw_continuation(s1.get(), &status_200_block(), true),
      |_| {},
    )
    .expect_err("unsolicited CONTINUATION must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }

  // 7. Flow control errors on Client: WU 0 (conn/stream), WU overflow (conn/stream), DATA > window.
  {
    let mut cli = open_client();
    let err = feed_all(&mut cli, &raw_window_update(0, 0), |_| {}).expect_err("conn WU 0");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_window_update(s1.get(), 0), |_| {})
      .expect("stream WU 0 is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }
  {
    let mut cli = open_client();
    let err =
      feed_all(&mut cli, &raw_window_update(0, 0x7fff_ffff), |_| {}).expect_err("conn WU overflow");
    assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
  }
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), false).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_window_update(s1.get(), 0x7fff_ffff), |_| {})
      .expect("stream WU overflow is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::FlowControlError]
    );
  }
  {
    // DATA exceeding stream receive window (100 bytes) -> stream FLOW_CONTROL_ERROR.
    let mut cli = open_client_with_limits(
      Limits::for_client()
        .with_initial_window_size(100)
        .expect("win"),
      &[],
    );
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_data(s1.get(), &[b'a'; 101], false), |_| {})
      .expect("stream window overflow is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::FlowControlError]
    );
  }
}

#[test]
fn rfc9113_client_conn_window_overflow_and_no_looping_and_extensibility() {
  // Exact connection receive window overflow (65_535 + 1 = 65_536) -> conn FLOW_CONTROL_ERROR.
  {
    let mut cli = open_client_with_limits(
      Limits::for_client()
        .with_connection_window_size(65_535)
        .expect("conn win")
        .with_initial_window_size(100_000)
        .expect("stream win"),
      &[],
    );
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    let _ = drain_tx(&mut cli);
    for _ in 0..3 {
      feed_all(
        &mut cli,
        &raw_data(s1.get(), &[b'b'; 16_384], false),
        |_| {},
      )
      .expect("chunk");
    }
    feed_all(
      &mut cli,
      &raw_data(s1.get(), &[b'b'; 16_383], false),
      |_| {},
    )
    .expect("exact 65535");
    let err = feed_all(&mut cli, &raw_data(s1.get(), b"!", false), |_| {})
      .expect_err("65536th byte must overflow connection receive window");
    assert_eq!(err, Error::Protocol(H2Error::FlowControlError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::FlowControlError));
  }

  // PING ACK on Client MUST NOT generate any outbound PING ACK.
  {
    let mut cli = open_client();
    cli.send_ping(*b"ping0001").expect("send_ping");
    let _ = drain_tx(&mut cli);
    feed_all(&mut cli, &raw_ping(*b"ping0001", true), |_| {}).expect("PING ACK");
    assert!(
      drain_tx(&mut cli).is_empty(),
      "PING ACK must produce zero outbound bytes"
    );
  }

  // RST_STREAM on active stream MUST NOT generate outbound RST_STREAM (Client & Server).
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_rst_stream(s1.get(), H2Error::Cancel.code()),
      |_| {},
    )
    .expect("client RST_STREAM");
    assert!(
      rst_codes_for(&drain_tx(&mut cli), s1).is_empty(),
      "client must not reply to RST_STREAM with RST_STREAM"
    );
  }
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), false, true), |_| {}).expect("s1");
    let _ = drain_tx(&mut srv);
    feed_all(&mut srv, &raw_rst_stream(1, H2Error::Cancel.code()), |_| {})
      .expect("server RST_STREAM");
    assert!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty(),
      "server must not reply to RST_STREAM with RST_STREAM"
    );
  }

  // Reserved bit, undefined flags, and unknown error codes tolerated on Client.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);

    // PING with reserved bit set (0x8000_0000) and undefined flags (0xfe) -> answered cleanly.
    feed_all(
      &mut cli,
      &raw_frame(0x06, 0xfe, 0x8000_0000, b"exttest1"),
      |_| {},
    )
    .expect("PING with reserved bit & unused flags");
    let ping_reply = drain_tx(&mut cli);
    let mut expected_reply = [0u8; FRAME_HEADER_LEN + 8];
    let n = encode_ping(b"exttest1", true, &mut expected_reply).expect("encode ping");
    assert_eq!(ping_reply, expected_reply[..n]);

    // HEADERS with reserved bit and unused flags (0x80 | 0x40 | 0x10 | 0x02) -> accepted.
    let mut got_resp = false;
    feed_all(
      &mut cli,
      &raw_frame(
        0x01,
        Flags::END_HEADERS | Flags::END_STREAM | 0xd2,
        0x8000_0000 | s1.get(),
        &status_200_block(),
      ),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s1) {
          got_resp = true;
        }
      },
    )
    .expect("HEADERS with reserved bit & unused flags");
    assert!(got_resp);

    // Unknown error code on RST_STREAM and GOAWAY -> accepted cleanly.
    feed_all(&mut cli, &raw_rst_stream(s3.get(), 0xdead_beef), |_| {})
      .expect("unknown RST_STREAM error code");
    feed_all(&mut cli, &raw_goaway(s3.get(), 0xfeed_face), |_| {})
      .expect("unknown GOAWAY error code");
    let events = drain_events(&mut cli);
    assert!(events.iter().any(
      |ev| matches!(ev, Event::RstStream(r) if r.stream_id() == s3 && r.error_code() == H2Error::Unknown(0xdead_beef))
    ));
    assert!(
      events.iter().any(
        |ev| matches!(ev, Event::GoAway(g) if g.error_code() == H2Error::Unknown(0xfeed_face))
      )
    );
  }
}

#[test]
fn rfc7541_hpack_decoding_errors_on_client_and_overlong_int_on_server() {
  // Overlong HPACK integer (overflows u64): 7-bit prefix 0x7f followed by 10 continuation 0xff bytes + 0x01.
  let overlong_int = vec![
    0x80 | 0x7f,
    0xff,
    0xff,
    0xff,
    0xff,
    0xff,
    0xff,
    0xff,
    0xff,
    0xff,
    0x01,
  ];
  // Dynamic table size update after a header field (:status 200 = 0x88, then 0x20).
  let late_size_update = vec![0x88, 0x20];
  // Dynamic table size update > 4096 (4097 = 31 + 4066 -> 0x3f, 0xe2, 0x1f).
  let mut oversized_table_update = Vec::new();
  hpack_size_update(&mut oversized_table_update, 4097);
  oversized_table_update.push(0x88);

  let bad_hpack_blocks: &[(&str, Vec<u8>)] = &[
    ("index_0", vec![0x80]),
    ("out_of_range_index", vec![0xff, 0x7f]),
    // Literal name :status (idx 8 -> 0x08), Huffman-encoded value with bad padding (0x81, 0x00).
    ("huffman_bad_padding", vec![0x08, 0x81, 0x00]),
    // Huffman padding > 7 bits (2 bytes of 0xff -> 16 ones = >7 padding bits).
    ("huffman_over_7_bit_padding", vec![0x08, 0x82, 0xff, 0xff]),
    // Huffman EOS symbol (30 ones + 2 padding ones = 0xff, 0xff, 0xff, 0xff).
    ("huffman_eos", vec![0x08, 0x84, 0xff, 0xff, 0xff, 0xff]),
    ("late_table_size_update", late_size_update),
    ("oversized_table_size_update", oversized_table_update),
    ("overlong_int", overlong_int.clone()),
  ];

  for (label, block) in bad_hpack_blocks {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let Err(err) = feed_all(&mut cli, &raw_headers(s1.get(), block, true, true), |_| {}) else {
      panic!("client must reject HPACK case {label}");
    };
    assert_eq!(
      err,
      Error::Protocol(H2Error::CompressionError),
      "case {label}"
    );
    assert!(
      has_goaway(&drain_tx(&mut cli), H2Error::CompressionError),
      "case {label}"
    );
  }

  // Server also rejects overlong HPACK integer with COMPRESSION_ERROR.
  {
    let mut srv = open_server();
    let err = feed_all(&mut srv, &raw_headers(1, &overlong_int, true, true), |_| {})
      .expect_err("server must reject overlong HPACK integer");
    assert_eq!(err, Error::Protocol(H2Error::CompressionError));
    assert!(has_goaway(&drain_tx(&mut srv), H2Error::CompressionError));
  }
}

// =========================================================================
// RFC 9113 §8.5 & RFC 8441: Plain and Extended CONNECT tunnel rules
// =========================================================================

#[test]
fn rfc9113_s8_5_and_rfc8441_connect_tunnel_rules() {
  // 1. Plain and Extended CONNECT reject inbound trailing HEADERS and outbound send_trailers
  //    on both Client and Server.
  for extended in [false, true] {
    let mut cli = open_client_with_limits(
      Limits::for_client(),
      if extended {
        &[(SETTING_ENABLE_CONNECT_PROTOCOL, 1)]
      } else {
        &[]
      },
    );
    let mut srv = open_server_with_limits(
      Limits::for_server().with_enable_connect_protocol(extended),
      &[],
    );

    let req_fields: &[(&[u8], &[u8])] = if extended {
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/chat"),
      ]
    } else {
      &[
        (b":method", b"CONNECT"),
        (b":authority", b"tunnel.example:443"),
      ]
    };

    let s1 = cli
      .send_request(&SliceHeaders(req_fields), false)
      .expect("send CONNECT");
    let req_wire = drain_tx(&mut cli);
    feed_all(&mut srv, &req_wire, |_| {}).expect("server receives CONNECT");
    srv
      .send_response(s1, &SliceHeaders(&[(b":status", b"200")]), false)
      .expect("server sends 200");
    let resp_wire = drain_tx(&mut srv);
    feed_all(&mut cli, &resp_wire, |_| {}).expect("client receives 200");
    let _ = drain_tx(&mut cli);
    let _ = drain_tx(&mut srv);

    // Outbound send_trailers rejected with InvalidState on both ends.
    assert!(matches!(
      cli.send_trailers(s1, &SliceHeaders(&[(b"x-tr", b"1")])),
      Err(Error::InvalidState(_))
    ));
    assert!(matches!(
      srv.send_trailers(s1, &SliceHeaders(&[(b"x-tr", b"1")])),
      Err(Error::InvalidState(_))
    ));

    // Inbound trailing HEADERS on Client -> stream PROTOCOL_ERROR, connection stays open.
    let tr = hpack_block(&[(b"x-tr", b"1")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &tr, true, true), |_| {})
      .expect("client tunnel trailing HEADERS is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
    assert!(cli.send_request(&get_headers(), true).is_ok());

    // Inbound trailing HEADERS on Server -> stream PROTOCOL_ERROR, connection stays open.
    feed_all(&mut srv, &raw_headers(s1.get(), &tr, true, true), |_| {})
      .expect("server tunnel trailing HEADERS is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), s1),
      vec![H2Error::ProtocolError]
    );
    feed_all(&mut srv, &raw_headers(3, &get_block(), true, true), |_| {})
      .expect("server connection stays open");
  }

  // 2. Plain CONNECT carrying :scheme or :path rejected on Server with stream PROTOCOL_ERROR.
  for bad in [
    hpack_block(&[
      (b":method", b"CONNECT"),
      (b":scheme", b"https"),
      (b":authority", b"tunnel.example:443"),
    ]),
    hpack_block(&[
      (b":method", b"CONNECT"),
      (b":authority", b"tunnel.example:443"),
      (b":path", b"/"),
    ]),
  ] {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &bad, false, true), |_| {})
      .expect("bad plain CONNECT is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::ProtocolError]
    );
  }

  // 3. RFC 8441 §3: Client rejects SETTINGS_ENABLE_CONNECT_PROTOCOL = 2 with PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    let err = feed_all(
      &mut cli,
      &raw_settings(&[(SETTING_ENABLE_CONNECT_PROTOCOL, 2)]),
      |_| {},
    )
    .expect_err("ENABLE_CONNECT_PROTOCOL=2 must fail");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::ProtocolError));
  }

  // 4. RFC 8441 §4: Server rejects Extended CONNECT when disabled, or when missing :scheme/:path.
  {
    let mut srv = open_server(); // enable_connect_protocol = false
    let ext = hpack_block(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/ws"),
    ]);
    feed_all(&mut srv, &raw_headers(1, &ext, false, true), |_| {})
      .expect("disabled Extended CONNECT is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::ProtocolError]
    );
  }
  for missing in [
    hpack_block(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":authority", b"ws.example"),
      (b":path", b"/ws"),
    ]),
    hpack_block(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
    ]),
  ] {
    let mut srv =
      open_server_with_limits(Limits::for_server().with_enable_connect_protocol(true), &[]);
    feed_all(&mut srv, &raw_headers(1, &missing, false, true), |_| {})
      .expect("Extended CONNECT missing :scheme/:path is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::ProtocolError]
    );
  }
}

// =========================================================================
// RFC 9218 §§2.1, 4, 7.1: SETTINGS_NO_RFC7540_PRIORITIES & PRIORITY_UPDATE
// =========================================================================

#[test]
fn rfc9218_settings_and_priority_update_enforcement() {
  // 1. SETTINGS_NO_RFC7540_PRIORITIES = 2 -> PROTOCOL_ERROR on Client and Server.
  {
    let mut cli = open_client();
    let err = feed_all(
      &mut cli,
      &raw_settings(&[(SETTING_NO_RFC7540_PRIORITIES, 2)]),
      |_| {},
    )
    .expect_err("client must reject NO_RFC7540_PRIORITIES=2");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }
  {
    let mut srv = open_server();
    let err = feed_all(
      &mut srv,
      &raw_settings(&[(SETTING_NO_RFC7540_PRIORITIES, 2)]),
      |_| {},
    )
    .expect_err("server must reject NO_RFC7540_PRIORITIES=2");
    assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
  }

  // 2. First SETTINGS frame carries SETTING_NO_RFC7540_PRIORITIES=1, and subsequent
  //    update_settings frames never re-send or alter it (Client & Server).
  {
    let mut cli = Connection::<Client>::new(Limits::for_client());
    cli.start().expect("client start");
    let wire = drain_tx(&mut cli);
    assert!(wire.starts_with(CLIENT_CONNECTION_PREFACE));
    let frames = parse_wire_frames(&wire[CLIENT_CONNECTION_PREFACE.len()..]);
    let (hdr, payload) = &frames[0];
    assert_eq!(hdr.frame_type(), FrameType::Settings);
    let (_, raw_frame) = decode_frame(
      &wire[CLIENT_CONNECTION_PREFACE.len()
        ..CLIENT_CONNECTION_PREFACE.len() + FRAME_HEADER_LEN + payload.len()],
      DEFAULT_MAX_FRAME_SIZE,
    )
    .expect("decode first settings");
    let sf = raw_frame.try_unwrap_settings().expect("settings frame");
    assert!(
      sf.params()
        .any(|p| p.id() == SETTING_NO_RFC7540_PRIORITIES && p.value() == 1),
      "first client SETTINGS must include NO_RFC7540_PRIORITIES=1"
    );

    cli
      .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(64)))
      .expect("update_settings");
    let wire2 = drain_tx(&mut cli);
    let (_, raw2) = decode_frame(&wire2, DEFAULT_MAX_FRAME_SIZE).expect("decode second settings");
    let sf2 = raw2.try_unwrap_settings().expect("settings frame 2");
    assert!(
      sf2
        .params()
        .all(|p| p.id() != SETTING_NO_RFC7540_PRIORITIES),
      "subsequent SETTINGS must not re-send NO_RFC7540_PRIORITIES"
    );
  }
  {
    let mut srv = Connection::<Server>::new(Limits::for_server());
    srv.start().expect("server start");
    let wire = drain_tx(&mut srv);
    let frames = parse_wire_frames(&wire);
    let (hdr, payload) = &frames[0];
    assert_eq!(hdr.frame_type(), FrameType::Settings);
    let (_, raw_frame) = decode_frame(
      &wire[..FRAME_HEADER_LEN + payload.len()],
      DEFAULT_MAX_FRAME_SIZE,
    )
    .expect("decode first server settings");
    let sf = raw_frame.try_unwrap_settings().expect("settings frame");
    assert!(
      sf.params()
        .any(|p| p.id() == SETTING_NO_RFC7540_PRIORITIES && p.value() == 1),
      "first server SETTINGS must include NO_RFC7540_PRIORITIES=1"
    );

    srv
      .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(64)))
      .expect("update_settings");
    let wire2 = drain_tx(&mut srv);
    let (_, raw2) =
      decode_frame(&wire2, DEFAULT_MAX_FRAME_SIZE).expect("decode second server settings");
    let sf2 = raw2.try_unwrap_settings().expect("settings frame 2");
    assert!(
      sf2
        .params()
        .all(|p| p.id() != SETTING_NO_RFC7540_PRIORITIES),
      "subsequent server SETTINGS must not re-send NO_RFC7540_PRIORITIES"
    );
  }

  // 3. PRIORITY_UPDATE wire errors on Server and Client: stream != 0, elem == 0, len < 4.
  let bad_pu_frames: &[(&str, Vec<u8>, H2Error)] = &[
    (
      "nonzero_stream_header",
      raw_priority_update(1, 1, b"u=1"),
      H2Error::ProtocolError,
    ),
    (
      "zero_prioritized_element",
      raw_priority_update(0, 0, b"u=1"),
      H2Error::ProtocolError,
    ),
    (
      "len_lt_4",
      raw_frame(0x10, 0x00, 0, &[0, 0, 1]),
      H2Error::FrameSizeError,
    ),
  ];
  for (label, frame, expected) in bad_pu_frames {
    let mut srv = open_server();
    let Err(err) = feed_all(&mut srv, frame, |_| {}) else {
      panic!("server must reject PRIORITY_UPDATE case {label}");
    };
    assert_eq!(err, Error::Protocol(*expected), "server case {label}");

    let mut cli = open_client();
    let Err(err) = feed_all(&mut cli, frame, |_| {}) else {
      panic!("client must reject PRIORITY_UPDATE case {label}");
    };
    assert_eq!(err, Error::Protocol(*expected), "client case {label}");
  }

  // 4. RFC 9218 §4: unknown parameters, out-of-range values, and unexpected types ignored
  //    while applying valid parameters in the same RFC 8941 Dictionary.
  {
    let mut srv = open_server();
    feed_all(
      &mut srv,
      &raw_priority_update(0, 1, b"u=1, foo=bar, i=42"),
      |_| {},
    )
    .expect("unknown/wrong-type params must be ignored");
    feed_all(&mut srv, &raw_priority_update(0, 3, b"u=99, i"), |_| {})
      .expect("out-of-range urgency must be ignored while i applies");
    let events = drain_events(&mut srv);
    assert!(events.iter().any(|ev| {
      matches!(
        ev,
        Event::PriorityUpdate(pu)
          if pu.stream_id() == sid(1)
            && pu.priority().urgency() == 1
            && !pu.priority().incremental()
      )
    }));
    assert!(events.iter().any(|ev| {
      matches!(
        ev,
        Event::PriorityUpdate(pu)
          if pu.stream_id() == sid(3)
            && pu.priority().urgency() == h2_proto::DEFAULT_URGENCY
            && pu.priority().incremental()
      )
    }));
  }

  // 5. Client rejects sending PRIORITY_UPDATE for an even stream ID.
  {
    let mut cli =
      open_client_with_limits(Limits::for_client(), &[(SETTING_NO_RFC7540_PRIORITIES, 1)]);
    assert!(matches!(
      cli.send_priority_update(sid(2), Priority::DEFAULT),
      Err(Error::InvalidState(_))
    ));
  }
}

// =========================================================================
// RFC 9113 §6.9.3: Reduced INITIAL_WINDOW_SIZE tolerates in-flight DATA pre-ACK
// =========================================================================

#[test]
fn rfc9113_s6_9_3_reduced_initial_window_tolerates_in_flight_data_before_ack() {
  // Server side: reduce INITIAL_WINDOW_SIZE to 1024, receive 4096 bytes before peer ACK.
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), false, true), |_| {}).expect("s1");
    srv
      .update_settings(
        SettingsUpdate::new()
          .with_initial_window_size(1024)
          .expect("win"),
      )
      .expect("update_settings");
    let _ = drain_tx(&mut srv);

    let mut received = 0usize;
    feed_all(&mut srv, &raw_data(1, &[b'd'; 4096], false), |item| {
      if let InboundItem::Data(d) = item {
        received += d.payload().len();
      }
    })
    .expect("in-flight DATA before SETTINGS ACK must be accepted");
    assert_eq!(received, 4096);
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());

    // Now peer ACKs the reduced window; connection and stream stay healthy.
    feed_all(&mut srv, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
    assert!(drain_events(&mut srv).contains(&Event::SettingsAck));
    assert!(srv.stream(sid(1)).is_some());
  }

  // Client side: reduce INITIAL_WINDOW_SIZE to 1024, receive 4096 bytes before peer ACK.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    cli
      .update_settings(
        SettingsUpdate::new()
          .with_initial_window_size(1024)
          .expect("win"),
      )
      .expect("update_settings");
    let _ = drain_tx(&mut cli);

    let mut received = 0usize;
    feed_all(
      &mut cli,
      &raw_data(s1.get(), &[b'r'; 4096], false),
      |item| {
        if let InboundItem::Data(d) = item {
          received += d.payload().len();
        }
      },
    )
    .expect("in-flight response DATA before SETTINGS ACK must be accepted");
    assert_eq!(received, 4096);
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());

    feed_all(&mut cli, &raw_settings_ack(), |_| {}).expect("SETTINGS ACK");
    assert!(drain_events(&mut cli).contains(&Event::SettingsAck));
    assert!(cli.stream(s1).is_some());
  }
}

// =========================================================================
// RFC 9113 §8.3.1: OPTIONS *, GET *, and userinfo prohibition in :authority
// =========================================================================

#[test]
fn rfc9113_s8_3_1_options_asterisk_and_authority_userinfo() {
  let mut srv = open_server();

  // OPTIONS * succeeds and completes cleanly.
  let opt = hpack_block(&[
    (b":method", b"OPTIONS"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"*"),
  ]);
  let mut saw_star_path = false;
  let mut saw_complete = false;
  feed_all(
    &mut srv,
    &raw_headers(1, &opt, true, true),
    |item| match item {
      InboundItem::HeaderField(hf)
        if hf.stream_id() == sid(1)
          && hf.field().name() == b":path"
          && hf.field().value() == b"*" =>
      {
        saw_star_path = true;
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) => {
        saw_complete = true;
      }
      _ => {}
    },
  )
  .expect("OPTIONS * must succeed");
  assert!(saw_star_path && saw_complete);
  srv
    .send_response(sid(1), &SliceHeaders(&[(b":status", b"200")]), true)
    .expect("OPTIONS * response");
  let _ = drain_tx(&mut srv);

  // GET * rejected with stream PROTOCOL_ERROR.
  let get_star = hpack_block(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"*"),
  ]);
  feed_all(&mut srv, &raw_headers(3, &get_star, true, true), |_| {})
    .expect("GET * is stream-scoped");
  assert_eq!(
    rst_codes_for(&drain_tx(&mut srv), sid(3)),
    vec![H2Error::ProtocolError]
  );

  // :authority containing userinfo rejected with stream PROTOCOL_ERROR.
  let userinfo = hpack_block(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"user@a.example"),
    (b":path", b"/"),
  ]);
  feed_all(&mut srv, &raw_headers(5, &userinfo, true, true), |_| {})
    .expect("userinfo in :authority is stream-scoped");
  assert_eq!(
    rst_codes_for(&drain_tx(&mut srv), sid(5)),
    vec![H2Error::ProtocolError]
  );
}

// =========================================================================
// RFC 9113 §5.1.1: 31-bit stream identifier exhaustion on Client
// =========================================================================

#[test]
fn rfc9113_s5_1_1_client_stream_id_exhaustion_returns_going_away() {
  let mut cli = open_client_with_limits(
    Limits::for_client(),
    &[
      (SETTING_MAX_CONCURRENT_STREAMS, 1),
      (SETTING_NO_RFC7540_PRIORITIES, 1),
    ],
  );

  // Prioritizing StreamId::MAX with peer max_concurrent_streams == 1 causes send_request to
  // open StreamId::MAX (0x7fff_ffff), exhausting the 31-bit client stream ID space.
  cli
    .send_priority_update(StreamId::MAX, Priority::DEFAULT)
    .expect("prioritize MAX");
  let max_sid = cli
    .send_request(&get_headers(), true)
    .expect("open MAX stream");
  assert_eq!(max_sid, StreamId::MAX);
  let _ = drain_tx(&mut cli);

  // Complete stream MAX so concurrency returns to 0.
  feed_all(
    &mut cli,
    &raw_headers(StreamId::MAX.get(), &status_200_block(), true, true),
    |_| {},
  )
  .expect("complete MAX stream");
  let _ = drain_tx(&mut cli);

  // Next send_request MUST fail with Error::GoingAway and queue zero bytes (no wrap-around).
  let err = cli
    .send_request(&get_headers(), true)
    .expect_err("exhausted stream space must fail");
  assert_eq!(err, Error::GoingAway);
  assert!(
    drain_tx(&mut cli).is_empty(),
    "exhausted send_request must emit no frame"
  );
}
