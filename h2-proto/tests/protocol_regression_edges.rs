//! Integration regression tests for HTTP/2 connection, framing, validation, and HPACK edge cases.
#![cfg(any(feature = "alloc", feature = "std"))]

use std::alloc::Global;

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, DEFAULT_MAX_FRAME_SIZE, DecodeStatus, Error,
  Event, FRAME_HEADER_LEN, FrameHeader, FrameType, H2Error, HeaderField, InboundItem, InboundState,
  IndexingPolicy, Limits, RawFrame, Role, Server, StreamId, ValidationError,
  frame::{
    Flags, SETTING_HEADER_TABLE_SIZE, SETTING_INITIAL_WINDOW_SIZE, SETTING_MAX_FRAME_SIZE,
    SETTING_MAX_HEADER_LIST_SIZE, decode_frame, decode_header,
  },
  hpack::{Decoder, Encoder},
};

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

fn hpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
  out.push(0x00);
  hpack_push_int(out, 0x00, 7, name.len());
  out.extend_from_slice(name);
  hpack_push_int(out, 0x00, 7, value.len());
  out.extend_from_slice(value);
}

fn hpack_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut block = Vec::new();
  for &(name, value) in fields {
    hpack_literal(&mut block, name, value);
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

fn post_block() -> Vec<u8> {
  hpack_block(&[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/upload"),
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

fn open_server(limits: Limits, client_settings: &[(u16, u32)]) -> Connection<Server> {
  let mut server = Connection::<Server>::new(limits);
  server.start().expect("server start");
  let _ = drain_tx(&mut server);
  let mut wire = Vec::from(CLIENT_CONNECTION_PREFACE);
  wire.extend_from_slice(&raw_settings(client_settings));
  wire.extend_from_slice(&raw_settings_ack());
  feed_all(&mut server, &wire, |_| {}).expect("server handshake");
  let _ = drain_tx(&mut server);
  let _ = drain_events(&mut server);
  server
}

fn open_client(limits: Limits, server_settings: &[(u16, u32)]) -> Connection<Client> {
  let mut client = Connection::<Client>::new(limits);
  client.start().expect("client start");
  let _ = drain_tx(&mut client);
  let mut wire = raw_settings(server_settings);
  wire.extend_from_slice(&raw_settings_ack());
  feed_all(&mut client, &wire, |_| {}).expect("client handshake");
  let _ = drain_tx(&mut client);
  let _ = drain_events(&mut client);
  client
}

fn handshake_pair(
  client_limits: Limits,
  server_limits: Limits,
) -> (Connection<Client>, Connection<Server>) {
  let mut client = Connection::<Client>::new(client_limits);
  let mut server = Connection::<Server>::new(server_limits);
  client.start().expect("client start");
  server.start().expect("server start");

  let c_init = drain_tx(&mut client);
  let s_init = drain_tx(&mut server);
  feed_all(&mut server, &c_init, |_| {}).expect("server recv init");
  feed_all(&mut client, &s_init, |_| {}).expect("client recv init");

  let c_ack = drain_tx(&mut client);
  let s_ack = drain_tx(&mut server);
  feed_all(&mut server, &c_ack, |_| {}).expect("server recv ack");
  feed_all(&mut client, &s_ack, |_| {}).expect("client recv ack");

  let _ = drain_events(&mut client);
  let _ = drain_events(&mut server);
  (client, server)
}

fn decode_wire_header_blocks(wire: &[u8], dec: &mut Decoder<'_>) -> Vec<(StreamId, Vec<Decoded>)> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  let mut active_sid: Option<StreamId> = None;
  let mut active_block = Vec::new();

  while pos < wire.len() {
    let (consumed, frame) =
      decode_frame(&wire[pos..], DEFAULT_MAX_FRAME_SIZE).expect("decode_frame");
    pos += consumed;
    match frame {
      RawFrame::Headers(h) => {
        active_sid = Some(h.stream_id());
        active_block.clear();
        active_block.extend_from_slice(h.fragment());
        if h.end_headers() {
          let mut fields = Vec::new();
          let status = dec
            .decode(&active_block, |f| {
              fields.push(Decoded {
                name: f.name().to_vec(),
                value: f.value().to_vec(),
                never_index: f.never_index(),
              });
            })
            .expect("decode HPACK block");
          assert_eq!(status, DecodeStatus::Complete);
          out.push((h.stream_id(), fields));
          active_sid = None;
          active_block.clear();
        }
      }
      RawFrame::Continuation(c) => {
        assert_eq!(active_sid, Some(c.stream_id()));
        active_block.extend_from_slice(c.fragment());
        if c.end_headers() {
          let mut fields = Vec::new();
          let status = dec
            .decode(&active_block, |f| {
              fields.push(Decoded {
                name: f.name().to_vec(),
                value: f.value().to_vec(),
                never_index: f.never_index(),
              });
            })
            .expect("decode HPACK block");
          assert_eq!(status, DecodeStatus::Complete);
          out.push((c.stream_id(), fields));
          active_sid = None;
          active_block.clear();
        }
      }
      _ => {}
    }
  }
  assert!(active_sid.is_none(), "incomplete header block on wire");
  out
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Decoded {
  name: Vec<u8>,
  value: Vec<u8>,
  never_index: bool,
}

#[test]
fn server_caps_streams_and_resets_unencodable_responses_under_zero_max_header_list_size() {
  let mut server = Connection::<Server>::new(Limits::for_server());
  server.start().expect("server start");
  let _ = drain_tx(&mut server);

  // Peer advertises SETTINGS_MAX_HEADER_LIST_SIZE = 0 (RFC 9113 §6.5.2 sets no minimum).
  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  hs.extend_from_slice(&raw_settings(&[(SETTING_MAX_HEADER_LIST_SIZE, 0)]));
  hs.extend_from_slice(&raw_settings_ack());
  feed_all(&mut server, &hs, |_| {}).expect("handshake with max_header_list_size=0");
  assert!(!server.is_closed());
  assert_eq!(server.peer_settings().max_header_list_size(), Some(0));

  let hs_tx = parse_wire_frames(&drain_tx(&mut server));
  assert!(
    hs_tx
      .iter()
      .any(|(hdr, _)| hdr.frame_type() == FrameType::Settings && hdr.flags().contains(Flags::ACK)),
    "server must ACK SETTINGS(MAX_HEADER_LIST_SIZE=0)"
  );
  assert!(
    !hs_tx
      .iter()
      .any(|(hdr, _)| hdr.frame_type() == FrameType::GoAway),
    "server must keep connection open"
  );
  let _ = drain_events(&mut server);

  // Flood 1,000 requests while leaving accepted streams unreleased.
  const TOTAL_REQUESTS: u32 = 1_000;
  let req_block = get_block();
  let mut accepted = Vec::new();
  let mut refused_wire = 0usize;

  for chunk_start in (0..TOTAL_REQUESTS).step_by(16) {
    let chunk_end = (chunk_start + 16).min(TOTAL_REQUESTS);
    let mut batch = Vec::new();
    for i in chunk_start..chunk_end {
      let stream_num = 1 + i * 2;
      batch.extend_from_slice(&raw_headers(stream_num, &req_block, true, true));
    }
    feed_all(&mut server, &batch, |item| {
      if let InboundItem::HeadersComplete(hc) = item {
        accepted.push(hc.stream_id());
      }
    })
    .expect("request flood must not close connection");

    for (hdr, payload) in parse_wire_frames(&drain_tx(&mut server)) {
      assert_ne!(hdr.frame_type(), FrameType::GoAway);
      if hdr.frame_type() == FrameType::RstStream {
        let code = H2Error::from_code(u32::from_be_bytes([
          payload[0], payload[1], payload[2], payload[3],
        ]));
        assert_eq!(code, H2Error::RefusedStream);
        refused_wire += 1;
      }
    }
    let _ = drain_events(&mut server);
  }

  assert!(!server.is_closed());
  assert_eq!(accepted.len(), 128, "live streams must be capped at 128");
  assert_eq!(server.active_peer_streams(), 128);
  assert_eq!(
    refused_wire, 872,
    "every request past 128 must receive RST_STREAM(REFUSED_STREAM)"
  );

  // Each of the 128 accepted streams fails response encoding against peer cap 0 and is reset.
  let mut reset_unencodable = 0usize;
  for stream_id in accepted {
    assert_eq!(
      server.send_response(stream_id, &[(":status", "200")], true),
      Err(Error::HeaderListTooLarge)
    );
    assert_eq!(
      server.send_response(stream_id, &[(":status", "500")], true),
      Err(Error::HeaderListTooLarge)
    );
    assert!(
      drain_tx(&mut server).is_empty(),
      "failed response encoding must emit no partial HEADERS"
    );

    server
      .reset_stream(stream_id, H2Error::InternalError)
      .expect("reset unencodable stream");
    let frames = parse_wire_frames(&drain_tx(&mut server));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::RstStream);
    assert_eq!(frames[0].0.stream_id(), stream_id);
    let code = H2Error::from_code(u32::from_be_bytes([
      frames[0].1[0],
      frames[0].1[1],
      frames[0].1[2],
      frames[0].1[3],
    ]));
    assert_eq!(code, H2Error::InternalError);
    reset_unencodable += 1;
  }

  assert_eq!(refused_wire + reset_unencodable, TOTAL_REQUESTS as usize);
  assert_eq!(server.active_peer_streams(), 0);
  assert!(!server.is_closed());

  // Connection remains open: raising peer SETTINGS_MAX_HEADER_LIST_SIZE lets new requests succeed.
  let recover_sid = sid(1 + TOTAL_REQUESTS * 2);
  let mut recover = raw_settings(&[(SETTING_MAX_HEADER_LIST_SIZE, 65_536)]);
  recover.extend_from_slice(&raw_headers(recover_sid.get(), &req_block, true, true));
  let mut saw_recover = false;
  feed_all(&mut server, &recover, |item| {
    if let InboundItem::HeadersComplete(hc) = item
      && hc.stream_id() == recover_sid
    {
      saw_recover = true;
    }
  })
  .expect("recovery request on open connection");
  assert!(saw_recover);
  let _ = drain_tx(&mut server);
  server
    .send_response(recover_sid, &[(":status", "200")], true)
    .expect("response succeeds once peer restores header list cap");
  let resp_frames = parse_wire_frames(&drain_tx(&mut server));
  assert!(
    resp_frames
      .iter()
      .any(|(hdr, _)| hdr.frame_type() == FrameType::Headers && hdr.stream_id() == recover_sid)
  );
  assert!(!server.is_closed());
}

#[test]
fn peer_max_header_list_size_u32_max_keeps_outbound_encoding_bounded() {
  // Small local outbound cap (2 KiB): max_memory stays tiny and independent of peer SETTINGS.
  let small_limits = Limits::for_server().with_max_outbound_octets(2_048);
  assert!(
    small_limits.max_memory::<Server>().octets() < 1_048_576,
    "pre-reserved connection memory must not scale with peer SETTINGS"
  );
  let mut server = Connection::<Server>::with_reserved(small_limits, Global)
    .expect("with_reserved under small outbound cap");
  server.start().expect("server start");
  let _ = drain_tx(&mut server);

  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  hs.extend_from_slice(&raw_settings(&[(SETTING_MAX_HEADER_LIST_SIZE, u32::MAX)]));
  hs.extend_from_slice(&raw_settings_ack());
  feed_all(&mut server, &hs, |_| {}).expect("handshake with u32::MAX max_header_list_size");
  assert!(!server.is_closed());
  assert_eq!(
    server.peer_settings().max_header_list_size(),
    Some(u32::MAX)
  );
  let _ = drain_tx(&mut server);
  let _ = drain_events(&mut server);

  // Open streams 1 and 3.
  let req = get_block();
  feed_all(&mut server, &raw_headers(1, &req, true, true), |_| {}).expect("stream 1");
  feed_all(&mut server, &raw_headers(3, &req, true, true), |_| {}).expect("stream 3");
  let _ = drain_tx(&mut server);

  // Small response fits within local 2 KiB outbound cap.
  server
    .send_response(sid(1), &[(":status", "200"), ("x-ok", "1")], true)
    .expect("small response fits local outbound cap");
  let _ = drain_tx(&mut server);

  // 4 KiB of '~' (14-bit Huffman code, so encoded raw) exceeds local 2 KiB outbound cap even
  // though it is vastly smaller than peer's advertised u32::MAX.
  let over_small = vec![b'~'; 4_096];
  let big_resp: [(&[u8], &[u8]); 2] = [(b":status", b"200"), (b"x-big", &over_small)];
  assert!(
    matches!(
      server.send_response(sid(3), &big_resp, true),
      Err(Error::BufferTooSmall(_))
    ),
    "outbound encoding must stay bounded by local max_outbound_octets, not peer u32::MAX"
  );
  assert!(drain_tx(&mut server).is_empty());

  // Atomic failure leaves stream 3 usable for a response within the local budget.
  server
    .send_response(sid(3), &[(":status", "200")], true)
    .expect("stream 3 still answers after BufferTooSmall");
  let _ = drain_tx(&mut server);

  // Default 64 KiB local outbound cap also bounds encoding against peer u32::MAX.
  let mut default_server = open_server(
    Limits::for_server(),
    &[(SETTING_MAX_HEADER_LIST_SIZE, u32::MAX)],
  );
  assert_eq!(
    default_server.peer_settings().max_header_list_size(),
    Some(u32::MAX)
  );
  feed_all(
    &mut default_server,
    &raw_headers(1, &req, true, true),
    |_| {},
  )
  .expect("stream 1");
  let _ = drain_tx(&mut default_server);

  let over_default = vec![b'~'; 70_000];
  let huge_resp: [(&[u8], &[u8]); 2] = [(b":status", b"200"), (b"x-huge", &over_default)];
  assert!(
    matches!(
      default_server.send_response(sid(1), &huge_resp, true),
      Err(Error::BufferTooSmall(_))
    ),
    "default server must reject >64 KiB outbound header block despite peer u32::MAX"
  );
  assert!(!default_server.is_closed());
}

#[test]
fn truncated_ping_frame_buffers_cleanly_without_spinning() {
  let mut server = open_server(Limits::for_server(), &[]);
  assert_eq!(server.inbound_state(), InboundState::Boundary);

  let ping = raw_ping(*b"12345678", false);
  assert_eq!(ping.len(), FRAME_HEADER_LEN + 8);

  // Feed 9-byte PING header + 3 payload bytes and pause.
  let took = server
    .handle_bytes(&ping[..12], |_| {})
    .expect("partial PING must buffer cleanly");
  assert_eq!(took, 12, "parser must consume all available partial bytes");
  assert_eq!(server.inbound_state(), InboundState::InFrame);
  assert!(!server.is_closed());
  assert!(drain_events(&mut server).is_empty());
  assert!(drain_tx(&mut server).is_empty());

  // Empty read while paused does not spin or fail.
  assert_eq!(server.handle_bytes(&[], |_| {}).expect("empty read"), 0);
  assert_eq!(server.inbound_state(), InboundState::InFrame);
  assert!(drain_events(&mut server).is_empty());
  assert!(drain_tx(&mut server).is_empty());

  // Drip bytes 12..16 one octet at a time: still buffering cleanly.
  for byte in &ping[12..16] {
    let n = server
      .handle_bytes(std::slice::from_ref(byte), |_| {})
      .expect("single-byte PING drip");
    assert_eq!(n, 1);
    assert_eq!(server.inbound_state(), InboundState::InFrame);
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
  }

  // Final payload byte completes the PING and queues exactly one PING ACK.
  let last = server
    .handle_bytes(&ping[16..17], |_| {})
    .expect("final PING byte");
  assert_eq!(last, 1);
  assert_eq!(server.inbound_state(), InboundState::Boundary);

  let events = drain_events(&mut server);
  assert!(
    events.iter().any(|ev| matches!(
      ev,
      Event::Ping(p) if p.opaque_data() == b"12345678" && !p.is_ack()
    )),
    "completed PING must emit Event::Ping"
  );
  let tx_frames = parse_wire_frames(&drain_tx(&mut server));
  assert_eq!(tx_frames.len(), 1);
  assert_eq!(tx_frames[0].0.frame_type(), FrameType::Ping);
  assert!(tx_frames[0].0.flags().contains(Flags::ACK));
  assert_eq!(tx_frames[0].1.as_slice(), b"12345678");

  // Transport EOF mid-PING fails cleanly with PROTOCOL_ERROR + GOAWAY.
  let mut eof_server = open_server(Limits::for_server(), &[]);
  assert_eq!(
    eof_server
      .handle_bytes(&ping[..13], |_| {})
      .expect("partial PING before EOF"),
    13
  );
  assert_eq!(eof_server.inbound_state(), InboundState::InFrame);
  assert_eq!(
    eof_server.handle_eof(),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
  assert!(eof_server.is_closed());
  let goaways = parse_wire_frames(&drain_tx(&mut eof_server));
  assert!(
    goaways
      .iter()
      .any(|(hdr, _)| hdr.frame_type() == FrameType::GoAway)
  );
}

#[test]
fn settings_after_peer_goaway_keeps_in_flight_streams_healthy() {
  // Client side: receives server GOAWAY(last_stream_id=1) immediately followed by SETTINGS.
  {
    let mut client = open_client(Limits::for_client(), &[]);
    let s1 = client
      .send_request(
        &[
          (":method", "POST"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/keep"),
        ],
        false,
      )
      .expect("s1");
    let s3 = client
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/excluded"),
        ],
        true,
      )
      .expect("s3");
    let _ = drain_tx(&mut client);

    let mut wire = raw_goaway(s1.get(), H2Error::NoError.code());
    wire.extend_from_slice(&raw_settings(&[
      (SETTING_MAX_FRAME_SIZE, 32_768),
      (SETTING_INITIAL_WINDOW_SIZE, 131_072),
    ]));
    let mut saw_goaway_item = false;
    feed_all(&mut client, &wire, |item| {
      if let InboundItem::GoAway(ga) = item {
        assert_eq!(ga.last_stream_id(), s1);
        assert_eq!(ga.error_code(), H2Error::NoError);
        saw_goaway_item = true;
      }
    })
    .expect("SETTINGS right after peer GOAWAY must succeed");
    assert!(saw_goaway_item);
    assert!(!client.is_closed());
    assert_eq!(client.fatal_error(), None);
    assert!(client.is_going_away());
    assert_eq!(client.peer_goaway_last_stream_id(), Some(s1));
    assert_eq!(client.peer_settings().max_frame_size(), 32_768);
    assert_eq!(client.peer_settings().initial_window_size(), 131_072);

    let events = drain_events(&mut client);
    assert!(
      events
        .iter()
        .any(|ev| matches!(ev, Event::StreamGoAway(sg) if sg.stream_id() == s3))
    );
    assert!(
      events
        .iter()
        .any(|ev| matches!(ev, Event::GoAway(ga) if ga.last_stream_id() == s1))
    );
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::PeerSettings(se) if !se.is_initial() && se.peer_settings().max_frame_size() == 32_768
    )));

    let tx_frames = parse_wire_frames(&drain_tx(&mut client));
    assert!(
      tx_frames
        .iter()
        .any(|(hdr, _)| hdr.frame_type() == FrameType::Settings && hdr.flags().contains(Flags::ACK)),
      "post-GOAWAY SETTINGS must still be acknowledged"
    );
    assert!(
      !tx_frames
        .iter()
        .any(|(hdr, _)| hdr.frame_type() == FrameType::GoAway)
    );

    // New streams are refused with GoingAway, while in-flight stream 1 reflects the new window
    // and completes cleanly.
    assert_eq!(
      client.send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/late"),
        ],
        true,
      ),
      Err(Error::GoingAway)
    );
    assert_eq!(client.stream(s1).expect("s1 open").send_window(), 131_072);
    let data = client
      .start_data(s1, 5, true)
      .expect("finish s1 request body");
    assert_eq!(data.len(), 5);
    assert!(data.end_stream());

    let mut resp = raw_headers(s1.get(), &hpack_block(&[(b":status", b"200")]), false, true);
    resp.extend_from_slice(&raw_data(s1.get(), b"done", true));
    let mut got_body = Vec::new();
    feed_all(&mut client, &resp, |item| {
      if let InboundItem::Data(d) = item {
        got_body.extend_from_slice(d.payload());
      }
    })
    .expect("s1 response after post-GOAWAY SETTINGS");
    assert_eq!(got_body, b"done");
    assert!(client.is_shutdown_complete());
  }

  // Server side: receives client GOAWAY immediately followed by SETTINGS while stream 1 is open.
  {
    let mut server = open_server(Limits::for_server(), &[]);
    feed_all(
      &mut server,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    let _ = drain_tx(&mut server);
    let _ = drain_events(&mut server);

    let mut wire = raw_goaway(0, H2Error::NoError.code());
    wire.extend_from_slice(&raw_settings(&[(SETTING_MAX_FRAME_SIZE, 24_576)]));
    feed_all(&mut server, &wire, |_| {}).expect("server accepts SETTINGS after peer GOAWAY");
    assert!(!server.is_closed());
    assert_eq!(server.peer_goaway_last_stream_id(), Some(StreamId::ZERO));
    assert_eq!(server.peer_settings().max_frame_size(), 24_576);

    let tx_frames = parse_wire_frames(&drain_tx(&mut server));
    assert!(
      tx_frames
        .iter()
        .any(|(hdr, _)| hdr.frame_type() == FrameType::Settings && hdr.flags().contains(Flags::ACK))
    );

    feed_all(&mut server, &raw_data(1, b"ok", true), |_| {}).expect("finish s1 body");
    server
      .send_response(sid(1), &[(":status", "200")], true)
      .expect("respond to s1 after post-GOAWAY SETTINGS");
    let _ = drain_tx(&mut server);
    assert!(server.is_shutdown_complete());
  }
}

#[test]
fn hpack_never_index_bypasses_dynamic_and_static_table_entries() {
  // 1. Direct Encoder/Decoder: pre-populate dynamic table with IndexingPolicy::Index, then encode
  //    identical (name, value) pairs with NeverIndex (and Auto for authorization).
  let mut enc = Encoder::new(4_096);
  let mut dec = Decoder::new(4_096);

  let mut populate = Vec::new();
  enc
    .encode_field_vec(
      b"x-secret-token",
      b"super-secret-value-42",
      IndexingPolicy::Index,
      &mut populate,
    )
    .expect("index custom field");
  enc
    .encode_field_vec(
      b"cookie",
      b"session=secret-abc",
      IndexingPolicy::Index,
      &mut populate,
    )
    .expect("index cookie field");
  enc
    .encode_field_vec(
      b"authorization",
      b"Bearer tok-123",
      IndexingPolicy::Index,
      &mut populate,
    )
    .expect("index authorization field");
  assert_eq!(enc.dynamic_table().len(), 3);

  let mut populated_fields = Vec::new();
  assert_eq!(
    dec
      .decode(&populate, |f| {
        populated_fields.push((f.name().to_vec(), f.value().to_vec(), f.never_index()));
      })
      .expect("decode populated block"),
    DecodeStatus::Complete
  );
  assert_eq!(populated_fields.len(), 3);
  assert!(populated_fields.iter().all(|(_, _, ni)| !*ni));

  // Now encode identical (name, value) entries with NeverIndex (dynamic custom, dynamic static-name,
  // and exact static table match) and Auto on authorization: every single one MUST emit 0x10.
  let cases: &[(&[u8], &[u8], IndexingPolicy)] = &[
    (
      b"x-secret-token",
      b"super-secret-value-42",
      IndexingPolicy::NeverIndex,
    ),
    (b"cookie", b"session=secret-abc", IndexingPolicy::NeverIndex),
    (b":method", b"GET", IndexingPolicy::NeverIndex),
    (b"authorization", b"Bearer tok-123", IndexingPolicy::Auto),
  ];

  for &(name, value, policy) in cases {
    let mut wire = Vec::new();
    enc
      .encode_field_vec(name, value, policy, &mut wire)
      .expect("encode never-index");
    assert!(
      !wire.is_empty(),
      "encoded field must be non-empty for {}",
      String::from_utf8_lossy(name)
    );
    assert_eq!(
      wire[0] & 0xf0,
      0x10,
      "field {} must emit Literal Header Field Never Indexed (0x10), got {:#04x}",
      String::from_utf8_lossy(name),
      wire[0]
    );

    let mut got = Vec::new();
    assert_eq!(
      dec
        .decode(&wire, |f| {
          got.push((f.name().to_vec(), f.value().to_vec(), f.never_index()));
        })
        .expect("decode never-index"),
      DecodeStatus::Complete
    );
    assert_eq!(got, vec![(name.to_vec(), value.to_vec(), true)]);
  }

  // 2. Connection-level fast-path test: send the same custom (name, value) at the same field
  //    position across two regular requests so it is cached in the dynamic table and predicted by
  //    positional lookup, then send the exact same (name, value) marked HeaderField::never_indexed.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server());
  let regular = [
    HeaderField::new(b":method", b"GET"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"a.example"),
    HeaderField::new(b":path", b"/"),
    HeaderField::new(b"x-token", b"shared-secret-val"),
  ];
  let sensitive = [
    HeaderField::new(b":method", b"GET"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"a.example"),
    HeaderField::new(b":path", b"/"),
    HeaderField::never_indexed(b"x-token", b"shared-secret-val"),
  ];

  let mut wire_dec = Decoder::new(4_096);
  for expected_never_index in [false, false, true] {
    let req = if expected_never_index {
      &sensitive
    } else {
      &regular
    };
    let stream_id = client.send_request(req, true).expect("send_request");
    let wire = drain_tx(&mut client);

    // Check raw wire HPACK decode directly.
    let decoded_blocks = decode_wire_header_blocks(&wire, &mut wire_dec);
    assert_eq!(decoded_blocks.len(), 1);
    assert_eq!(decoded_blocks[0].0, stream_id);
    let wire_tok = decoded_blocks[0]
      .1
      .iter()
      .find(|f| f.name == b"x-token")
      .expect("x-token on wire");
    assert_eq!(wire_tok.value, b"shared-secret-val");
    assert_eq!(wire_tok.never_index, expected_never_index);

    // Also verify server connection callback observes the same never_index flag.
    let mut seen = None;
    feed_all(&mut server, &wire, |item| {
      if let InboundItem::HeaderField(hf) = item
        && hf.stream_id() == stream_id
        && hf.field().name() == b"x-token"
      {
        seen = Some(hf.field().never_index());
      }
    })
    .expect("server recv request");
    assert_eq!(seen, Some(expected_never_index));
    let _ = drain_events(&mut server);
  }
}

#[test]
fn extended_connect_ignores_content_length_for_tunnel_data() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_enable_connect_protocol(true),
  );
  assert!(client.peer_supports_connect_protocol());

  // 1. Extended CONNECT carrying content-length: 4 followed by 64 bytes of tunnel DATA (16x CL).
  let s1 = client
    .send_request(
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "ws.example"),
        (":path", "/chat"),
        ("content-length", "4"),
      ],
      false,
    )
    .expect("extended CONNECT with content-length");
  let req1_wire = drain_tx(&mut client);
  let mut req1_meta = None;
  feed_all(&mut server, &req1_wire, |item| {
    if let InboundItem::HeadersComplete(hc) = item
      && hc.stream_id() == s1
    {
      req1_meta = Some(hc.meta());
    }
  })
  .expect("server accepts extended CONNECT with content-length");
  let meta1 = req1_meta.expect("HeadersComplete for s1");
  assert!(meta1.is_extended_connect());
  assert_eq!(meta1.content_length(), Some(4));

  // Server answers 200 OK to open bidirectional tunnel.
  server
    .send_response(s1, &[(":status", "200")], false)
    .expect("server 200 OK");
  let resp1_wire = drain_tx(&mut server);
  feed_all(&mut client, &resp1_wire, |_| {}).expect("client recv 200");

  // Client sends 64 bytes across two frames (far exceeding content-length: 4).
  let payload_a = [b'A'; 32];
  let payload_b = [b'B'; 32];
  let mut tunnel_wire = Vec::new();
  let d1 = client
    .start_data(s1, payload_a.len(), false)
    .expect("first 32-byte tunnel DATA");
  assert_eq!(d1.len(), 32);
  tunnel_wire.extend_from_slice(d1.header());
  tunnel_wire.extend_from_slice(&payload_a);
  let d2 = client
    .start_data(s1, payload_b.len(), true)
    .expect("second 32-byte tunnel DATA");
  assert_eq!(d2.len(), 32);
  assert!(d2.end_stream());
  tunnel_wire.extend_from_slice(d2.header());
  tunnel_wire.extend_from_slice(&payload_b);

  let mut server_got = Vec::new();
  let mut server_end = false;
  feed_all(&mut server, &tunnel_wire, |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == s1
    {
      server_got.extend_from_slice(d.payload());
      if d.end_stream() {
        server_end = true;
      }
    }
  })
  .expect("server must accept tunnel DATA exceeding content-length");
  assert_eq!(server_got.len(), 64);
  assert_eq!(&server_got[..32], &payload_a);
  assert_eq!(&server_got[32..], &payload_b);
  assert!(server_end);
  assert!(
    !drain_events(&mut server)
      .iter()
      .any(|ev| matches!(ev, Event::StreamError(_))),
    "no stream error may occur for extended CONNECT DATA exceeding Content-Length"
  );
  assert!(drain_tx(&mut server).is_empty());

  // Server completes its side cleanly.
  let reply = [b'R'; 24];
  let sr = server
    .start_data(s1, reply.len(), true)
    .expect("server tunnel reply");
  let mut sr_wire = Vec::from(sr.header());
  sr_wire.extend_from_slice(&reply);
  feed_all(&mut client, &sr_wire, |_| {}).expect("client recv tunnel reply");

  // 2. Extended CONNECT carrying content-length: 100 ending after only 5 bytes (underflow ignored).
  let s3 = client
    .send_request(
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "ws.example"),
        (":path", "/short"),
        ("content-length", "100"),
      ],
      false,
    )
    .expect("extended CONNECT with large content-length");
  feed_all(&mut server, &drain_tx(&mut client), |_| {}).expect("server recv s3");
  server
    .send_response(s3, &[(":status", "200")], false)
    .expect("server 200 on s3");
  feed_all(&mut client, &drain_tx(&mut server), |_| {}).expect("client recv 200 on s3");

  let short = b"hello";
  let ds = client
    .start_data(s3, short.len(), true)
    .expect("short tunnel DATA with END_STREAM");
  let mut s3_wire = Vec::from(ds.header());
  s3_wire.extend_from_slice(short);
  let mut s3_got = Vec::new();
  feed_all(&mut server, &s3_wire, |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == s3
    {
      s3_got.extend_from_slice(d.payload());
    }
  })
  .expect("server must accept short extended CONNECT stream without CL underflow");
  assert_eq!(s3_got, short);
  assert!(
    !drain_events(&mut server)
      .iter()
      .any(|ev| matches!(ev, Event::StreamError(_)))
  );
  assert!(drain_tx(&mut server).is_empty());
}

#[test]
fn host_field_tolerated_in_inbound_responses_and_trailers_rejected_in_outbound_trailers() {
  // 1. Client accepts inbound response headers and response trailers containing non-authority
  //    (and repeated) Host values without applying request-authority syntax checks.
  {
    let mut client = open_client(Limits::for_client(), &[]);
    let s1 = client
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/"),
        ],
        true,
      )
      .expect("s1");
    let _ = drain_tx(&mut client);

    let resp_block = hpack_block(&[
      (b":status", b"200"),
      (b"host", b"bad host:notaport"),
      (b"host", b"second invalid / host"),
    ]);
    let mut resp_hosts = Vec::new();
    let mut resp_complete = false;
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &resp_block, false, true),
      |item| match item {
        InboundItem::HeaderField(hf) if hf.field().name() == b"host" => {
          resp_hosts.push(hf.field().value().to_vec());
        }
        InboundItem::HeadersComplete(hc) if !hc.is_trailers() => {
          resp_complete = true;
        }
        InboundItem::HeadersRejected(ev) => {
          panic!("inbound response Host must not be rejected: {ev:?}");
        }
        _ => {}
      },
    )
    .expect("inbound response with non-authority Host");
    assert!(resp_complete);
    assert_eq!(
      resp_hosts,
      vec![
        b"bad host:notaport".to_vec(),
        b"second invalid / host".to_vec()
      ]
    );
    assert!(drain_tx(&mut client).is_empty());

    let tr_block = hpack_block(&[
      (b"host", b"not a valid host / trailer"),
      (b"x-checksum", b"ok"),
    ]);
    let mut tr_hosts = Vec::new();
    let mut tr_complete = false;
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &tr_block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf) if hf.field().name() == b"host" => {
          tr_hosts.push(hf.field().value().to_vec());
        }
        InboundItem::HeadersComplete(hc) if hc.is_trailers() => {
          tr_complete = true;
        }
        InboundItem::HeadersRejected(ev) => {
          panic!("inbound response trailer Host must not be rejected: {ev:?}");
        }
        _ => {}
      },
    )
    .expect("inbound response trailers with non-authority Host");
    assert!(tr_complete);
    assert_eq!(tr_hosts, vec![b"not a valid host / trailer".to_vec()]);
    assert!(drain_tx(&mut client).is_empty());

    // Client outbound trailers carrying Host MUST be rejected with ValidationError::InvalidHost.
    let s3 = client
      .send_request(
        &[
          (":method", "POST"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/tr"),
        ],
        false,
      )
      .expect("s3");
    let _ = drain_tx(&mut client);
    assert_eq!(
      client.send_trailers(s3, &[("host", "a.example")]),
      Err(Error::InvalidHeaders(ValidationError::InvalidHost))
    );
    assert!(drain_tx(&mut client).is_empty());
    client
      .send_trailers(s3, &[("x-ok", "1")])
      .expect("valid outbound client trailers still succeed");
  }

  // 2. Server accepts inbound request trailers containing non-authority/repeated Host values,
  //    rejects the same invalid Host value in an inbound request head (sanity contrast), and
  //    rejects Host in outbound response trailers.
  {
    let mut server = open_server(Limits::for_server(), &[]);
    feed_all(
      &mut server,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    feed_all(&mut server, &raw_data(1, b"hi", false), |_| {}).expect("data on s1");

    let req_tr_block = hpack_block(&[
      (b"host", b"bad host:notaport"),
      (b"host", b"another / bad host"),
    ]);
    let mut tr_hosts = Vec::new();
    let mut tr_complete = false;
    feed_all(
      &mut server,
      &raw_headers(1, &req_tr_block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf) if hf.field().name() == b"host" => {
          tr_hosts.push(hf.field().value().to_vec());
        }
        InboundItem::HeadersComplete(hc) if hc.is_trailers() => {
          tr_complete = true;
        }
        InboundItem::HeadersRejected(ev) => {
          panic!("inbound request trailer Host must not be rejected: {ev:?}");
        }
        _ => {}
      },
    )
    .expect("inbound request trailers with non-authority Host");
    assert!(tr_complete);
    assert_eq!(
      tr_hosts,
      vec![
        b"bad host:notaport".to_vec(),
        b"another / bad host".to_vec()
      ]
    );
    assert!(drain_tx(&mut server).is_empty());

    // Server outbound trailers carrying Host MUST be rejected.
    server
      .send_response(sid(1), &[(":status", "200")], false)
      .expect("200 on s1");
    let _ = drain_tx(&mut server);
    assert_eq!(
      server.send_trailers(sid(1), &[("host", "a.example")]),
      Err(Error::InvalidHeaders(ValidationError::InvalidHost))
    );
    assert!(drain_tx(&mut server).is_empty());
    server
      .send_trailers(sid(1), &[("x-done", "1")])
      .expect("valid outbound server trailers still succeed");
    let _ = drain_tx(&mut server);

    // Contrast: the same non-authority Host in an inbound request head IS rejected.
    let bad_req = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/bad-host"),
      (b"host", b"bad host:notaport"),
    ]);
    let mut rejected = false;
    feed_all(&mut server, &raw_headers(3, &bad_req, true, true), |item| {
      if let InboundItem::HeadersRejected(ev) = item
        && ev.stream_id() == sid(3)
        && ev.error_code() == H2Error::ProtocolError
      {
        rejected = true;
      }
    })
    .expect("stream-scoped rejection");
    assert!(
      rejected,
      "non-authority Host must still be rejected in inbound request headers"
    );
  }
}

#[test]
fn peer_header_table_size_u32_max_accepted_and_encoder_clamped() {
  // 1. Direct Encoder clamping with default 4 KiB desired cap and with 8 KiB desired cap.
  {
    let mut enc = Encoder::new(4_096);
    enc
      .set_peer_max_table_size(u32::MAX)
      .expect("Encoder accepts peer_max = u32::MAX");
    assert_eq!(enc.peer_max_table_size(), u32::MAX);
    assert_eq!(enc.target_table_size(), 4_096);
    assert_eq!(enc.dynamic_table().max_size(), 4_096);

    let mut dec = Decoder::new(4_096);
    for i in 0..200u32 {
      let name = format!("x-field-{i:03}");
      let val = format!("value-padding-{i:03}-{}", "z".repeat(48));
      let mut block = Vec::new();
      enc
        .encode_field_vec(
          name.as_bytes(),
          val.as_bytes(),
          IndexingPolicy::Index,
          &mut block,
        )
        .expect("encode under 4 KiB clamp");
      assert!(
        enc.dynamic_table().size() <= 4_096,
        "encoder dynamic table must never exceed local 4 KiB cap"
      );
      assert_eq!(
        dec.decode(&block, |_| {}).expect("decode under 4 KiB cap"),
        DecodeStatus::Complete
      );
    }

    let mut enc_8k = Encoder::new(8_192);
    assert_eq!(enc_8k.target_table_size(), 4_096);
    enc_8k
      .set_peer_max_table_size(u32::MAX)
      .expect("8 KiB encoder accepts peer_max = u32::MAX");
    assert_eq!(enc_8k.peer_max_table_size(), u32::MAX);
    assert_eq!(enc_8k.target_table_size(), 8_192);
    let mut block = Vec::new();
    enc_8k
      .encode_field_vec(b"x-k", b"v", IndexingPolicy::Index, &mut block)
      .expect("encode with 8 KiB clamp");
    let mut dec_8k = Decoder::new(8_192);
    assert_eq!(
      dec_8k
        .decode(&block, |_| {})
        .expect("wire table-size update must not exceed 8 KiB"),
      DecodeStatus::Complete
    );
  }

  // 2. Server Connection with pre-reserved memory accepts SETTINGS_HEADER_TABLE_SIZE = u32::MAX
  //    and keeps outbound HPACK blocks decodable within its local 4 KiB encoder cap.
  {
    let limits = Limits::for_server().with_encoder_table_size(4_096);
    let mut server =
      Connection::<Server>::with_reserved(limits, Global).expect("with_reserved server");
    server.start().expect("server start");
    let _ = drain_tx(&mut server);

    let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
    hs.extend_from_slice(&raw_settings(&[(SETTING_HEADER_TABLE_SIZE, u32::MAX)]));
    hs.extend_from_slice(&raw_settings_ack());
    feed_all(&mut server, &hs, |_| {}).expect("accept SETTINGS_HEADER_TABLE_SIZE=u32::MAX");
    assert!(!server.is_closed());
    assert_eq!(server.fatal_error(), None);
    assert_eq!(server.peer_settings().header_table_size(), u32::MAX);

    let hs_frames = parse_wire_frames(&drain_tx(&mut server));
    assert!(
      hs_frames
        .iter()
        .any(|(hdr, _)| hdr.frame_type() == FrameType::Settings && hdr.flags().contains(Flags::ACK))
    );
    assert!(
      !hs_frames
        .iter()
        .any(|(hdr, _)| hdr.frame_type() == FrameType::GoAway)
    );
    let events = drain_events(&mut server);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::PeerSettings(se) if se.peer_settings().header_table_size() == u32::MAX
    )));

    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), true, true),
      |_| {},
    )
    .expect("stream 1");
    let _ = drain_tx(&mut server);

    let names: Vec<String> = (0..120).map(|i| format!("x-hdr-{i:03}")).collect();
    let vals: Vec<String> = (0..120)
      .map(|i| format!("val-{i:03}-{}", "a".repeat(48)))
      .collect();
    let mut resp_fields: Vec<(&[u8], &[u8])> = Vec::with_capacity(121);
    resp_fields.push((b":status", b"200"));
    for (n, v) in names.iter().zip(vals.iter()) {
      resp_fields.push((n.as_bytes(), v.as_bytes()));
    }
    let resp_slice: &[(&[u8], &[u8])] = &resp_fields;
    server
      .send_response(sid(1), &resp_slice, true)
      .expect("send response with many distinct headers");
    let wire = drain_tx(&mut server);

    // Decoding with a strict 4 KiB Decoder fails if server emitted a table size update > 4 KiB.
    let mut dec_4k = Decoder::new(4_096);
    let blocks = decode_wire_header_blocks(&wire, &mut dec_4k);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].1.len(), 121);
  }

  // 3. Client Connection also accepts peer SETTINGS_HEADER_TABLE_SIZE = u32::MAX.
  {
    let mut client = open_client(
      Limits::for_client().with_encoder_table_size(4_096),
      &[(SETTING_HEADER_TABLE_SIZE, u32::MAX)],
    );
    assert!(!client.is_closed());
    assert_eq!(client.peer_settings().header_table_size(), u32::MAX);
    let s1 = client
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/ok"),
        ],
        true,
      )
      .expect("client request after u32::MAX header table size");
    let wire = drain_tx(&mut client);
    let mut dec_4k = Decoder::new(4_096);
    let blocks = decode_wire_header_blocks(&wire, &mut dec_4k);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].0, s1);
  }
}

#[test]
fn no_rst_stream_on_idle_closed_or_peer_reset_streams() {
  // 1. Client side: idle stream reset, closed stream reset, peer RST_STREAM, duplicate peer RST.
  {
    let mut client = open_client(Limits::for_client(), &[]);

    // Idle stream IDs (local odd and peer even) MUST fail without transmitting RST_STREAM.
    for idle in [1u32, 99, 2] {
      assert!(
        matches!(
          client.reset_stream(sid(idle), H2Error::Cancel),
          Err(Error::InvalidState(_))
        ),
        "reset_stream on idle stream {idle} must return InvalidState"
      );
      assert!(
        drain_tx(&mut client).is_empty(),
        "reset_stream on idle stream {idle} must emit zero wire bytes"
      );
    }

    // Stream 1: closed normally via END_STREAM both ways.
    let s1 = client
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/1"),
        ],
        true,
      )
      .expect("s1");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &hpack_block(&[(b":status", b"200")]), true, true),
      |_| {},
    )
    .expect("200 on s1");
    assert_eq!(client.reset_stream(s1, H2Error::Cancel), Err(Error::Closed));
    assert!(drain_tx(&mut client).is_empty());

    // Stream 3: closed via local reset; a second local reset must emit nothing.
    let s3 = client
      .send_request(
        &[
          (":method", "POST"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/3"),
        ],
        false,
      )
      .expect("s3");
    let _ = drain_tx(&mut client);
    client
      .reset_stream(s3, H2Error::Cancel)
      .expect("first reset on s3");
    let rst3 = parse_wire_frames(&drain_tx(&mut client));
    assert_eq!(rst3.len(), 1);
    assert_eq!(rst3[0].0.frame_type(), FrameType::RstStream);
    assert_eq!(client.reset_stream(s3, H2Error::Cancel), Err(Error::Closed));
    assert!(drain_tx(&mut client).is_empty());

    // Stream 5: peer sends RST_STREAM on active stream -> client emits ZERO RST_STREAM in reply.
    let s5 = client
      .send_request(
        &[
          (":method", "POST"),
          (":scheme", "https"),
          (":authority", "a.example"),
          (":path", "/5"),
        ],
        false,
      )
      .expect("s5");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_rst_stream(s5.get(), H2Error::Cancel.code()),
      |_| {},
    )
    .expect("peer RST_STREAM on active stream 5");
    assert!(
      drain_tx(&mut client).is_empty(),
      "peer RST_STREAM must never trigger an outbound RST_STREAM"
    );
    let events = drain_events(&mut client);
    assert!(events.iter().any(|ev| matches!(
      ev,
      Event::RstStream(r) if r.stream_id() == s5 && r.error_code() == H2Error::Cancel
    )));
    assert_eq!(client.reset_stream(s5, H2Error::Cancel), Err(Error::Closed));
    assert!(drain_tx(&mut client).is_empty());

    // Peer sends RST_STREAM on already-closed streams (END_STREAM, local reset, remote reset):
    // accepted silently with zero outbound RST_STREAM.
    for closed in [s1, s3, s5] {
      feed_all(
        &mut client,
        &raw_rst_stream(closed.get(), H2Error::Cancel.code()),
        |_| {},
      )
      .expect("peer RST_STREAM on closed stream ignored");
      assert!(!client.is_closed());
      assert!(
        drain_tx(&mut client).is_empty(),
        "peer RST_STREAM on closed stream {closed} must emit zero bytes"
      );
    }
  }

  // 2. Server side: idle stream reset, implicitly skipped stream reset, peer RST_STREAM + repeat.
  {
    let mut server = open_server(Limits::for_server(), &[]);

    for idle in [1u32, 99, 2] {
      assert!(
        matches!(
          server.reset_stream(sid(idle), H2Error::Cancel),
          Err(Error::InvalidState(_))
        ),
        "server reset_stream on idle stream {idle} must return InvalidState"
      );
      assert!(drain_tx(&mut server).is_empty());
    }

    // Peer opens stream 1, then resets it twice: server emits zero RST_STREAM and rejects local reset.
    feed_all(
      &mut server,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    let _ = drain_tx(&mut server);
    let _ = drain_events(&mut server);

    feed_all(
      &mut server,
      &raw_rst_stream(1, H2Error::Cancel.code()),
      |_| {},
    )
    .expect("peer RST_STREAM on s1");
    assert!(
      drain_tx(&mut server).is_empty(),
      "server must not emit RST_STREAM in response to peer RST_STREAM"
    );
    assert!(
      drain_events(&mut server)
        .iter()
        .any(|ev| matches!(ev, Event::RstStream(r) if r.stream_id() == sid(1)))
    );

    feed_all(
      &mut server,
      &raw_rst_stream(1, H2Error::Cancel.code()),
      |_| {},
    )
    .expect("duplicate peer RST_STREAM on closed s1");
    assert!(drain_tx(&mut server).is_empty());
    assert_eq!(
      server.reset_stream(sid(1), H2Error::InternalError),
      Err(Error::Closed)
    );
    assert!(drain_tx(&mut server).is_empty());

    // Peer skips stream 3 by opening stream 5 -> stream 3 is implicitly closed (RFC 9113 §5.1.1).
    feed_all(
      &mut server,
      &raw_headers(5, &get_block(), true, true),
      |_| {},
    )
    .expect("open s5");
    let _ = drain_tx(&mut server);
    assert_eq!(
      server.reset_stream(sid(3), H2Error::Cancel),
      Err(Error::Closed)
    );
    assert!(drain_tx(&mut server).is_empty());
    assert!(!server.is_closed());
  }
}
