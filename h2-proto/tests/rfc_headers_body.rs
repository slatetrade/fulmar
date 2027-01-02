//! Wire-level and outbound conformance tests for HTTP/2 headers, pseudo-headers,
//! Content-Length semantics, informational responses, padding, CONTINUATION
//! fragmentation, and trailers (RFC 9113 §§5.1, 6.1, 6.2, 6.5.2, 6.10, 8.1-8.5,
//! 10.5; RFC 9110 §§5.6.2, 6.4.1, 8.6; RFC 8441).
#![cfg(any(feature = "alloc", feature = "std"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, DEFAULT_MAX_FRAME_SIZE, Error, Event,
  FRAME_HEADER_LEN, FrameHeader, FrameType, H2Error, HeaderField, Headers, InboundItem, Limits,
  RawFrame, Role, Server, StreamErrorEvent, StreamId, StreamState, ValidationError,
  frame::{
    Flags, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_MAX_HEADER_LIST_SIZE, decode_frame,
    decode_header,
  },
  hpack::{DecodeStatus, Decoder},
  max_head_len,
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

fn raw_padded_headers(
  stream: u32,
  block: &[u8],
  pad_len: u8,
  end_stream: bool,
  end_headers: bool,
) -> Vec<u8> {
  let mut flags = Flags::PADDED;
  if end_stream {
    flags |= Flags::END_STREAM;
  }
  if end_headers {
    flags |= Flags::END_HEADERS;
  }
  let mut payload = Vec::with_capacity(1 + block.len() + usize::from(pad_len));
  payload.push(pad_len);
  payload.extend_from_slice(block);
  payload.resize(payload.len() + usize::from(pad_len), 0);
  raw_frame(0x01, flags, stream, &payload)
}

fn raw_padded_priority_headers(
  stream: u32,
  flags: u8,
  dep: u32,
  weight: u8,
  block: &[u8],
  pad_len: u8,
) -> Vec<u8> {
  let full_flags = flags | Flags::PADDED | Flags::PRIORITY;
  let mut payload = Vec::with_capacity(6 + block.len() + usize::from(pad_len));
  payload.push(pad_len);
  payload.extend_from_slice(&dep.to_be_bytes());
  payload.push(weight);
  payload.extend_from_slice(block);
  payload.resize(payload.len() + usize::from(pad_len), 0);
  raw_frame(0x01, full_flags, stream, &payload)
}

fn raw_continuation(stream: u32, block: &[u8], end_headers: bool) -> Vec<u8> {
  let flags = if end_headers { Flags::END_HEADERS } else { 0 };
  raw_frame(0x09, flags, stream, block)
}

fn raw_data(stream: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
  let flags = if end_stream { Flags::END_STREAM } else { 0 };
  raw_frame(0x00, flags, stream, payload)
}

fn raw_padded_data(stream: u32, data: &[u8], pad_len: u8, end_stream: bool) -> Vec<u8> {
  let mut flags = Flags::PADDED;
  if end_stream {
    flags |= Flags::END_STREAM;
  }
  let mut payload = Vec::with_capacity(1 + data.len() + usize::from(pad_len));
  payload.push(pad_len);
  payload.extend_from_slice(data);
  payload.resize(payload.len() + usize::from(pad_len), 0);
  raw_frame(0x00, flags, stream, &payload)
}

fn raw_fragmented_headers(
  stream: u32,
  block: &[u8],
  splits: &[usize],
  end_stream: bool,
) -> Vec<u8> {
  let mut out = Vec::new();
  let mut start = 0usize;
  for (idx, &end) in splits.iter().enumerate() {
    let chunk = &block[start..end];
    if idx == 0 {
      out.extend_from_slice(&raw_headers(stream, chunk, end_stream, false));
    } else {
      out.extend_from_slice(&raw_continuation(stream, chunk, false));
    }
    start = end;
  }
  let tail = &block[start..];
  if splits.is_empty() {
    out.extend_from_slice(&raw_headers(stream, tail, end_stream, true));
  } else {
    out.extend_from_slice(&raw_continuation(stream, tail, true));
  }
  out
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

fn post_headers() -> SliceHeaders<'static> {
  SliceHeaders(&[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/upload"),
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

fn send_data_bytes<R: Role>(
  conn: &mut Connection<R>,
  stream: StreamId,
  payload: &[u8],
  end_stream: bool,
) -> Vec<u8> {
  let mut out = Vec::new();
  let mut rest = payload;
  loop {
    let ds = conn
      .start_data(stream, rest.len(), end_stream)
      .expect("start_data");
    out.extend_from_slice(ds.header());
    let n = ds.len();
    out.extend_from_slice(&rest[..n]);
    rest = &rest[n..];
    if rest.is_empty() && (!end_stream || ds.end_stream()) {
      break;
    }
  }
  out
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

fn open_pair(
  client_limits: Limits,
  server_limits: Limits,
) -> (Connection<Client>, Connection<Server>) {
  let mut cli = Connection::<Client>::new(client_limits);
  let mut srv = Connection::<Server>::new(server_limits);
  cli.start().expect("client start");
  srv.start().expect("server start");
  for _ in 0..2 {
    let c2s = drain_tx(&mut cli);
    feed_all(&mut srv, &c2s, |_| {}).expect("c2s handshake");
    let s2c = drain_tx(&mut srv);
    feed_all(&mut cli, &s2c, |_| {}).expect("s2c handshake");
  }
  let _ = drain_events(&mut cli);
  let _ = drain_events(&mut srv);
  (cli, srv)
}

fn assert_server_rejects_request_block(
  srv: &mut Connection<Server>,
  stream: u32,
  block: &[u8],
  label: &str,
) {
  let target = sid(stream);
  let mut completed = false;
  let mut rejected = None;
  feed_all(
    srv,
    &raw_headers(stream, block, true, true),
    |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == target => completed = true,
      InboundItem::HeadersRejected(se) if se.stream_id() == target => {
        rejected = Some(se.error_code());
      }
      _ => {}
    },
  )
  .unwrap_or_else(|e| panic!("request case {label} must be stream error, got {e:?}"));
  assert!(!completed, "case {label} must not emit HeadersComplete");
  assert_eq!(
    rejected,
    Some(H2Error::ProtocolError),
    "case {label} must emit HeadersRejected(PROTOCOL_ERROR)"
  );
  assert_eq!(
    rst_codes_for(&drain_tx(srv), target),
    vec![H2Error::ProtocolError],
    "case {label} must send RST_STREAM(PROTOCOL_ERROR)"
  );
  let _ = drain_events(srv);
}

fn assert_client_rejects_response_block(
  cli: &mut Connection<Client>,
  block: &[u8],
  end_stream: bool,
  label: &str,
) {
  let s = cli.send_request(&get_headers(), true).expect("send GET");
  let _ = drain_tx(cli);
  let mut completed = false;
  let mut rejected = None;
  feed_all(
    cli,
    &raw_headers(s.get(), block, end_stream, true),
    |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s => completed = true,
      InboundItem::HeadersRejected(se) if se.stream_id() == s => {
        rejected = Some(se.error_code());
      }
      _ => {}
    },
  )
  .unwrap_or_else(|e| panic!("response case {label} must be stream error, got {e:?}"));
  assert!(!completed, "case {label} must not emit HeadersComplete");
  assert_eq!(
    rejected,
    Some(H2Error::ProtocolError),
    "case {label} must emit HeadersRejected(PROTOCOL_ERROR)"
  );
  assert_eq!(
    rst_codes_for(&drain_tx(cli), s),
    vec![H2Error::ProtocolError],
    "case {label} must send RST_STREAM(PROTOCOL_ERROR)"
  );
  let _ = drain_events(cli);
}

// =========================================================================
// RFC 9113 §6.5.2 / §6.10 / §10.5.1: SETTINGS_MAX_HEADER_LIST_SIZE boundary
// =========================================================================

#[test]
fn max_header_list_size_exact_limit_and_over_limit_across_continuation() {
  // Server inbound: max_header_list_size = 256.
  // Base 4 pseudo-headers sum to:
  //   (7+3+32) + (7+5+32) + (10+9+32) + (5+1+32) = 42 + 44 + 51 + 38 = 175.
  // Adding ("x-pad", 44 bytes) adds 5 + 44 + 32 = 81 -> exact 256.
  // Adding ("x-pad", 45 bytes) adds 5 + 45 + 32 = 82 -> 257 (max + 1).
  {
    let mut srv = open_server_with_limits(Limits::for_server().with_max_header_list_size(256), &[]);
    let exact_val = [b'a'; 44];
    let exact_block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-pad", &exact_val),
    ]);
    let split1 = exact_block.len() / 3;
    let split2 = (exact_block.len() * 2) / 3;
    let wire_exact = raw_fragmented_headers(1, &exact_block, &[split1, split2], true);

    let mut saw_complete = false;
    let mut saw_too_large = false;
    feed_all(&mut srv, &wire_exact, |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) => saw_complete = true,
      InboundItem::HeadersTooLarge(_) => saw_too_large = true,
      _ => {}
    })
    .expect("exact-limit fragmented request must succeed");
    assert!(saw_complete);
    assert!(!saw_too_large);
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());

    let over_val = [b'a'; 45];
    let over_block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-pad", &over_val),
    ]);
    let o_split1 = over_block.len() / 3;
    let o_split2 = (over_block.len() * 2) / 3;
    let wire_over = raw_fragmented_headers(3, &over_block, &[o_split1, o_split2], true);

    let mut over_complete = false;
    let mut over_too_large = false;
    feed_all(&mut srv, &wire_over, |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3) => over_complete = true,
      InboundItem::HeadersTooLarge(htl) if htl.stream_id() == sid(3) => {
        assert!(htl.end_stream());
        over_too_large = true;
      }
      _ => {}
    })
    .expect("max + 1 fragmented request triggers HeadersTooLarge without fatal error");
    assert!(!over_complete);
    assert!(over_too_large);
    // Stream 3 stays open so the server can answer with 431.
    srv
      .send_response(sid(3), &[(":status", "431")], true)
      .expect("431 response on oversized request");
    let _ = drain_tx(&mut srv);
  }

  // Client inbound: max_header_list_size = 128.
  // (":status", "200") = 42; ("x-val", 49 bytes) = 86 -> exact 128; 50 bytes -> 129 (max + 1).
  {
    let mut cli = open_client_with_limits(Limits::for_client().with_max_header_list_size(128), &[]);
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);

    let exact_val = [b'b'; 49];
    let exact_block = hpack_block(&[(b":status", b"200"), (b"x-val", &exact_val)]);
    let wire_exact = raw_fragmented_headers(s1.get(), &exact_block, &[exact_block.len() / 2], true);
    let mut saw_complete = false;
    feed_all(&mut cli, &wire_exact, |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s1) {
        saw_complete = true;
      }
    })
    .expect("exact-limit fragmented response must succeed");
    assert!(saw_complete);
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());

    let over_val = [b'b'; 50];
    let over_block = hpack_block(&[(b":status", b"200"), (b"x-val", &over_val)]);
    let wire_over = raw_fragmented_headers(s3.get(), &over_block, &[over_block.len() / 2], true);
    let mut over_complete = false;
    let mut rejected = None;
    feed_all(&mut cli, &wire_over, |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s3 => over_complete = true,
      InboundItem::HeadersRejected(se) if se.stream_id() == s3 => rejected = Some(se.error_code()),
      _ => {}
    })
    .expect("max + 1 fragmented response is stream-scoped");
    assert!(!over_complete);
    assert_eq!(rejected, Some(H2Error::EnhanceYourCalm));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s3),
      vec![H2Error::EnhanceYourCalm]
    );
  }

  // Outbound client against peer SETTINGS_MAX_HEADER_LIST_SIZE = 256.
  {
    let mut cli =
      open_client_with_limits(Limits::for_client(), &[(SETTING_MAX_HEADER_LIST_SIZE, 256)]);
    let exact_val = [b'c'; 44];
    let exact = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-pad", &exact_val),
    ]);
    assert_eq!(cli.send_request(&exact, true), Ok(sid(1)));
    let _ = drain_tx(&mut cli);

    let over_val = [b'c'; 45];
    let over = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-pad", &over_val),
    ]);
    assert_eq!(
      cli.send_request(&over, true),
      Err(Error::HeaderListTooLarge)
    );
    assert!(drain_tx(&mut cli).is_empty());
  }
}

// =========================================================================
// RFC 9113 §8.2.1: Field name and field value validation
// =========================================================================

#[test]
fn empty_header_and_trailer_field_names_rejected_with_protocol_error() {
  // 1. Server request header with empty name.
  {
    let mut srv = open_server();
    let bad_req = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"", b"val"),
    ]);
    assert_server_rejects_request_block(&mut srv, 1, &bad_req, "empty_req_header_name");
    let mut ok = false;
    feed_all(
      &mut srv,
      &raw_headers(3, &get_block(), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3)) {
          ok = true;
        }
      },
    )
    .expect("connection stays open");
    assert!(ok);
  }

  // 2. Server request trailer with empty name.
  {
    let mut srv = open_server();
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    let _ = drain_tx(&mut srv);
    let bad_tr = hpack_block(&[(b"", b"val")]);
    let mut completed = false;
    let mut rejected = None;
    feed_all(
      &mut srv,
      &raw_headers(1, &bad_tr, true, true),
      |item| match item {
        InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) => completed = true,
        InboundItem::HeadersRejected(se) if se.stream_id() == sid(1) => {
          rejected = Some(se.error_code());
        }
        _ => {}
      },
    )
    .expect("empty request trailer name is stream-scoped");
    assert!(!completed);
    assert_eq!(rejected, Some(H2Error::ProtocolError));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::ProtocolError]
    );
  }

  // 3. Client response header with empty name.
  {
    let mut cli = open_client();
    let bad_resp = hpack_block(&[(b":status", b"200"), (b"", b"val")]);
    assert_client_rejects_response_block(&mut cli, &bad_resp, true, "empty_resp_header_name");
  }

  // 4. Client response trailer with empty name.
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
    let bad_tr = hpack_block(&[(b"", b"val")]);
    let mut completed = false;
    let mut rejected = None;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &bad_tr, true, true),
      |item| match item {
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => completed = true,
        InboundItem::HeadersRejected(se) if se.stream_id() == s1 => {
          rejected = Some(se.error_code());
        }
        _ => {}
      },
    )
    .expect("empty response trailer name is stream-scoped");
    assert!(!completed);
    assert_eq!(rejected, Some(H2Error::ProtocolError));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
  }
}

#[test]
fn ascii_whitespace_in_header_field_names_rejected_with_protocol_error() {
  let bad_names: &[(&str, &[u8])] = &[
    ("leading_sp", b" x-lead"),
    ("trailing_sp", b"x-trail "),
    ("embedded_sp", b"x mid"),
    ("leading_htab", b"\tx-tab"),
    ("embedded_htab", b"x\ttab"),
  ];

  // Server request headers.
  let mut srv = open_server();
  let mut next_sid = 1u32;
  for &(label, bad_name) in bad_names {
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (bad_name, b"1"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &block, label);
    next_sid += 2;
  }
  let mut srv_alive = false;
  feed_all(
    &mut srv,
    &raw_headers(next_sid, &get_block(), true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(next_sid)) {
        srv_alive = true;
      }
    },
  )
  .expect("server stays live after whitespace name rejections");
  assert!(srv_alive);

  // Client response headers.
  let mut cli = open_client();
  for &(label, bad_name) in bad_names {
    let block = hpack_block(&[(b":status", b"200"), (bad_name, b"1")]);
    assert_client_rejects_response_block(&mut cli, &block, true, label);
  }
  let ok_s = cli.send_request(&get_headers(), true).expect("ok stream");
  let _ = drain_tx(&mut cli);
  let mut cli_alive = false;
  feed_all(
    &mut cli,
    &raw_headers(ok_s.get(), &status_200_block(), true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == ok_s) {
        cli_alive = true;
      }
    },
  )
  .expect("client stays live after whitespace name rejections");
  assert!(cli_alive);
}

#[test]
fn control_delimiter_and_non_ascii_bytes_in_field_names_rejected() {
  let mut bad_bytes: Vec<u8> = vec![0x00, 0x01, 0x0a, 0x0d, 0x1f, 0x7f, 0x80, 0xa0, 0xff];
  bad_bytes.extend_from_slice(b"\"(),/:;<=>?@[\\]{}");

  let mut srv = open_server();
  let mut next_sid = 1u32;
  for byte in bad_bytes {
    let name = [b'x', byte, b'y'];
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (&name, b"1"),
    ]);
    let label = format!("server_name_byte_0x{byte:02x}");
    assert_server_rejects_request_block(&mut srv, next_sid, &block, &label);
    next_sid += 2;
  }

  // Confirm server connection still processes valid requests.
  let mut srv_ok = false;
  feed_all(
    &mut srv,
    &raw_headers(next_sid, &get_block(), true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(next_sid)) {
        srv_ok = true;
      }
    },
  )
  .expect("valid request after bad-name stream errors");
  assert!(srv_ok);

  // Also verify representative NUL, C0, DEL, delimiter, and non-ASCII bytes on Client.
  let mut cli = open_client();
  for byte in [0x00u8, 0x01, 0x1f, 0x7f, b'/', b'@', b'(', 0x80, 0xff] {
    let name = [b'x', byte, b'y'];
    let block = hpack_block(&[(b":status", b"200"), (&name, b"1")]);
    let label = format!("client_name_byte_0x{byte:02x}");
    assert_client_rejects_response_block(&mut cli, &block, true, &label);
  }
}

#[test]
fn valid_tchar_punctuation_and_pseudo_names_accepted_while_bare_colon_rejected() {
  // All 15 RFC 9110 §5.6.2 tchar punctuation bytes.
  const TCHAR_PUNCT: &[u8] = b"!#$%&'*+-.^_`|~";
  const COMBINED_TCHAR: &[u8] = b"a09!#$%&'*+-.^_`|~z";

  // 1. Server accepts combined tchar name and every single-byte tchar punctuation name.
  {
    let mut srv = open_server();
    let mut fields: Vec<(&[u8], &[u8])> = vec![
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/tchar"),
      (COMBINED_TCHAR, b"all-punct"),
    ];
    for b in TCHAR_PUNCT {
      fields.push((core::slice::from_ref(b), b"ok"));
    }
    let block = hpack_block(&fields);
    let mut saw_combined = false;
    let mut punct_hits = 0usize;
    let mut completed = false;
    feed_all(
      &mut srv,
      &raw_headers(1, &block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf) if hf.stream_id() == sid(1) => {
          let name = hf.field().name();
          if name == COMBINED_TCHAR && hf.field().value() == b"all-punct" {
            saw_combined = true;
          } else if name.len() == 1 && TCHAR_PUNCT.contains(&name[0]) {
            punct_hits += 1;
          }
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) => completed = true,
        _ => {}
      },
    )
    .expect("valid tchar punctuation names must be accepted");
    assert!(completed);
    assert!(saw_combined);
    assert_eq!(punct_hits, TCHAR_PUNCT.len());
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());

    // Bare ":" rejected both before regular fields and after regular fields.
    let bare_before = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b":", b"v"),
    ]);
    assert_server_rejects_request_block(&mut srv, 3, &bare_before, "bare_colon_in_pseudo_section");

    let bare_after = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-a", b"1"),
      (b":", b"v"),
    ]);
    assert_server_rejects_request_block(&mut srv, 5, &bare_after, "bare_colon_after_regular");
  }

  // 2. Client accepts combined tchar name in response and rejects bare ":".
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let ok_resp = hpack_block(&[(b":status", b"200"), (COMBINED_TCHAR, b"resp-punct")]);
    let mut saw_field = false;
    let mut completed = false;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &ok_resp, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == s1
            && hf.field().name() == COMBINED_TCHAR
            && hf.field().value() == b"resp-punct" =>
        {
          saw_field = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => completed = true,
        _ => {}
      },
    )
    .expect("response with tchar punctuation name must succeed");
    assert!(completed && saw_field);

    let bare_resp = hpack_block(&[(b":status", b"200"), (b":", b"v")]);
    assert_client_rejects_response_block(&mut cli, &bare_resp, true, "client_bare_colon");
  }

  // 3. Outbound send_request / send_response reject bare ":".
  {
    let mut cli = open_client();
    let bad_req = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b":", b"v"),
    ]);
    assert_eq!(
      cli.send_request(&bad_req, true),
      Err(Error::InvalidHeaders(ValidationError::UnknownPseudoHeader))
    );

    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    let _ = drain_tx(&mut srv);
    let bad_resp = SliceHeaders(&[(b":status", b"200"), (b":", b"v")]);
    assert_eq!(
      srv.send_response(sid(1), &bad_resp, true),
      Err(Error::InvalidHeaders(ValidationError::UnknownPseudoHeader))
    );
  }
}

#[test]
fn control_and_del_bytes_in_header_pseudo_and_trailer_values_rejected() {
  let bad_ctrl_bytes = [0x00u8, 0x01, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x1f, 0x7f];

  // 1. Regular request header values on Server (and confirm embedded HTAB/SP accepted).
  {
    let mut srv = open_server();
    let mut next_sid = 1u32;
    for byte in bad_ctrl_bytes {
      let val = [b'a', byte, b'b'];
      let block = hpack_block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/"),
        (b"x-val", &val),
      ]);
      let label = format!("req_header_val_0x{byte:02x}");
      assert_server_rejects_request_block(&mut srv, next_sid, &block, &label);
      next_sid += 2;
    }

    // Embedded HTAB (0x09) and SP (0x20) inside a field value are valid per RFC 9113 §8.2.1.
    let ok_block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-val", b"a\tb c"),
    ]);
    let mut accepted = false;
    feed_all(
      &mut srv,
      &raw_headers(next_sid, &ok_block, true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(next_sid)) {
          accepted = true;
        }
      },
    )
    .expect("embedded HTAB/SP must be accepted");
    assert!(accepted);
  }

  // 2. Pseudo-header values containing NUL/CR/LF/C0/DEL on Server and Client.
  {
    let mut srv = open_server();
    let mut next_sid = 1u32;
    for byte in [0x00u8, 0x01, 0x0a, 0x0d, 0x1f, 0x7f] {
      let path = [b'/', b'a', byte, b'b'];
      let block_path = hpack_block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", &path),
      ]);
      let label = format!("pseudo_path_0x{byte:02x}");
      assert_server_rejects_request_block(&mut srv, next_sid, &block_path, &label);
      next_sid += 2;

      let auth = [b'a', b'.', b'e', byte, b'x'];
      let block_auth = hpack_block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", &auth),
        (b":path", b"/"),
      ]);
      let label = format!("pseudo_authority_0x{byte:02x}");
      assert_server_rejects_request_block(&mut srv, next_sid, &block_auth, &label);
      next_sid += 2;
    }

    let method_nul = hpack_block(&[
      (b":method", b"GET\x00"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &method_nul, "pseudo_method_nul");
    next_sid += 2;

    let scheme_cr = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https\r"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &scheme_cr, "pseudo_scheme_cr");

    let mut cli = open_client();
    for byte in [0x00u8, 0x01, 0x0a, 0x0d, 0x7f] {
      let status = [b'2', b'0', b'0', byte];
      let block = hpack_block(&[(b":status", &status)]);
      let label = format!("pseudo_status_0x{byte:02x}");
      assert_client_rejects_response_block(&mut cli, &block, true, &label);
    }
  }

  // 3. Request trailers on Server and response trailers on Client with NUL/CR/LF/C0/DEL.
  {
    let mut srv = open_server();
    let mut next_sid = 1u32;
    for byte in [0x00u8, 0x01, 0x0a, 0x0d, 0x1f, 0x7f] {
      feed_all(
        &mut srv,
        &raw_headers(next_sid, &post_block(), false, true),
        |_| {},
      )
      .expect("POST");
      let _ = drain_tx(&mut srv);
      let val = [b'v', byte, b'z'];
      let bad_tr = hpack_block(&[(b"x-tr", &val)]);
      let target = sid(next_sid);
      let mut completed = false;
      let mut rejected = None;
      feed_all(
        &mut srv,
        &raw_headers(next_sid, &bad_tr, true, true),
        |item| match item {
          InboundItem::HeadersComplete(hc) if hc.stream_id() == target => completed = true,
          InboundItem::HeadersRejected(se) if se.stream_id() == target => {
            rejected = Some(se.error_code());
          }
          _ => {}
        },
      )
      .expect("bad request trailer value is stream-scoped");
      assert!(!completed);
      assert_eq!(rejected, Some(H2Error::ProtocolError));
      assert_eq!(
        rst_codes_for(&drain_tx(&mut srv), target),
        vec![H2Error::ProtocolError]
      );
      let _ = drain_events(&mut srv);
      next_sid += 2;
    }

    let mut cli = open_client();
    for byte in [0x00u8, 0x01, 0x0a, 0x0d, 0x1f, 0x7f] {
      let s = cli.send_request(&get_headers(), true).expect("GET");
      let _ = drain_tx(&mut cli);
      feed_all(
        &mut cli,
        &raw_headers(s.get(), &status_200_block(), false, true),
        |_| {},
      )
      .expect("200");
      let _ = drain_tx(&mut cli);
      let val = [b'v', byte, b'z'];
      let bad_tr = hpack_block(&[(b"x-tr", &val)]);
      let mut completed = false;
      let mut rejected = None;
      feed_all(
        &mut cli,
        &raw_headers(s.get(), &bad_tr, true, true),
        |item| match item {
          InboundItem::HeadersComplete(hc) if hc.stream_id() == s => completed = true,
          InboundItem::HeadersRejected(se) if se.stream_id() == s => {
            rejected = Some(se.error_code());
          }
          _ => {}
        },
      )
      .expect("bad response trailer value is stream-scoped");
      assert!(!completed);
      assert_eq!(rejected, Some(H2Error::ProtocolError));
      assert_eq!(
        rst_codes_for(&drain_tx(&mut cli), s),
        vec![H2Error::ProtocolError]
      );
      let _ = drain_events(&mut cli);
    }
  }
}

#[test]
fn header_value_starting_with_obs_text_accepted() {
  let long_obs = [0x80u8; 40];
  let values: &[&[u8]] = &[
    &[0x80],
    &[0xff],
    &[0x80, b'o', b'k'],
    &[0xfe, 0x81, b'z'],
    &[0x80, 0x81, 0x82, 0x90, 0xa0, 0xb0, 0xfe, 0xff, b'q'],
    &long_obs,
  ];

  // Server request headers + request trailer.
  let mut srv = open_server();
  let mut next_sid = 1u32;
  for &val in values {
    let block = hpack_block(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/obs"),
      (b"x-obs", val),
    ]);
    let target = sid(next_sid);
    let mut got_val = None;
    let mut completed = false;
    feed_all(
      &mut srv,
      &raw_headers(next_sid, &block, false, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == target && hf.field().name() == b"x-obs" =>
        {
          got_val = Some(hf.field().value().to_vec());
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == target => completed = true,
        _ => {}
      },
    )
    .expect("obs-text at index 0 must be accepted in request headers");
    assert!(completed);
    assert_eq!(got_val.as_deref(), Some(val));

    // Trailer starting with obs-text as well.
    let tr_block = hpack_block(&[(b"x-tr-obs", val)]);
    let mut tr_val = None;
    let mut tr_completed = false;
    feed_all(
      &mut srv,
      &raw_headers(next_sid, &tr_block, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == target && hf.field().name() == b"x-tr-obs" =>
        {
          tr_val = Some(hf.field().value().to_vec());
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == target && hc.is_trailers() => {
          tr_completed = true;
        }
        _ => {}
      },
    )
    .expect("obs-text at index 0 must be accepted in request trailers");
    assert!(tr_completed);
    assert_eq!(tr_val.as_deref(), Some(val));
    assert!(rst_codes_for(&drain_tx(&mut srv), target).is_empty());
    next_sid += 2;
  }

  // Client response headers.
  let mut cli = open_client();
  for &val in values {
    let s = cli.send_request(&get_headers(), true).expect("GET");
    let _ = drain_tx(&mut cli);
    let resp = hpack_block(&[(b":status", b"200"), (b"x-obs", val)]);
    let mut got_val = None;
    let mut completed = false;
    feed_all(
      &mut cli,
      &raw_headers(s.get(), &resp, true, true),
      |item| match item {
        InboundItem::HeaderField(hf) if hf.stream_id() == s && hf.field().name() == b"x-obs" => {
          got_val = Some(hf.field().value().to_vec());
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s => completed = true,
        _ => {}
      },
    )
    .expect("obs-text at index 0 must be accepted in response headers");
    assert!(completed);
    assert_eq!(got_val.as_deref(), Some(val));
    assert!(rst_codes_for(&drain_tx(&mut cli), s).is_empty());
  }
}

#[test]
fn outbound_request_response_and_trailer_reject_invalid_names_and_values() {
  let bad_names: &[&[u8]] = &[b"a:b", b"bad name", b"bad\x00name", b"bad\r\nname"];
  let bad_values: &[&[u8]] = &[b"a\x00b", b"a\x01b", b"a\rb", b"a\nb"];

  // 1. Outbound Client::send_request.
  {
    let mut cli = open_client();
    for &name in bad_names {
      let hdrs = SliceHeaders(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/"),
        (name, b"ok"),
      ]);
      assert_eq!(
        cli.send_request(&hdrs, true),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldName))
      );
      assert!(drain_tx(&mut cli).is_empty());
    }
    for &val in bad_values {
      let hdrs = SliceHeaders(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/"),
        (b"x-val", val),
      ]);
      assert_eq!(
        cli.send_request(&hdrs, true),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldValue))
      );
      assert!(drain_tx(&mut cli).is_empty());
    }
    // Subsequent valid request still allocates stream 1.
    assert_eq!(cli.send_request(&get_headers(), true), Ok(sid(1)));
  }

  // 2. Outbound Server::send_response.
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    let _ = drain_tx(&mut srv);
    for &name in bad_names {
      let hdrs = SliceHeaders(&[(b":status", b"200"), (name, b"ok")]);
      assert_eq!(
        srv.send_response(sid(1), &hdrs, true),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldName))
      );
      assert!(drain_tx(&mut srv).is_empty());
    }
    for &val in bad_values {
      let hdrs = SliceHeaders(&[(b":status", b"200"), (b"x-val", val)]);
      assert_eq!(
        srv.send_response(sid(1), &hdrs, true),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldValue))
      );
      assert!(drain_tx(&mut srv).is_empty());
    }
    assert_eq!(
      srv.send_response(sid(1), &[(":status", "200")], true),
      Ok(())
    );
  }

  // 3. Outbound Client::send_trailers and Server::send_trailers.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&post_headers(), false).expect("POST");
    let _ = drain_tx(&mut cli);
    for &name in bad_names {
      let tr = SliceHeaders(&[(name, b"ok")]);
      assert_eq!(
        cli.send_trailers(s1, &tr),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldName))
      );
      assert!(drain_tx(&mut cli).is_empty());
    }
    for &val in bad_values {
      let tr = SliceHeaders(&[(b"x-tr", val)]);
      assert_eq!(
        cli.send_trailers(s1, &tr),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldValue))
      );
      assert!(drain_tx(&mut cli).is_empty());
    }
    assert_eq!(cli.send_trailers(s1, &[("x-ok", "1")]), Ok(()));

    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    srv
      .send_response(sid(1), &[(":status", "200")], false)
      .expect("200");
    let _ = drain_tx(&mut srv);
    for &name in bad_names {
      let tr = SliceHeaders(&[(name, b"ok")]);
      assert_eq!(
        srv.send_trailers(sid(1), &tr),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldName))
      );
      assert!(drain_tx(&mut srv).is_empty());
    }
    for &val in bad_values {
      let tr = SliceHeaders(&[(b"x-tr", val)]);
      assert_eq!(
        srv.send_trailers(sid(1), &tr),
        Err(Error::InvalidHeaders(ValidationError::InvalidFieldValue))
      );
      assert!(drain_tx(&mut srv).is_empty());
    }
    assert_eq!(srv.send_trailers(sid(1), &[("x-ok", "1")]), Ok(()));
  }
}

// =========================================================================
// RFC 9113 §8.3: Pseudo-header rules
// =========================================================================

#[test]
fn duplicate_pseudo_headers_rejected_with_protocol_error() {
  // 1. Server inbound request blocks with duplicate pseudo-headers.
  {
    let mut srv =
      open_server_with_limits(Limits::for_server().with_enable_connect_protocol(true), &[]);
    let cases: &[(&str, Vec<u8>)] = &[
      (
        "dup_method",
        hpack_block(&[
          (b":method", b"GET"),
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"a.example"),
          (b":path", b"/"),
        ]),
      ),
      (
        "dup_scheme",
        hpack_block(&[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":scheme", b"https"),
          (b":authority", b"a.example"),
          (b":path", b"/"),
        ]),
      ),
      (
        "dup_path",
        hpack_block(&[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"a.example"),
          (b":path", b"/"),
          (b":path", b"/"),
        ]),
      ),
      (
        "dup_authority_same",
        hpack_block(&[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"a.example"),
          (b":authority", b"a.example"),
          (b":path", b"/"),
        ]),
      ),
      (
        "dup_authority_diff",
        hpack_block(&[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"a.example"),
          (b":authority", b"b.example"),
          (b":path", b"/"),
        ]),
      ),
      (
        "dup_protocol",
        hpack_block(&[
          (b":method", b"CONNECT"),
          (b":protocol", b"websocket"),
          (b":protocol", b"websocket"),
          (b":scheme", b"https"),
          (b":authority", b"ws.example"),
          (b":path", b"/chat"),
        ]),
      ),
    ];
    let mut next_sid = 1u32;
    for (label, block) in cases {
      assert_server_rejects_request_block(&mut srv, next_sid, block, label);
      next_sid += 2;
    }
  }

  // 2. Client inbound response blocks with duplicate :status.
  {
    let mut cli = open_client();
    let dup_same = hpack_block(&[(b":status", b"200"), (b":status", b"200")]);
    assert_client_rejects_response_block(&mut cli, &dup_same, true, "dup_status_same");
    let dup_diff = hpack_block(&[(b":status", b"200"), (b":status", b"201")]);
    assert_client_rejects_response_block(&mut cli, &dup_diff, true, "dup_status_diff");
  }

  // 3. Outbound send_request with duplicate :authority.
  {
    let mut cli = open_client();
    let dup_auth = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_eq!(
      cli.send_request(&dup_auth, true),
      Err(Error::InvalidHeaders(
        ValidationError::DuplicatePseudoHeader
      ))
    );
  }
}

#[test]
fn response_headers_reject_all_request_only_pseudo_headers() {
  let req_pseudos: &[(&str, (&[u8], &[u8]))] = &[
    ("method", (b":method", b"GET")),
    ("scheme", (b":scheme", b"https")),
    ("authority", (b":authority", b"a.example")),
    ("path", (b":path", b"/")),
    ("protocol", (b":protocol", b"websocket")),
  ];

  // Inbound on Client: each request-only pseudo-header alongside :status (after and before)
  // AND alone without :status.
  let mut cli = open_client();
  for &(name, (k, v)) in req_pseudos {
    let after_status = hpack_block(&[(b":status", b"200"), (k, v)]);
    let label = format!("{name}_after_status");
    assert_client_rejects_response_block(&mut cli, &after_status, true, &label);

    let before_status = hpack_block(&[(k, v), (b":status", b"200")]);
    let label = format!("{name}_before_status");
    assert_client_rejects_response_block(&mut cli, &before_status, true, &label);

    let alone = hpack_block(&[(k, v)]);
    let label = format!("{name}_alone_without_status");
    assert_client_rejects_response_block(&mut cli, &alone, true, &label);
  }

  // Outbound on Server: send_response rejects every request-only pseudo-header.
  let mut srv = open_server();
  feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
  let _ = drain_tx(&mut srv);
  for &(_, (k, v)) in req_pseudos {
    let bad = SliceHeaders(&[(b":status", b"200"), (k, v)]);
    assert_eq!(
      srv.send_response(sid(1), &bad, true),
      Err(Error::InvalidHeaders(
        ValidationError::MisplacedPseudoHeader
      ))
    );
    assert!(drain_tx(&mut srv).is_empty());
  }
}

#[test]
fn statusless_initial_response_followed_by_data_resets_only_that_stream() {
  // Both in a single wire buffer and across separate handle_bytes calls.
  for separate_calls in [false, true] {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);

    let bad_head = raw_headers(
      s1.get(),
      &hpack_block(&[(b"content-type", b"text/plain")]),
      false,
      true,
    );
    let stray_data = raw_data(s1.get(), b"stray-body", true);
    let sibling_head = raw_headers(s3.get(), &status_200_block(), false, true);
    let sibling_data = raw_data(s3.get(), b"sibling-ok", true);

    let mut s1_complete = false;
    let mut s1_data = false;
    let mut s1_rejected = None;
    let mut s3_complete = false;
    let mut s3_body = Vec::new();
    let mut s3_end = false;

    let mut on_item = |item: InboundItem<'_>| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => s1_complete = true,
      InboundItem::Data(d) if d.stream_id() == s1 => s1_data = true,
      InboundItem::HeadersRejected(se) if se.stream_id() == s1 => {
        s1_rejected = Some(se.error_code());
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s3 => s3_complete = true,
      InboundItem::Data(d) if d.stream_id() == s3 => {
        s3_body.extend_from_slice(d.payload());
        if d.end_stream() {
          s3_end = true;
        }
      }
      _ => {}
    };

    if separate_calls {
      feed_all(&mut cli, &bad_head, &mut on_item).expect("bad head");
      feed_all(&mut cli, &stray_data, &mut on_item).expect("stray data after reset ignored");
      feed_all(&mut cli, &sibling_head, &mut on_item).expect("sibling head");
      feed_all(&mut cli, &sibling_data, &mut on_item).expect("sibling data");
    } else {
      let mut wire = Vec::new();
      wire.extend_from_slice(&bad_head);
      wire.extend_from_slice(&stray_data);
      wire.extend_from_slice(&sibling_head);
      wire.extend_from_slice(&sibling_data);
      feed_all(&mut cli, &wire, &mut on_item).expect("combined wire must not fail connection");
    }

    assert!(!s1_complete);
    assert!(!s1_data);
    assert_eq!(s1_rejected, Some(H2Error::ProtocolError));
    assert!(s3_complete);
    assert_eq!(s3_body, b"sibling-ok");
    assert!(s3_end);

    let tx = drain_tx(&mut cli);
    assert_eq!(rst_codes_for(&tx, s1), vec![H2Error::ProtocolError]);
    assert!(rst_codes_for(&tx, s3).is_empty());
    assert!(!has_goaway(&tx, H2Error::ProtocolError));
    assert!(!cli.is_closed());
  }
}

#[test]
fn post_1xx_response_headers_omitting_status_rejected_not_treated_as_trailers() {
  for (interim_status, second_end_stream) in [(b"103".as_slice(), true), (b"100".as_slice(), false)]
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);

    let interim = hpack_block(&[(b":status", interim_status), (b"x-hint", b"1")]);
    let mut interim_complete = false;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &interim, false, true),
      |item| {
        if matches!(
          item,
          InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 && hc.meta().is_interim() && !hc.is_trailers()
        ) {
          interim_complete = true;
        }
      },
    )
    .expect("1xx accepted");
    assert!(interim_complete);
    let _ = drain_tx(&mut cli);

    // Second HEADERS omits :status (even with END_STREAM=true, it must NOT be accepted as trailers).
    let statusless = hpack_block(&[(b"x-not-trailers", b"1")]);
    let mut second_complete = false;
    let mut rejected = None;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &statusless, second_end_stream, true),
      |item| match item {
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => second_complete = true,
        InboundItem::HeadersRejected(se) if se.stream_id() == s1 => {
          rejected = Some(se.error_code());
        }
        _ => {}
      },
    )
    .expect("statusless post-1xx HEADERS is stream-scoped");
    assert!(!second_complete);
    assert_eq!(rejected, Some(H2Error::ProtocolError));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );

    // Connection remains open for a new request.
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut s3_ok = false;
    feed_all(
      &mut cli,
      &raw_headers(s3.get(), &status_200_block(), true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s3) {
          s3_ok = true;
        }
      },
    )
    .expect("follow-up request succeeds");
    assert!(s3_ok);
  }
}

#[test]
fn invalid_method_and_scheme_pseudo_headers_rejected() {
  let bad_methods: &[(&str, &[u8])] = &[
    ("empty_method", b""),
    ("space_method", b"G ET"),
    ("slash_method", b"GET/1"),
    ("paren_method", b"G(E)T"),
  ];
  let bad_schemes: &[(&str, &[u8])] = &[
    ("empty_scheme", b""),
    ("digit_lead_scheme", b"1http"),
    ("plus_lead_scheme", b"+http"),
    ("underscore_scheme", b"http_s"),
    ("slash_scheme", b"ht/tp"),
    ("space_scheme", b"ht tp"),
  ];

  // Inbound on Server.
  let mut srv = open_server();
  let mut next_sid = 1u32;
  for &(label, method) in bad_methods {
    let block = hpack_block(&[
      (b":method", method),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &block, label);
    next_sid += 2;
  }
  for &(label, scheme) in bad_schemes {
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", scheme),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &block, label);
    next_sid += 2;
  }

  // Outbound on Client asserts exact ValidationError variants.
  let mut cli = open_client();
  for &(_, method) in bad_methods {
    let hdrs = SliceHeaders(&[
      (b":method", method),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_eq!(
      cli.send_request(&hdrs, true),
      Err(Error::InvalidHeaders(ValidationError::InvalidMethod))
    );
    assert!(drain_tx(&mut cli).is_empty());
  }
  for &(_, scheme) in bad_schemes {
    let hdrs = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", scheme),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]);
    assert_eq!(
      cli.send_request(&hdrs, true),
      Err(Error::InvalidHeaders(ValidationError::InvalidScheme))
    );
    assert!(drain_tx(&mut cli).is_empty());
  }
}

#[test]
fn outbound_non_connect_request_omitting_scheme_rejected_locally() {
  let mut cli = open_client();
  let cases = [
    SliceHeaders(&[
      (b":method", b"GET"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
    ]),
    SliceHeaders(&[
      (b":method", b"POST"),
      (b":authority", b"a.example"),
      (b":path", b"/submit"),
    ]),
    SliceHeaders(&[
      (b":method", b"OPTIONS"),
      (b":authority", b"a.example"),
      (b":path", b"*"),
    ]),
  ];

  for hdrs in &cases {
    assert_eq!(
      cli.send_request(hdrs, true),
      Err(Error::InvalidHeaders(ValidationError::MissingPseudoHeader))
    );
    assert!(drain_tx(&mut cli).is_empty());
    assert_eq!(cli.active_local_streams(), 0);
    assert_eq!(cli.last_local_stream_id(), StreamId::ZERO);
  }

  // Next valid request still opens stream 1 cleanly.
  assert_eq!(cli.send_request(&get_headers(), true), Ok(sid(1)));
}

#[test]
fn client_outbound_options_asterisk_wire_encoding() {
  let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());
  let opts = SliceHeaders(&[
    (b":method", b"OPTIONS"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"*"),
  ]);
  let s1 = cli.send_request(&opts, true).expect("outbound OPTIONS *");
  assert_eq!(s1, sid(1));
  let wire = drain_tx(&mut cli);

  // Decode the wire frame and HPACK block directly to verify exact encoding.
  let (consumed, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("decode wire frame");
  assert_eq!(consumed, wire.len());
  let RawFrame::Headers(hf) = raw else {
    panic!("expected HEADERS frame, got {raw:?}");
  };
  assert_eq!(hf.stream_id(), s1);
  assert!(hf.end_stream());
  assert!(hf.end_headers());

  let mut dec = Decoder::new(4_096);
  let mut decoded = Vec::new();
  let status = dec
    .decode(hf.fragment(), |f| {
      decoded.push((f.name().to_vec(), f.value().to_vec()));
    })
    .expect("HPACK decode");
  assert_eq!(status, DecodeStatus::Complete);
  assert_eq!(
    decoded,
    vec![
      (b":method".to_vec(), b"OPTIONS".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"*".to_vec()),
    ]
  );

  // Feed the exact wire bytes to Server and verify end-to-end delivery.
  let mut srv_fields = Vec::new();
  let mut srv_complete = false;
  feed_all(&mut srv, &wire, |item| match item {
    InboundItem::HeaderField(f) if f.stream_id() == s1 => {
      srv_fields.push((f.field().name().to_vec(), f.field().value().to_vec()));
    }
    InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 && hc.end_stream() => {
      srv_complete = true;
    }
    _ => {}
  })
  .expect("server decodes client OPTIONS *");
  assert!(srv_complete);
  assert_eq!(srv_fields, decoded);

  // Outbound GET * must be rejected locally.
  let bad_get_star = SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"*"),
  ]);
  assert_eq!(
    cli.send_request(&bad_get_star, true),
    Err(Error::InvalidHeaders(ValidationError::InvalidPath))
  );
}

#[test]
fn userinfo_in_authority_rejected_for_uppercase_and_padded_http_schemes() {
  let mut srv = open_server();
  let mut next_sid = 1u32;

  // Uppercase / mixed-case HTTP(S) schemes with userinfo in :authority -> PROTOCOL_ERROR.
  for scheme in [b"HTTP".as_slice(), b"HTTPS".as_slice(), b"HtTpS".as_slice()] {
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", scheme),
      (b":authority", b"user@a.example"),
      (b":path", b"/"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &block, "uppercase_scheme_userinfo");
    next_sid += 2;
  }

  // Whitespace-padded HTTP(S) schemes with userinfo in :authority -> PROTOCOL_ERROR.
  for scheme in [
    b" https ".as_slice(),
    b" http".as_slice(),
    b"https ".as_slice(),
    b"\thttps".as_slice(),
  ] {
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", scheme),
      (b":authority", b"user@a.example"),
      (b":path", b"/"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &block, "padded_scheme_userinfo");
    next_sid += 2;
  }

  // Positive control: uppercase HTTPS without userinfo is valid (so rejection above is due to
  // userinfo rather than uppercase scheme).
  let ok_upper = hpack_block(&[
    (b":method", b"GET"),
    (b":scheme", b"HTTPS"),
    (b":authority", b"a.example"),
    (b":path", b"/"),
  ]);
  let mut accepted = false;
  feed_all(
    &mut srv,
    &raw_headers(next_sid, &ok_upper, true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(next_sid)) {
        accepted = true;
      }
    },
  )
  .expect("uppercase HTTPS without userinfo must succeed");
  assert!(accepted);

  // Outbound Client checks.
  let mut cli = open_client();
  let upper_bad = SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"HTTPS"),
    (b":authority", b"user@a.example"),
    (b":path", b"/"),
  ]);
  assert_eq!(
    cli.send_request(&upper_bad, true),
    Err(Error::InvalidHeaders(ValidationError::InvalidAuthority))
  );
  let padded_bad = SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b" https "),
    (b":authority", b"user@a.example"),
    (b":path", b"/"),
  ]);
  assert_eq!(
    cli.send_request(&padded_bad, true),
    Err(Error::InvalidHeaders(ValidationError::InvalidFieldValue))
  );
}

#[test]
fn host_header_with_userinfo_rejected_with_protocol_error() {
  let mut srv = open_server();
  let cases: &[(&str, Vec<u8>)] = &[
    (
      "host_userinfo_with_authority",
      hpack_block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/"),
        (b"host", b"user@a.example"),
      ]),
    ),
    (
      "host_userinfo_without_authority",
      hpack_block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"host", b"user@a.example"),
      ]),
    ),
    (
      "host_user_pass_port",
      hpack_block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"host", b"user:pass@a.example:443"),
      ]),
    ),
  ];
  let mut next_sid = 1u32;
  for (label, block) in cases {
    assert_server_rejects_request_block(&mut srv, next_sid, block, label);
    next_sid += 2;
  }

  // Outbound Client also rejects Host carrying userinfo.
  let mut cli = open_client();
  let bad = SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/"),
    (b"host", b"user@a.example"),
  ]);
  assert_eq!(
    cli.send_request(&bad, true),
    Err(Error::InvalidHeaders(ValidationError::InvalidHost))
  );
}

#[test]
fn te_header_prefix_matching_trailers_rejected() {
  let bad_te: &[(&str, &[u8])] = &[
    ("prefix_suffix", b"trailersfoo"),
    ("csv_second_bad", b"trailers, trailersfoo"),
    ("csv_first_bad", b"trailersfoo, trailers"),
    ("with_param", b"trailers;q=1"),
    ("truncated_prefix", b"trailer"),
  ];

  // Inbound on Server.
  let mut srv = open_server();
  let mut next_sid = 1u32;
  for &(label, te_val) in bad_te {
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"te", te_val),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &block, label);
    next_sid += 2;
  }

  // Positive control: exact "trailers" and case-insensitive CSV of "trailers" succeed.
  for ok_te in [b"trailers".as_slice(), b"TRAILERS, trailers".as_slice()] {
    let block = hpack_block(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"te", ok_te),
    ]);
    let mut ok = false;
    feed_all(
      &mut srv,
      &raw_headers(next_sid, &block, true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(next_sid)) {
          ok = true;
        }
      },
    )
    .expect("valid TE: trailers must succeed");
    assert!(ok);
    next_sid += 2;
  }

  // Outbound on Client.
  let mut cli = open_client();
  for &(_, te_val) in bad_te {
    let hdrs = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"te", te_val),
    ]);
    assert_eq!(
      cli.send_request(&hdrs, true),
      Err(Error::InvalidHeaders(ValidationError::InvalidTeHeader))
    );
  }
}

// =========================================================================
// RFC 9113 §8.1.1 / RFC 9110 §8.6: Content-Length syntax & framing
// =========================================================================

#[test]
fn content_length_valid_duplicate_accepted_and_malformed_or_conflicting_rejected() {
  // 1. Server inbound requests: valid single and identical duplicate accepted.
  {
    let mut srv = open_server();
    let single_cl: &[(&[u8], &[u8])] = &[(b"content-length", b"5")];
    let dup_cl: &[(&[u8], &[u8])] = &[(b"content-length", b"5"), (b"content-length", b"5")];
    for (stream, cl_fields) in [(1u32, single_cl), (3u32, dup_cl)] {
      let mut fields: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/cl"),
      ];
      fields.extend_from_slice(cl_fields);
      let block = hpack_block(&fields);
      let mut got_cl = None;
      feed_all(
        &mut srv,
        &raw_headers(stream, &block, false, true),
        |item| {
          if let InboundItem::HeadersComplete(hc) = item
            && hc.stream_id() == sid(stream)
          {
            got_cl = hc.meta().content_length();
          }
        },
      )
      .expect("valid content-length request");
      assert_eq!(got_cl, Some(5));
      feed_all(&mut srv, &raw_data(stream, b"12345", true), |_| {}).expect("matching body");
      assert!(rst_codes_for(&drain_tx(&mut srv), sid(stream)).is_empty());
    }

    // Invalid or conflicting Content-Length values on Server.
    let bad_single: &[(&str, &[u8])] = &[
      ("plus_signed", b"+5"),
      ("minus_signed", b"-5"),
      ("empty", b""),
      ("leading_sp", b" 5"),
      ("trailing_sp", b"5 "),
      ("embedded_sp", b"5 5"),
      ("leading_tab", b"\t5"),
      ("non_numeric_suffix", b"5a"),
      ("non_numeric_word", b"abc"),
      ("comma_list", b"5, 5"),
      ("huge_overflow", b"99999999999999999999999999"),
    ];
    let mut next_sid = 5u32;
    for &(label, cl) in bad_single {
      let block = hpack_block(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/cl"),
        (b"content-length", cl),
      ]);
      assert_server_rejects_request_block(&mut srv, next_sid, &block, label);
      next_sid += 2;
    }

    let conflicting = hpack_block(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/cl"),
      (b"content-length", b"5"),
      (b"content-length", b"6"),
    ]);
    assert_server_rejects_request_block(&mut srv, next_sid, &conflicting, "conflicting_cl");
  }

  // 2. Client inbound responses: valid single/duplicate accepted; malformed/conflicting rejected.
  {
    let mut cli = open_client();
    let single_cl: &[(&[u8], &[u8])] = &[(b"content-length", b"5")];
    let dup_cl: &[(&[u8], &[u8])] = &[(b"content-length", b"5"), (b"content-length", b"5")];
    for cl_fields in [single_cl, dup_cl] {
      let s = cli.send_request(&get_headers(), true).expect("GET");
      let _ = drain_tx(&mut cli);
      let mut fields: Vec<(&[u8], &[u8])> = vec![(b":status", b"200")];
      fields.extend_from_slice(cl_fields);
      let block = hpack_block(&fields);
      let mut got_cl = None;
      feed_all(
        &mut cli,
        &raw_headers(s.get(), &block, false, true),
        |item| {
          if let InboundItem::HeadersComplete(hc) = item
            && hc.stream_id() == s
          {
            got_cl = hc.meta().content_length();
          }
        },
      )
      .expect("valid response content-length");
      assert_eq!(got_cl, Some(5));
      feed_all(&mut cli, &raw_data(s.get(), b"12345", true), |_| {}).expect("body");
      assert!(rst_codes_for(&drain_tx(&mut cli), s).is_empty());
    }

    for (label, cl) in [
      ("resp_plus", b"+5".as_slice()),
      ("resp_minus", b"-5"),
      ("resp_empty", b""),
      ("resp_leading_sp", b" 5"),
      ("resp_trailing_sp", b"5 "),
      ("resp_alpha", b"5x"),
      ("resp_overflow", b"99999999999999999999999999"),
    ] {
      let block = hpack_block(&[(b":status", b"200"), (b"content-length", cl)]);
      assert_client_rejects_response_block(&mut cli, &block, false, label);
    }

    let conflicting = hpack_block(&[
      (b":status", b"200"),
      (b"content-length", b"5"),
      (b"content-length", b"6"),
    ]);
    assert_client_rejects_response_block(&mut cli, &conflicting, false, "resp_conflicting_cl");
  }
}

#[test]
fn content_length_leading_zero_equivalence_and_u64_max_plus_one_overflow() {
  const U64_MAX_STR: &[u8] = b"18446744073709551615";
  const U64_MAX_ZERO_PREFIX: &[u8] = b"018446744073709551615";
  const U64_MAX_PLUS_ONE: &[u8] = b"18446744073709551616";
  const U64_MAX_PLUS_ONE_ZERO_PREFIX: &[u8] = b"018446744073709551616";

  // 1. Server inbound request checks.
  {
    let mut srv = open_server();
    let eq_block = hpack_block(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/zeros"),
      (b"content-length", b"2"),
      (b"content-length", b"02"),
      (b"content-length", b"002"),
    ]);
    let mut got_cl = None;
    feed_all(&mut srv, &raw_headers(1, &eq_block, false, true), |item| {
      if let InboundItem::HeadersComplete(hc) = item
        && hc.stream_id() == sid(1)
      {
        got_cl = hc.meta().content_length();
      }
    })
    .expect("leading-zero equivalent Content-Length must succeed");
    assert_eq!(got_cl, Some(2));
    feed_all(&mut srv, &raw_data(1, b"ok", true), |_| {}).expect("2-byte body");
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());

    // Exact u64::MAX (and with leading zero) accepted on HEADERS(END_STREAM=false).
    for (stream, val) in [(3u32, U64_MAX_STR), (5u32, U64_MAX_ZERO_PREFIX)] {
      let block = hpack_block(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/max"),
        (b"content-length", val),
      ]);
      let mut parsed = None;
      feed_all(
        &mut srv,
        &raw_headers(stream, &block, false, true),
        |item| {
          if let InboundItem::HeadersComplete(hc) = item
            && hc.stream_id() == sid(stream)
          {
            parsed = hc.meta().content_length();
          }
        },
      )
      .expect("u64::MAX Content-Length must be accepted");
      assert_eq!(parsed, Some(u64::MAX));
    }

    // Exact u64::MAX + 1 (plain and with leading zero) rejected with PROTOCOL_ERROR.
    for (stream, val, label) in [
      (7u32, U64_MAX_PLUS_ONE, "req_u64_max_plus_one"),
      (
        9u32,
        U64_MAX_PLUS_ONE_ZERO_PREFIX,
        "req_u64_max_plus_one_leading_zero",
      ),
    ] {
      let block = hpack_block(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/overflow"),
        (b"content-length", val),
      ]);
      assert_server_rejects_request_block(&mut srv, stream, &block, label);
    }
  }

  // 2. Client inbound response checks.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let eq_resp = hpack_block(&[
      (b":status", b"200"),
      (b"content-length", b"2"),
      (b"content-length", b"02"),
      (b"content-length", b"002"),
    ]);
    let mut got_cl = None;
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &eq_resp, false, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item
          && hc.stream_id() == s1
        {
          got_cl = hc.meta().content_length();
        }
      },
    )
    .expect("leading-zero equivalent response Content-Length must succeed");
    assert_eq!(got_cl, Some(2));
    feed_all(&mut cli, &raw_data(s1.get(), b"ok", true), |_| {}).expect("body");
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());

    let overflow_resp = hpack_block(&[(b":status", b"200"), (b"content-length", U64_MAX_PLUS_ONE)]);
    assert_client_rejects_response_block(&mut cli, &overflow_resp, false, "resp_u64_max_plus_one");
  }

  // 3. Outbound send_request rejects u64::MAX + 1.
  {
    let mut cli = open_client();
    let hdrs = SliceHeaders(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/overflow"),
      (b"content-length", U64_MAX_PLUS_ONE),
    ]);
    assert_eq!(
      cli.send_request(&hdrs, false),
      Err(Error::InvalidHeaders(ValidationError::InvalidContentLength))
    );
  }
}

#[test]
fn content_length_above_u32_max_accepted_and_2xx_connect_ignores_content_length() {
  const CL_64: u64 = 9_000_000_000;
  const CL_64_BYTES: &[u8] = b"9000000000";

  // 1. 64-bit Content-Length (> u32::MAX) round-trips on both request and response.
  {
    let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());
    let req = SliceHeaders(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/large"),
      (b"content-length", CL_64_BYTES),
    ]);
    let s1 = cli.send_request(&req, false).expect("send 64-bit CL req");
    let req_wire = drain_tx(&mut cli);
    let mut srv_cl = None;
    feed_all(&mut srv, &req_wire, |item| {
      if let InboundItem::HeadersComplete(hc) = item
        && hc.stream_id() == s1
      {
        srv_cl = hc.meta().content_length();
      }
    })
    .expect("server decodes 64-bit CL request");
    assert_eq!(srv_cl, Some(CL_64));

    let resp = SliceHeaders(&[(b":status", b"200"), (b"content-length", CL_64_BYTES)]);
    srv
      .send_response(s1, &resp, false)
      .expect("send 64-bit CL resp");
    let resp_wire = drain_tx(&mut srv);
    let mut cli_cl = None;
    feed_all(&mut cli, &resp_wire, |item| {
      if let InboundItem::HeadersComplete(hc) = item
        && hc.stream_id() == s1
      {
        cli_cl = hc.meta().content_length();
      }
    })
    .expect("client decodes 64-bit CL response");
    assert_eq!(cli_cl, Some(CL_64));
  }

  // 2. Inbound 2xx CONNECT responses (plain and Extended) ignore Content-Length completely.
  for extended in [false, true] {
    let mut cli = open_client_with_limits(
      Limits::for_client(),
      if extended {
        &[(SETTING_ENABLE_CONNECT_PROTOCOL, 1)]
      } else {
        &[]
      },
    );
    let req: &[(&[u8], &[u8])] = if extended {
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/ws"),
      ]
    } else {
      &[
        (b":method", b"CONNECT"),
        (b":authority", b"tunnel.example:443"),
      ]
    };
    let s1 = cli
      .send_request(&SliceHeaders(req), false)
      .expect("CONNECT request");
    let _ = drain_tx(&mut cli);

    let resp_block = hpack_block(&[(b":status", b"200"), (b"content-length", CL_64_BYTES)]);
    let mut meta_cl = Some(1);
    let mut got_complete = false;
    let mut tunnel_data = Vec::new();
    let mut ended = false;
    let mut wire = raw_headers(s1.get(), &resp_block, false, true);
    wire.extend_from_slice(&raw_data(s1.get(), b"tunnel-payload", true));
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
        got_complete = true;
        meta_cl = hc.meta().content_length();
      }
      InboundItem::Data(d) if d.stream_id() == s1 => {
        tunnel_data.extend_from_slice(d.payload());
        ended = d.end_stream();
      }
      _ => {}
    })
    .expect("2xx CONNECT response ignoring Content-Length must succeed");
    assert!(got_complete);
    assert_eq!(meta_cl, None);
    assert_eq!(tunnel_data, b"tunnel-payload");
    assert!(ended);
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());
  }
}

#[test]
fn outbound_server_responses_reject_signed_and_overflowing_content_length() {
  let bad_cl: &[&[u8]] = &[
    b"+10",
    b"-10",
    b"18446744073709551616",
    b"99999999999999999999999999",
  ];

  let mut srv = open_server();
  // Stream 1: HEAD request (HEAD 200 retains valid Content-Length).
  let head_req = hpack_block(&[
    (b":method", b"HEAD"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/item"),
  ]);
  feed_all(&mut srv, &raw_headers(1, &head_req, true, true), |_| {}).expect("HEAD");
  // Stream 3: GET request for 304 (304 retains valid Content-Length).
  feed_all(&mut srv, &raw_headers(3, &get_block(), true, true), |_| {}).expect("GET 3");
  // Stream 5: GET request for normal 200.
  feed_all(&mut srv, &raw_headers(5, &get_block(), true, true), |_| {}).expect("GET 5");
  let _ = drain_tx(&mut srv);

  for (stream, status, end_stream) in [
    (sid(1), b"200".as_slice(), true),
    (sid(3), b"304".as_slice(), true),
    (sid(5), b"200".as_slice(), false),
  ] {
    for &cl in bad_cl {
      let hdrs = SliceHeaders(&[(b":status", status), (b"content-length", cl)]);
      assert_eq!(
        srv.send_response(stream, &hdrs, end_stream),
        Err(Error::InvalidHeaders(ValidationError::InvalidContentLength))
      );
      assert!(drain_tx(&mut srv).is_empty());
    }
  }

  // Valid unsigned Content-Length on HEAD 200 and 304 is retained and accepted.
  assert_eq!(
    srv.send_response(
      sid(1),
      &[(":status", "200"), ("content-length", "1234")],
      true
    ),
    Ok(())
  );
  assert_eq!(
    srv.send_response(
      sid(3),
      &[(":status", "304"), ("content-length", "1234")],
      true
    ),
    Ok(())
  );
  assert_eq!(
    srv.send_response(sid(5), &[(":status", "200"), ("content-length", "0")], true),
    Ok(())
  );
}

#[test]
fn response_headers_end_stream_with_nonzero_content_length_rejected() {
  // 1. Inbound on Client: non-HEAD/non-204/non-304 with non-zero CL + END_STREAM -> PROTOCOL_ERROR.
  {
    let mut cli = open_client();
    for (label, status, cl) in [
      ("200_cl5_es", b"200".as_slice(), b"5".as_slice()),
      ("404_cl10_es", b"404", b"10"),
    ] {
      let block = hpack_block(&[(b":status", status), (b"content-length", cl)]);
      assert_client_rejects_response_block(&mut cli, &block, true, label);
    }

    // Content-Length: 0 with END_STREAM on 200 is accepted.
    let s_zero = cli.send_request(&get_headers(), true).expect("GET");
    let _ = drain_tx(&mut cli);
    let zero_block = hpack_block(&[(b":status", b"200"), (b"content-length", b"0")]);
    let mut got_zero = false;
    feed_all(
      &mut cli,
      &raw_headers(s_zero.get(), &zero_block, true, true),
      |item| {
        if let InboundItem::HeadersComplete(hc) = item
          && hc.stream_id() == s_zero
          && hc.end_stream()
          && hc.meta().content_length() == Some(0)
        {
          got_zero = true;
        }
      },
    )
    .expect("200 with Content-Length: 0 and END_STREAM must succeed");
    assert!(got_zero);
    assert!(rst_codes_for(&drain_tx(&mut cli), s_zero).is_empty());

    // Bodiless responses (HEAD 200, GET 204, GET 304) accept non-zero Content-Length + END_STREAM.
    let s_head = cli.send_request(&head_headers(), true).expect("HEAD");
    let s_204 = cli.send_request(&get_headers(), true).expect("GET 204");
    let s_304 = cli.send_request(&get_headers(), true).expect("GET 304");
    let _ = drain_tx(&mut cli);
    for (s, status) in [
      (s_head, b"200".as_slice()),
      (s_204, b"204"),
      (s_304, b"304"),
    ] {
      let block = hpack_block(&[(b":status", status), (b"content-length", b"5")]);
      let mut completed = false;
      feed_all(
        &mut cli,
        &raw_headers(s.get(), &block, true, true),
        |item| {
          if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s && hc.end_stream())
          {
            completed = true;
          }
        },
      )
      .expect("bodiless response with non-zero CL + END_STREAM must succeed");
      assert!(completed);
      assert!(rst_codes_for(&drain_tx(&mut cli), s).is_empty());
    }
  }

  // 2. Outbound Server::send_response rejects 200 + non-zero CL + END_STREAM, accepts CL 0.
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    let _ = drain_tx(&mut srv);
    assert!(matches!(
      srv.send_response(sid(1), &[(":status", "200"), ("content-length", "5")], true),
      Err(Error::InvalidState(_))
    ));
    assert!(drain_tx(&mut srv).is_empty());
    assert_eq!(
      srv.send_response(sid(1), &[(":status", "200"), ("content-length", "0")], true),
      Ok(())
    );
  }
}

#[test]
fn inbound_trailers_before_content_length_satisfied_rejected() {
  let tr_block = hpack_block(&[(b"x-digest", b"abc")]);

  // 1. Server receiving request trailers before declared Content-Length is met,
  //    both on Open streams and HalfClosedLocal streams, with END_STREAM true and false.
  {
    let mut srv = open_server();
    let mut next_sid = 1u32;
    for half_closed_local in [false, true] {
      for trailer_end_stream in [true, false] {
        let req = hpack_block(&[
          (b":method", b"POST"),
          (b":scheme", b"https"),
          (b":authority", b"a.example"),
          (b":path", b"/upload"),
          (b"content-length", b"10"),
        ]);
        let target = sid(next_sid);
        feed_all(&mut srv, &raw_headers(next_sid, &req, false, true), |_| {}).expect("POST");
        if half_closed_local {
          srv
            .send_response(target, &[(":status", "200")], true)
            .expect("early 200 END_STREAM");
          assert_eq!(
            srv.stream(target).expect("stream").state(),
            StreamState::HalfClosedLocal
          );
        } else {
          assert_eq!(
            srv.stream(target).expect("stream").state(),
            StreamState::Open
          );
        }
        let _ = drain_tx(&mut srv);
        feed_all(&mut srv, &raw_data(next_sid, b"1234", false), |_| {}).expect("4 bytes");

        let mut tr_complete = false;
        let mut rejected = None;
        feed_all(
          &mut srv,
          &raw_headers(next_sid, &tr_block, trailer_end_stream, true),
          |item| match item {
            InboundItem::HeadersComplete(hc) if hc.stream_id() == target => tr_complete = true,
            InboundItem::HeadersRejected(se) if se.stream_id() == target => {
              rejected = Some(se.error_code());
            }
            _ => {}
          },
        )
        .expect("short-body request trailers are stream-scoped");
        assert!(!tr_complete);
        assert_eq!(rejected, Some(H2Error::ProtocolError));
        assert_eq!(
          rst_codes_for(&drain_tx(&mut srv), target),
          vec![H2Error::ProtocolError]
        );
        let _ = drain_events(&mut srv);
        next_sid += 2;
      }
    }

    // Positive control: request trailers after exact Content-Length bytes succeed.
    let ok_req = hpack_block(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/ok"),
      (b"content-length", b"4"),
    ]);
    let ok_sid = sid(next_sid);
    feed_all(
      &mut srv,
      &raw_headers(next_sid, &ok_req, false, true),
      |_| {},
    )
    .expect("POST ok");
    feed_all(&mut srv, &raw_data(next_sid, b"1234", false), |_| {}).expect("exact 4 bytes");
    let mut got_trailers = false;
    feed_all(
      &mut srv,
      &raw_headers(next_sid, &tr_block, true, true),
      |item| {
        if matches!(
          item,
          InboundItem::HeadersComplete(hc) if hc.stream_id() == ok_sid && hc.is_trailers()
        ) {
          got_trailers = true;
        }
      },
    )
    .expect("exact-CL request trailers must succeed");
    assert!(got_trailers);
    assert!(rst_codes_for(&drain_tx(&mut srv), ok_sid).is_empty());
  }

  // 2. Client receiving response trailers before declared Content-Length is met,
  //    both on HalfClosedLocal (GET) and Open (POST) streams, with END_STREAM true and false.
  {
    let mut cli = open_client();
    for client_end_stream in [true, false] {
      for trailer_end_stream in [true, false] {
        let s = if client_end_stream {
          cli.send_request(&get_headers(), true).expect("GET")
        } else {
          cli.send_request(&post_headers(), false).expect("POST")
        };
        let _ = drain_tx(&mut cli);
        let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"10")]);
        feed_all(&mut cli, &raw_headers(s.get(), &resp, false, true), |_| {}).expect("200");
        feed_all(&mut cli, &raw_data(s.get(), b"1234", false), |_| {}).expect("4 bytes");

        let mut tr_complete = false;
        let mut rejected = None;
        feed_all(
          &mut cli,
          &raw_headers(s.get(), &tr_block, trailer_end_stream, true),
          |item| match item {
            InboundItem::HeadersComplete(hc) if hc.stream_id() == s => tr_complete = true,
            InboundItem::HeadersRejected(se) if se.stream_id() == s => {
              rejected = Some(se.error_code());
            }
            _ => {}
          },
        )
        .expect("short-body response trailers are stream-scoped");
        assert!(!tr_complete);
        assert_eq!(rejected, Some(H2Error::ProtocolError));
        assert_eq!(
          rst_codes_for(&drain_tx(&mut cli), s),
          vec![H2Error::ProtocolError]
        );
        let _ = drain_events(&mut cli);
      }
    }

    // Positive control: response trailers after exact Content-Length bytes succeed.
    let s_ok = cli.send_request(&get_headers(), true).expect("GET ok");
    let _ = drain_tx(&mut cli);
    let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"4")]);
    feed_all(
      &mut cli,
      &raw_headers(s_ok.get(), &resp, false, true),
      |_| {},
    )
    .expect("200");
    feed_all(&mut cli, &raw_data(s_ok.get(), b"1234", false), |_| {}).expect("exact 4 bytes");
    let mut got_trailers = false;
    feed_all(
      &mut cli,
      &raw_headers(s_ok.get(), &tr_block, true, true),
      |item| {
        if matches!(
          item,
          InboundItem::HeadersComplete(hc) if hc.stream_id() == s_ok && hc.is_trailers()
        ) {
          got_trailers = true;
        }
      },
    )
    .expect("exact-CL response trailers must succeed");
    assert!(got_trailers);
    assert!(rst_codes_for(&drain_tx(&mut cli), s_ok).is_empty());
  }
}

#[test]
fn content_length_mismatch_with_pending_outbound_end_stream_not_masked() {
  // 1. Server: pending outbound response HEADERS(END_STREAM) in tx queue when inbound DATA
  //    triggers Content-Length mismatch -> flushing tx still emits RST_STREAM(PROTOCOL_ERROR).
  {
    let mut srv = open_server();
    let req = hpack_block(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/race"),
      (b"content-length", b"10"),
    ]);
    feed_all(&mut srv, &raw_headers(1, &req, false, true), |_| {}).expect("POST");
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);

    // Queue outbound HEADERS(END_STREAM=true) and deliberately leave it pending in tx queue.
    srv
      .send_response(sid(1), &[(":status", "200")], true)
      .expect("queue 200 END_STREAM");

    // Inbound short DATA(END_STREAM=true) violates Content-Length (5 != 10).
    feed_all(&mut srv, &raw_data(1, b"short", true), |_| {})
      .expect("Content-Length mismatch is stream-scoped");

    let events = drain_events(&mut srv);
    assert!(events.contains(&Event::StreamError(StreamErrorEvent::new(
      sid(1),
      H2Error::ProtocolError,
    ))));

    let wire = drain_tx(&mut srv);
    let frames = parse_wire_frames(&wire);
    assert!(
      frames.iter().any(|(hdr, _)| {
        hdr.frame_type() == FrameType::Headers
          && hdr.stream_id() == sid(1)
          && hdr.flags().contains(Flags::END_STREAM)
      }),
      "pending outbound HEADERS(END_STREAM) should flush"
    );
    assert_eq!(
      rst_codes_for(&wire, sid(1)),
      vec![H2Error::ProtocolError],
      "flushing pending END_STREAM frame must not mask RST_STREAM(PROTOCOL_ERROR)"
    );
  }

  // 2. Client: pending outbound request trailers HEADERS(END_STREAM) when inbound response DATA
  //    triggers Content-Length mismatch -> flushing tx still emits RST_STREAM(PROTOCOL_ERROR).
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&post_headers(), false).expect("POST");
    let _ = drain_tx(&mut cli);
    let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"10")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &resp, false, true), |_| {}).expect("200");
    let _ = drain_tx(&mut cli);
    let _ = drain_events(&mut cli);

    // Queue outbound trailing HEADERS(END_STREAM=true) and leave it pending in tx queue.
    cli
      .send_trailers(s1, &[("x-tr", "done")])
      .expect("queue trailers END_STREAM");

    // Inbound short response DATA(END_STREAM=true) violates Content-Length (5 != 10).
    feed_all(&mut cli, &raw_data(s1.get(), b"short", true), |_| {})
      .expect("Content-Length mismatch is stream-scoped");

    let events = drain_events(&mut cli);
    assert!(events.contains(&Event::StreamError(StreamErrorEvent::new(
      s1,
      H2Error::ProtocolError,
    ))));

    let wire = drain_tx(&mut cli);
    let frames = parse_wire_frames(&wire);
    assert!(
      frames.iter().any(|(hdr, _)| {
        hdr.frame_type() == FrameType::Headers
          && hdr.stream_id() == s1
          && hdr.flags().contains(Flags::END_STREAM)
      }),
      "pending outbound trailing HEADERS(END_STREAM) should flush"
    );
    assert_eq!(
      rst_codes_for(&wire, s1),
      vec![H2Error::ProtocolError],
      "flushing pending END_STREAM frame must not mask RST_STREAM(PROTOCOL_ERROR)"
    );
  }
}

#[test]
fn head_response_nonzero_content_length_followed_by_empty_data_end_stream() {
  // 1. Wire test on Client: HEAD response with Content-Length: 4096 on HEADERS(END_STREAM=false)
  //    followed by zero-length DATA(END_STREAM) (unpadded and padded).
  {
    let mut cli = open_client();
    for padded in [false, true] {
      let s = cli.send_request(&head_headers(), true).expect("HEAD");
      let _ = drain_tx(&mut cli);

      let resp = hpack_block(&[(b":status", b"200"), (b"content-length", b"4096")]);
      let mut got_head = false;
      let mut got_cl = None;
      let mut got_empty_end = false;
      let mut wire = raw_headers(s.get(), &resp, false, true);
      if padded {
        wire.extend_from_slice(&raw_padded_data(s.get(), b"", 6, true));
      } else {
        wire.extend_from_slice(&raw_data(s.get(), b"", true));
      }
      feed_all(&mut cli, &wire, |item| match item {
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s && !hc.end_stream() => {
          got_head = true;
          got_cl = hc.meta().content_length();
        }
        InboundItem::Data(d) if d.stream_id() == s => {
          assert!(d.payload().is_empty());
          assert!(d.end_stream());
          got_empty_end = true;
        }
        _ => {}
      })
      .expect("HEAD response with empty DATA(END_STREAM) must succeed");
      assert!(got_head);
      assert_eq!(got_cl, Some(4096));
      assert!(got_empty_end);
      assert!(rst_codes_for(&drain_tx(&mut cli), s).is_empty());
      assert!(drain_events(&mut cli).is_empty());
      assert!(cli.stream(s).is_none());
    }
    assert_eq!(cli.active_local_streams(), 0);
  }

  // 2. Full Server -> Client pair using send_response(..., false) + start_data(..., 0, true).
  {
    let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());
    let s1 = cli.send_request(&head_headers(), true).expect("HEAD");
    feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server HEAD");

    srv
      .send_response(s1, &[(":status", "200"), ("content-length", "8192")], false)
      .expect("server HEAD response head");
    let mut wire = drain_tx(&mut srv);
    wire.extend_from_slice(&send_data_bytes(&mut srv, s1, b"", true));

    let mut got_head = false;
    let mut got_end = false;
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
        assert_eq!(hc.meta().content_length(), Some(8192));
        got_head = true;
      }
      InboundItem::Data(d) if d.stream_id() == s1 && d.payload().is_empty() && d.end_stream() => {
        got_end = true;
      }
      _ => {}
    })
    .expect("client decodes server HEAD + empty DATA(END_STREAM)");
    assert!(got_head && got_end);
    assert!(cli.stream(s1).is_none());
    assert!(srv.stream(s1).is_none());
  }
}

// =========================================================================
// RFC 9113 §8.1: Informational 1xx responses
// =========================================================================

#[test]
fn server_interleaves_100_and_103_with_incoming_request_data_before_200() {
  let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());

  // Client opens POST without END_STREAM and sends first request DATA chunk.
  let s1 = cli.send_request(&post_headers(), false).expect("POST");
  let mut c_wire = drain_tx(&mut cli);
  c_wire.extend_from_slice(&send_data_bytes(&mut cli, s1, b"chunk-1|", false));
  let mut srv_body = Vec::new();
  feed_all(&mut srv, &c_wire, |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == s1
    {
      srv_body.extend_from_slice(d.payload());
    }
  })
  .expect("server receives POST + chunk-1");
  assert_eq!(srv_body, b"chunk-1|");

  // Server emits 100 Continue after first DATA chunk.
  srv
    .send_response(s1, &[(":status", "100")], false)
    .expect("100 Continue");
  let mut statuses = Vec::new();
  feed_all(&mut cli, &drain_tx(&mut srv), |item| {
    if let InboundItem::HeadersComplete(hc) = item
      && hc.stream_id() == s1
    {
      statuses.push(hc.meta().status_code());
    }
  })
  .expect("client receives 100");
  assert_eq!(statuses, vec![Some(100)]);

  // Client sends second request DATA chunk.
  assert!(drain_tx(&mut cli).is_empty());
  let chunk2 = send_data_bytes(&mut cli, s1, b"chunk-2|", false);
  feed_all(&mut srv, &chunk2, |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == s1
    {
      srv_body.extend_from_slice(d.payload());
    }
  })
  .expect("server receives chunk-2");
  assert_eq!(srv_body, b"chunk-1|chunk-2|");

  // Server emits 103 Early Hints between chunk-2 and chunk-3.
  srv
    .send_response(
      s1,
      &[(":status", "103"), ("link", "</app.js>; rel=preload")],
      false,
    )
    .expect("103 Early Hints");
  feed_all(&mut cli, &drain_tx(&mut srv), |item| {
    if let InboundItem::HeadersComplete(hc) = item
      && hc.stream_id() == s1
    {
      statuses.push(hc.meta().status_code());
    }
  })
  .expect("client receives 103");
  assert_eq!(statuses, vec![Some(100), Some(103)]);

  // Client sends final request DATA chunk with END_STREAM.
  assert!(drain_tx(&mut cli).is_empty());
  let chunk3 = send_data_bytes(&mut cli, s1, b"chunk-3", true);
  let mut srv_req_done = false;
  feed_all(&mut srv, &chunk3, |item| {
    if let InboundItem::Data(d) = item
      && d.stream_id() == s1
    {
      srv_body.extend_from_slice(d.payload());
      srv_req_done = d.end_stream();
    }
  })
  .expect("server receives chunk-3");
  assert_eq!(srv_body, b"chunk-1|chunk-2|chunk-3");
  assert!(srv_req_done);

  // Server sends streaming 200 OK followed by two response DATA chunks.
  srv
    .send_response(
      s1,
      &[(":status", "200"), ("content-type", "text/plain")],
      false,
    )
    .expect("200 OK");
  let mut resp_wire = drain_tx(&mut srv);
  resp_wire.extend_from_slice(&send_data_bytes(&mut srv, s1, b"resp-a|", false));
  resp_wire.extend_from_slice(&send_data_bytes(&mut srv, s1, b"resp-b", true));

  let mut cli_body = Vec::new();
  let mut cli_done = false;
  feed_all(&mut cli, &resp_wire, |item| match item {
    InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
      statuses.push(hc.meta().status_code());
    }
    InboundItem::Data(d) if d.stream_id() == s1 => {
      cli_body.extend_from_slice(d.payload());
      cli_done = d.end_stream();
    }
    _ => {}
  })
  .expect("client receives streaming 200");

  assert_eq!(statuses, vec![Some(100), Some(103), Some(200)]);
  assert_eq!(cli_body, b"resp-a|resp-b");
  assert!(cli_done);
  assert!(cli.stream(s1).is_none());
  assert!(srv.stream(s1).is_none());
  assert!(drain_events(&mut cli).is_empty());
  assert!(drain_events(&mut srv).is_empty());
}

#[test]
fn processing_102_and_unknown_1xx_status_codes_before_final_response() {
  let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());
  let s1 = cli.send_request(&get_headers(), true).expect("GET");
  feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server GET");

  // 101 Switching Protocols remains forbidden in HTTP/2 (RFC 9113 §8.6).
  assert_eq!(
    srv.send_response(s1, &[(":status", "101")], false),
    Err(Error::InvalidHeaders(ValidationError::InvalidStatus))
  );

  // Send 102 Processing, unknown 104, and 199 before final 200 + DATA.
  for code in ["102", "104", "199"] {
    srv
      .send_response(s1, &[(":status", code), ("x-stage", code)], false)
      .unwrap_or_else(|e| panic!("send {code} failed: {e:?}"));
  }
  srv
    .send_response(s1, &[(":status", "200")], false)
    .expect("200");
  let mut wire = drain_tx(&mut srv);
  wire.extend_from_slice(&send_data_bytes(&mut srv, s1, b"done", true));

  let mut observed = Vec::new();
  let mut body = Vec::new();
  let mut ended = false;
  feed_all(&mut cli, &wire, |item| match item {
    InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
      observed.push((
        hc.meta().status_code(),
        hc.meta().is_interim(),
        hc.is_trailers(),
      ));
    }
    InboundItem::Data(d) if d.stream_id() == s1 => {
      body.extend_from_slice(d.payload());
      ended = d.end_stream();
    }
    _ => {}
  })
  .expect("client decodes 102/104/199 + 200");

  assert_eq!(
    observed,
    vec![
      (Some(102), true, false),
      (Some(104), true, false),
      (Some(199), true, false),
      (Some(200), false, false),
    ]
  );
  assert_eq!(body, b"done");
  assert!(ended);
  assert!(cli.stream(s1).is_none());
  assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());
}

#[test]
fn data_after_1xx_before_final_headers_rejected_with_protocol_error() {
  // 1. Inbound on Client: non-empty DATA after 100, zero-length DATA after 102, and 100 with
  //    END_STREAM all fail with stream PROTOCOL_ERROR while keeping the connection alive.
  {
    let mut cli = open_client();

    // Non-empty DATA after 100 Continue.
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);
    let mut wire1 = raw_headers(s1.get(), &hpack_block(&[(b":status", b"100")]), false, true);
    wire1.extend_from_slice(&raw_data(s1.get(), b"premature", false));
    let mut s1_data = false;
    feed_all(&mut cli, &wire1, |item| {
      if matches!(item, InboundItem::Data(d) if d.stream_id() == s1) {
        s1_data = true;
      }
    })
    .expect("DATA after 100 is stream-scoped");
    assert!(!s1_data);
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
    assert!(
      drain_events(&mut cli).contains(&Event::StreamError(StreamErrorEvent::new(
        s1,
        H2Error::ProtocolError,
      )))
    );

    // Zero-length DATA(END_STREAM) after 102 Processing.
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut wire3 = raw_headers(s3.get(), &hpack_block(&[(b":status", b"102")]), false, true);
    wire3.extend_from_slice(&raw_data(s3.get(), b"", true));
    let mut s3_data = false;
    feed_all(&mut cli, &wire3, |item| {
      if matches!(item, InboundItem::Data(d) if d.stream_id() == s3) {
        s3_data = true;
      }
    })
    .expect("empty DATA after 102 is stream-scoped");
    assert!(!s3_data);
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s3),
      vec![H2Error::ProtocolError]
    );
    let _ = drain_events(&mut cli);

    // 100 Continue with END_STREAM directly on HEADERS.
    let s5 = cli.send_request(&get_headers(), true).expect("s5");
    let _ = drain_tx(&mut cli);
    let mut s5_rejected = None;
    feed_all(
      &mut cli,
      &raw_headers(s5.get(), &hpack_block(&[(b":status", b"100")]), true, true),
      |item| {
        if let InboundItem::HeadersRejected(se) = item
          && se.stream_id() == s5
        {
          s5_rejected = Some(se.error_code());
        }
      },
    )
    .expect("100 with END_STREAM is stream-scoped");
    assert_eq!(s5_rejected, Some(H2Error::ProtocolError));
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s5),
      vec![H2Error::ProtocolError]
    );

    // Connection remains healthy for subsequent 100 + 200 exchange.
    let s7 = cli.send_request(&get_headers(), true).expect("s7");
    let _ = drain_tx(&mut cli);
    let mut wire7 = raw_headers(s7.get(), &hpack_block(&[(b":status", b"100")]), false, true);
    wire7.extend_from_slice(&raw_headers(s7.get(), &status_200_block(), true, true));
    let mut got_200 = false;
    feed_all(&mut cli, &wire7, |item| {
      if matches!(
        item,
        InboundItem::HeadersComplete(hc)
          if hc.stream_id() == s7 && hc.meta().status_code() == Some(200)
      ) {
        got_200 = true;
      }
    })
    .expect("valid 100 + 200 after stream resets");
    assert!(got_200);
  }

  // 2. Outbound Server::start_data after 100 (before final HEADERS) is rejected locally.
  {
    let mut srv = open_server();
    feed_all(&mut srv, &raw_headers(1, &get_block(), true, true), |_| {}).expect("GET");
    srv
      .send_response(sid(1), &[(":status", "100")], false)
      .expect("100");
    let _ = drain_tx(&mut srv);
    assert!(matches!(
      srv.start_data(sid(1), 4, false),
      Err(Error::InvalidState(_))
    ));
  }
}

// =========================================================================
// RFC 9113 §6.1 / §6.2: Padded HEADERS and padded DATA exchanges
// =========================================================================

#[test]
fn padded_headers_and_padded_data_complete_exchanges_without_reset() {
  // 1. Server inbound: padded HEADERS + padded DATA, and padded+priority HEADERS(END_STREAM).
  {
    let mut srv = open_server();
    let req_block = hpack_block(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/padded"),
      (b"content-length", b"11"),
      (b"x-custom", b"padded-req"),
    ]);
    let mut wire = raw_padded_headers(1, &req_block, 7, false, true);
    wire.extend_from_slice(&raw_padded_data(1, b"hello world", 13, true));

    let mut saw_custom = false;
    let mut head_done = false;
    let mut body = Vec::new();
    let mut data_end = false;
    feed_all(&mut srv, &wire, |item| match item {
      InboundItem::HeaderField(hf)
        if hf.stream_id() == sid(1)
          && hf.field().name() == b"x-custom"
          && hf.field().value() == b"padded-req" =>
      {
        saw_custom = true;
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) => {
        assert_eq!(hc.meta().content_length(), Some(11));
        head_done = true;
      }
      InboundItem::Data(d) if d.stream_id() == sid(1) => {
        body.extend_from_slice(d.payload());
        data_end = d.end_stream();
      }
      _ => {}
    })
    .expect("padded request exchange must succeed");
    assert!(saw_custom && head_done && data_end);
    assert_eq!(body, b"hello world");
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());
    assert!(drain_events(&mut srv).is_empty());
    srv
      .send_response(sid(1), &[(":status", "200")], true)
      .expect("server 200");
    let _ = drain_tx(&mut srv);
    assert!(srv.stream(sid(1)).is_none());

    // Padded + PRIORITY flags together on HEADERS(END_STREAM=true).
    let wire3 = raw_padded_priority_headers(
      3,
      Flags::END_STREAM | Flags::END_HEADERS,
      0,
      15,
      &get_block(),
      5,
    );
    let mut s3_done = false;
    feed_all(&mut srv, &wire3, |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3) && hc.end_stream())
      {
        s3_done = true;
      }
    })
    .expect("padded + priority HEADERS must succeed");
    assert!(s3_done);
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(3)).is_empty());
  }

  // 2. Client inbound: padded response HEADERS + padded DATA, and padded HEADERS(END_STREAM).
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);

    let resp_block = hpack_block(&[
      (b":status", b"200"),
      (b"content-length", b"8"),
      (b"x-resp", b"padded-ok"),
    ]);
    let mut wire = raw_padded_headers(s1.get(), &resp_block, 9, false, true);
    wire.extend_from_slice(&raw_padded_data(s1.get(), b"response", 15, true));

    let mut saw_resp_hdr = false;
    let mut head_done = false;
    let mut body = Vec::new();
    let mut data_end = false;
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeaderField(hf)
        if hf.stream_id() == s1
          && hf.field().name() == b"x-resp"
          && hf.field().value() == b"padded-ok" =>
      {
        saw_resp_hdr = true;
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
        assert_eq!(hc.meta().status_code(), Some(200));
        head_done = true;
      }
      InboundItem::Data(d) if d.stream_id() == s1 => {
        body.extend_from_slice(d.payload());
        data_end = d.end_stream();
      }
      _ => {}
    })
    .expect("padded response exchange must succeed");
    assert!(saw_resp_hdr && head_done && data_end);
    assert_eq!(body, b"response");
    assert!(cli.stream(s1).is_none());
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());

    // Padded HEADERS with END_STREAM=true directly.
    let mut s3_done = false;
    feed_all(
      &mut cli,
      &raw_padded_headers(s3.get(), &status_200_block(), 11, true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s3 && hc.end_stream())
        {
          s3_done = true;
        }
      },
    )
    .expect("padded HEADERS(END_STREAM) must succeed");
    assert!(s3_done);
    assert!(cli.stream(s3).is_none());
    assert!(rst_codes_for(&drain_tx(&mut cli), s3).is_empty());
    assert!(drain_events(&mut cli).is_empty());
  }
}

// =========================================================================
// RFC 9113 §§5.1, 8.1, 8.2.2, 8.5: Trailers & CONNECT / state rules
// =========================================================================

#[test]
fn send_trailers_rejects_connection_specific_and_te_without_corrupting_state() {
  let forbidden: &[(&[u8], &[u8], ValidationError)] = &[
    (
      b"connection",
      b"close",
      ValidationError::ConnectionSpecificHeader,
    ),
    (
      b"keep-alive",
      b"timeout=5",
      ValidationError::ConnectionSpecificHeader,
    ),
    (
      b"proxy-connection",
      b"keep-alive",
      ValidationError::ConnectionSpecificHeader,
    ),
    (
      b"transfer-encoding",
      b"chunked",
      ValidationError::ConnectionSpecificHeader,
    ),
    (
      b"upgrade",
      b"h2c",
      ValidationError::ConnectionSpecificHeader,
    ),
    (b"te", b"gzip", ValidationError::InvalidTeHeader),
    (b"te", b"trailers", ValidationError::InvalidTeHeader),
  ];

  // 1. Server::send_trailers rollback + HPACK synchronization check.
  {
    let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server s1");
    srv
      .send_response(s1, &[(":status", "200")], false)
      .expect("200");
    feed_all(&mut cli, &drain_tx(&mut srv), |_| {}).expect("client 200");

    // Each invalid trailer block begins with a valid custom field so the encoder begins
    // encoding before rejecting and rolling back its HPACK state.
    for &(bad_name, bad_val, expected_err) in forbidden {
      let tr = SliceHeaders(&[(b"x-pre", b"before-bad"), (bad_name, bad_val)]);
      assert_eq!(
        srv.send_trailers(s1, &tr),
        Err(Error::InvalidHeaders(expected_err))
      );
      assert!(drain_tx(&mut srv).is_empty());
      assert_eq!(
        srv.stream(s1).expect("stream still active").state(),
        StreamState::HalfClosedRemote
      );
    }

    // Subsequent valid trailers succeed and decode cleanly on the peer.
    let valid_tr = SliceHeaders(&[(b"x-pre", b"before-bad"), (b"x-checksum", b"sha256-ok")]);
    srv
      .send_trailers(s1, &valid_tr)
      .expect("valid trailers after rollback");
    let mut got_tr = Vec::new();
    let mut tr_complete = false;
    feed_all(&mut cli, &drain_tx(&mut srv), |item| match item {
      InboundItem::HeaderField(hf) if hf.stream_id() == s1 => {
        got_tr.push((hf.field().name().to_vec(), hf.field().value().to_vec()));
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 && hc.is_trailers() => {
        tr_complete = true;
      }
      _ => {}
    })
    .expect("client decodes valid trailers");
    assert!(tr_complete);
    assert_eq!(
      got_tr,
      vec![
        (b"x-pre".to_vec(), b"before-bad".to_vec()),
        (b"x-checksum".to_vec(), b"sha256-ok".to_vec()),
      ]
    );

    // Follow-up stream repeating the same custom header confirms HPACK table stayed synced.
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server s3");
    srv
      .send_response(s3, &[(":status", "200"), ("x-pre", "before-bad")], true)
      .expect("s3 response");
    let mut s3_val = None;
    feed_all(&mut cli, &drain_tx(&mut srv), |item| {
      if let InboundItem::HeaderField(hf) = item
        && hf.stream_id() == s3
        && hf.field().name() == b"x-pre"
      {
        s3_val = Some(hf.field().value().to_vec());
      }
    })
    .expect("client decodes s3 with synced HPACK");
    assert_eq!(s3_val.as_deref(), Some(b"before-bad".as_slice()));
  }

  // 2. Client::send_trailers rollback + HPACK synchronization check.
  {
    let (mut cli, mut srv) = open_pair(Limits::for_client(), Limits::for_server());
    let s1 = cli.send_request(&post_headers(), false).expect("POST");
    feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server POST");

    for &(bad_name, bad_val, expected_err) in forbidden {
      let tr = SliceHeaders(&[(b"x-client-pre", b"val-1"), (bad_name, bad_val)]);
      assert_eq!(
        cli.send_trailers(s1, &tr),
        Err(Error::InvalidHeaders(expected_err))
      );
      assert!(drain_tx(&mut cli).is_empty());
      assert_eq!(
        cli.stream(s1).expect("stream still open").state(),
        StreamState::Open
      );
    }

    cli
      .send_trailers(s1, &[("x-client-pre", "val-1"), ("x-sig", "good")])
      .expect("valid client trailers");
    let mut got_tr = Vec::new();
    let mut tr_complete = false;
    feed_all(&mut srv, &drain_tx(&mut cli), |item| match item {
      InboundItem::HeaderField(hf) if hf.stream_id() == s1 => {
        got_tr.push((hf.field().name().to_vec(), hf.field().value().to_vec()));
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 && hc.is_trailers() => {
        tr_complete = true;
      }
      _ => {}
    })
    .expect("server decodes valid client trailers");
    assert!(tr_complete);
    assert_eq!(
      got_tr,
      vec![
        (b"x-client-pre".to_vec(), b"val-1".to_vec()),
        (b"x-sig".to_vec(), b"good".to_vec()),
      ]
    );
  }
}

#[test]
fn connect_tunnel_forbids_trailers_while_non_2xx_connect_and_inbound_host_in_trailers_allowed() {
  // 1. Established 2xx CONNECT forbids trailers in both directions (plain and Extended).
  for extended in [false, true] {
    let (mut cli, mut srv) = open_pair(
      Limits::for_client(),
      Limits::for_server().with_enable_connect_protocol(extended),
    );
    let req: &[(&[u8], &[u8])] = if extended {
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/ws"),
      ]
    } else {
      &[
        (b":method", b"CONNECT"),
        (b":authority", b"tunnel.example:443"),
      ]
    };
    let s1 = cli
      .send_request(&SliceHeaders(req), false)
      .expect("CONNECT");
    feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server CONNECT");
    srv
      .send_response(s1, &[(":status", "200")], false)
      .expect("200");
    feed_all(&mut cli, &drain_tx(&mut srv), |_| {}).expect("client 200");

    assert!(matches!(
      cli.send_trailers(s1, &[("x-tr", "1")]),
      Err(Error::InvalidState(_))
    ));
    assert!(matches!(
      srv.send_trailers(s1, &[("x-tr", "1")]),
      Err(Error::InvalidState(_))
    ));

    let tr = hpack_block(&[(b"x-tr", b"1")]);
    feed_all(&mut cli, &raw_headers(s1.get(), &tr, true, true), |_| {}).expect("client rst");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError]
    );
    feed_all(&mut srv, &raw_headers(s1.get(), &tr, true, true), |_| {}).expect("server rst");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), s1),
      vec![H2Error::ProtocolError]
    );
  }

  // 2. Non-2xx CONNECT responses (404 plain, 403 Extended) permit trailers (with or without DATA).
  for (extended, status) in [(false, "404"), (true, "403")] {
    let (mut cli, mut srv) = open_pair(
      Limits::for_client(),
      Limits::for_server().with_enable_connect_protocol(extended),
    );
    let req: &[(&[u8], &[u8])] = if extended {
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/ws"),
      ]
    } else {
      &[
        (b":method", b"CONNECT"),
        (b":authority", b"tunnel.example:443"),
      ]
    };
    let s1 = cli
      .send_request(&SliceHeaders(req), false)
      .expect("CONNECT");
    feed_all(&mut srv, &drain_tx(&mut cli), |_| {}).expect("server CONNECT");

    srv
      .send_response(s1, &[(":status", status)], false)
      .expect("non-2xx response");
    let mut s_wire = drain_tx(&mut srv);
    s_wire.extend_from_slice(&send_data_bytes(&mut srv, s1, b"denied", false));
    srv
      .send_trailers(s1, &[("x-reason", "policy-denied")])
      .expect("trailers on non-2xx CONNECT response must be permitted");
    s_wire.extend_from_slice(&drain_tx(&mut srv));

    let mut got_status = None;
    let mut got_body = Vec::new();
    let mut got_trailers = Vec::new();
    let mut trailers_complete = false;
    feed_all(&mut cli, &s_wire, |item| match item {
      InboundItem::HeaderField(hf) if hf.stream_id() == s1 && got_status.is_some() => {
        got_trailers.push((hf.field().name().to_vec(), hf.field().value().to_vec()));
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
        if hc.is_trailers() {
          trailers_complete = hc.end_stream();
        } else {
          got_status = hc.meta().status_code();
        }
      }
      InboundItem::Data(d) if d.stream_id() == s1 => {
        got_body.extend_from_slice(d.payload());
      }
      _ => {}
    })
    .expect("client decodes non-2xx CONNECT response + trailers");
    assert_eq!(got_status, Some(status.parse::<u16>().expect("u16")));
    assert_eq!(got_body, b"denied");
    assert!(trailers_complete);
    assert_eq!(
      got_trailers,
      vec![(b"x-reason".to_vec(), b"policy-denied".to_vec())]
    );
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());

    // Client cleanly closes its request half via empty DATA(END_STREAM).
    let close_wire = send_data_bytes(&mut cli, s1, b"", true);
    feed_all(&mut srv, &close_wire, |_| {}).expect("server closes stream");
    assert!(cli.stream(s1).is_none());
    assert!(srv.stream(s1).is_none());
  }

  // 3. Inbound host header in trailers is tolerated (on non-2xx CONNECT response and on Server
  //    request trailers), while outbound send_trailers rejects host.
  {
    let mut cli = open_client();
    let connect_req = SliceHeaders(&[
      (b":method", b"CONNECT"),
      (b":authority", b"tunnel.example:443"),
    ]);
    let s1 = cli.send_request(&connect_req, false).expect("CONNECT");
    let _ = drain_tx(&mut cli);
    let mut wire = raw_headers(s1.get(), &hpack_block(&[(b":status", b"404")]), false, true);
    let tr_with_host = hpack_block(&[(b"host", b"trailer.example"), (b"x-err", b"denied")]);
    wire.extend_from_slice(&raw_headers(s1.get(), &tr_with_host, true, true));
    let mut saw_host = false;
    let mut tr_ok = false;
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeaderField(hf)
        if hf.stream_id() == s1
          && hf.field().name() == b"host"
          && hf.field().value() == b"trailer.example" =>
      {
        saw_host = true;
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 && hc.is_trailers() => {
        tr_ok = true;
      }
      _ => {}
    })
    .expect("inbound host in non-2xx CONNECT trailers must be tolerated");
    assert!(saw_host && tr_ok);
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());

    let mut srv = open_server();
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    let _ = drain_tx(&mut srv);
    let mut srv_tr_ok = false;
    feed_all(
      &mut srv,
      &raw_headers(1, &tr_with_host, true, true),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) && hc.is_trailers())
        {
          srv_tr_ok = true;
        }
      },
    )
    .expect("inbound host in request trailers must be tolerated");
    assert!(srv_tr_ok);
    assert!(rst_codes_for(&drain_tx(&mut srv), sid(1)).is_empty());

    // Outbound trailers still reject host.
    srv
      .send_response(sid(1), &[(":status", "200")], false)
      .expect("200");
    assert_eq!(
      srv.send_trailers(sid(1), &[("host", "trailer.example")]),
      Err(Error::InvalidHeaders(ValidationError::InvalidHost))
    );
  }
}

#[test]
fn additional_inbound_headers_after_peer_end_stream_rejected_with_stream_closed() {
  // 1. HalfClosedRemote on Server: extra HEADERS (END_STREAM=false and END_STREAM=true) after
  //    request trailers -> stream STREAM_CLOSED, HPACK stays in sync.
  for extra_end_stream in [false, true] {
    let mut srv = open_server();
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    feed_all(&mut srv, &raw_data(1, b"hi", false), |_| {}).expect("DATA");
    feed_all(
      &mut srv,
      &raw_headers(1, &hpack_block(&[(b"x-tr", b"1")]), true, true),
      |_| {},
    )
    .expect("trailers");
    assert_eq!(
      srv.stream(sid(1)).expect("s1").state(),
      StreamState::HalfClosedRemote
    );
    let _ = drain_tx(&mut srv);
    let _ = drain_events(&mut srv);

    let mut extra_block = Vec::new();
    hpack_literal(&mut extra_block, b"x-sync", b"ok", true);
    feed_all(
      &mut srv,
      &raw_headers(1, &extra_block, extra_end_stream, true),
      |_| {},
    )
    .expect("extra HEADERS on HalfClosedRemote is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut srv), sid(1)),
      vec![H2Error::StreamClosed]
    );
    assert!(
      drain_events(&mut srv).contains(&Event::StreamError(StreamErrorEvent::new(
        sid(1),
        H2Error::StreamClosed,
      )))
    );

    // Connection stays alive and dynamic index 62 ("x-sync: ok") decodes on stream 3.
    let mut next_block = get_block();
    next_block.push(0x80 | 62);
    let mut saw_sync = false;
    feed_all(&mut srv, &raw_headers(3, &next_block, true, true), |item| {
      if let InboundItem::HeaderField(hf) = item
        && hf.stream_id() == sid(3)
        && hf.field().name() == b"x-sync"
        && hf.field().value() == b"ok"
      {
        saw_sync = true;
      }
    })
    .expect("stream 3 succeeds with synced HPACK");
    assert!(saw_sync);
  }

  // 2. HalfClosedRemote on Client: extra HEADERS (END_STREAM=false and END_STREAM=true) after
  //    response trailers -> stream STREAM_CLOSED, connection stays alive.
  for extra_end_stream in [false, true] {
    let mut cli = open_client();
    let s1 = cli.send_request(&post_headers(), false).expect("POST");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    feed_all(&mut cli, &raw_data(s1.get(), b"ok", false), |_| {}).expect("DATA");
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &hpack_block(&[(b"x-tr", b"1")]), true, true),
      |_| {},
    )
    .expect("trailers");
    assert_eq!(
      cli.stream(s1).expect("s1").state(),
      StreamState::HalfClosedRemote
    );
    let _ = drain_tx(&mut cli);
    let _ = drain_events(&mut cli);

    let mut extra_block = Vec::new();
    hpack_literal(&mut extra_block, b"x-sync", b"ok", true);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &extra_block, extra_end_stream, true),
      |_| {},
    )
    .expect("extra HEADERS on client HalfClosedRemote is stream-scoped");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::StreamClosed]
    );
    assert!(
      drain_events(&mut cli).contains(&Event::StreamError(StreamErrorEvent::new(
        s1,
        H2Error::StreamClosed,
      )))
    );

    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut ok_resp = status_200_block();
    ok_resp.push(0x80 | 62);
    let mut saw_sync = false;
    feed_all(
      &mut cli,
      &raw_headers(s3.get(), &ok_resp, true, true),
      |item| {
        if let InboundItem::HeaderField(hf) = item
          && hf.stream_id() == s3
          && hf.field().name() == b"x-sync"
          && hf.field().value() == b"ok"
        {
          saw_sync = true;
        }
      },
    )
    .expect("client stream 3 succeeds with synced HPACK");
    assert!(saw_sync);
  }

  // 3. Closed streams (both ends finished, after trailers): extra HEADERS with END_STREAM=false
  //    or END_STREAM=true triggers connection STREAM_CLOSED on both Server and Client.
  for extra_end_stream in [false, true] {
    let mut srv = open_server();
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    feed_all(
      &mut srv,
      &raw_headers(1, &hpack_block(&[(b"x-tr", b"1")]), true, true),
      |_| {},
    )
    .expect("req trailers");
    srv
      .send_response(sid(1), &[(":status", "200")], true)
      .expect("200 ES");
    let _ = drain_tx(&mut srv);
    assert!(srv.stream(sid(1)).is_none());

    let err = feed_all(
      &mut srv,
      &raw_headers(
        1,
        &hpack_block(&[(b"x-late", b"1")]),
        extra_end_stream,
        true,
      ),
      |_| {},
    )
    .expect_err("server closed stream HEADERS must fail connection");
    assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
    assert!(has_goaway(&drain_tx(&mut srv), H2Error::StreamClosed));

    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("GET");
    let _ = drain_tx(&mut cli);
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("200");
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &hpack_block(&[(b"x-tr", b"1")]), true, true),
      |_| {},
    )
    .expect("resp trailers");
    assert!(cli.stream(s1).is_none());

    let err = feed_all(
      &mut cli,
      &raw_headers(
        s1.get(),
        &hpack_block(&[(b"x-late", b"1")]),
        extra_end_stream,
        true,
      ),
      |_| {},
    )
    .expect_err("client closed stream HEADERS must fail connection");
    assert_eq!(err, Error::Protocol(H2Error::StreamClosed));
    assert!(has_goaway(&drain_tx(&mut cli), H2Error::StreamClosed));
  }
}

#[test]
fn outbound_headers_or_trailers_after_outbound_trailers_rejected() {
  // 1. Client: second send_trailers on HalfClosedLocal returns InvalidState, and after close
  //    returns Closed.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&post_headers(), false).expect("POST");
    let _ = drain_tx(&mut cli);
    cli
      .send_trailers(s1, &[("x-t1", "1")])
      .expect("first trailers");
    let _ = drain_tx(&mut cli);
    assert_eq!(
      cli.stream(s1).expect("s1").state(),
      StreamState::HalfClosedLocal
    );

    assert!(matches!(
      cli.send_trailers(s1, &[("x-t2", "2")]),
      Err(Error::InvalidState(_))
    ));
    assert!(drain_tx(&mut cli).is_empty());

    // Stream still completes cleanly when the server responds.
    feed_all(
      &mut cli,
      &raw_headers(s1.get(), &status_200_block(), true, true),
      |_| {},
    )
    .expect("200 ES");
    assert!(cli.stream(s1).is_none());
    assert_eq!(cli.send_trailers(s1, &[("x-t3", "3")]), Err(Error::Closed));
  }

  // 2. Server: additional send_trailers, send_response, or send_whole_response after outbound
  //    trailers on HalfClosedLocal return InvalidState, and after close return Closed.
  {
    let mut srv = open_server();
    feed_all(
      &mut srv,
      &raw_headers(1, &post_block(), false, true),
      |_| {},
    )
    .expect("POST");
    srv
      .send_response(sid(1), &[(":status", "200")], false)
      .expect("200");
    srv
      .send_trailers(sid(1), &[("x-t1", "1")])
      .expect("first server trailers");
    let _ = drain_tx(&mut srv);
    assert_eq!(
      srv.stream(sid(1)).expect("s1").state(),
      StreamState::HalfClosedLocal
    );

    assert!(matches!(
      srv.send_trailers(sid(1), &[("x-t2", "2")]),
      Err(Error::InvalidState(_))
    ));
    assert!(matches!(
      srv.send_response(sid(1), &[(":status", "200")], true),
      Err(Error::InvalidState(_))
    ));
    let head = [(":status", "200")];
    assert!(matches!(
      srv.send_whole_response(sid(1), &head, max_head_len(10, 1), 0, |_| true),
      Err(Error::InvalidState(_))
    ));
    assert!(drain_tx(&mut srv).is_empty());

    // Stream still receives peer's final DATA(END_STREAM) and closes cleanly.
    feed_all(&mut srv, &raw_data(1, b"end", true), |_| {}).expect("peer END_STREAM");
    assert!(srv.stream(sid(1)).is_none());
    assert_eq!(
      srv.send_trailers(sid(1), &[("x-t3", "3")]),
      Err(Error::Closed)
    );
    assert_eq!(
      srv.send_response(sid(1), &[(":status", "200")], true),
      Err(Error::Closed)
    );
  }
}

// =========================================================================
// RFC 9113 §§4.3, 6.10, 8.1-8.3: CONTINUATION fragmentation
// =========================================================================

#[test]
fn malformed_request_headers_and_response_trailers_split_across_continuation() {
  // 1. Malformed request headers split across HEADERS + CONTINUATION on Server:
  //    pseudo-header in continuation, uppercase name, and NUL byte in value (including splitting
  //    in the middle of the malformed field itself).
  let bad_req_tails: &[(&str, (&[u8], &[u8]))] = &[
    ("late_pseudo", (b":status", b"200")),
    ("uppercase_name", (b"X-Upper-Cont", b"1")),
    ("nul_in_value", (b"x-nul", b"a\x00b")),
  ];

  for &(label, (bad_name, bad_val)) in bad_req_tails {
    for split_mid_field in [false, true] {
      let mut srv = open_server();
      let mut full = get_block();
      hpack_literal(&mut full, b"x-before", b"ok", false);
      let bad_start = full.len();
      hpack_literal(&mut full, bad_name, bad_val, false);
      let bad_end = full.len();
      // Indexed entry after the malformed field proves HPACK decodes the whole block and
      // stays synchronized despite rejecting the stream.
      hpack_literal(&mut full, b"x-sync", b"ok", true);

      let split_at = if split_mid_field {
        bad_start + (bad_end - bad_start) / 2
      } else {
        bad_start
      };
      let wire = raw_fragmented_headers(1, &full, &[split_at], true);

      let mut completed = false;
      let mut rejected = None;
      feed_all(&mut srv, &wire, |item| match item {
        InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1) => completed = true,
        InboundItem::HeadersRejected(se) if se.stream_id() == sid(1) => {
          rejected = Some(se.error_code());
        }
        _ => {}
      })
      .unwrap_or_else(|e| panic!("fragmented request case {label} must be stream error: {e:?}"));

      assert!(!completed, "case {label} must not serve stream");
      assert_eq!(rejected, Some(H2Error::ProtocolError), "case {label}");
      assert_eq!(
        rst_codes_for(&drain_tx(&mut srv), sid(1)),
        vec![H2Error::ProtocolError],
        "case {label}"
      );

      // Follow-up request references dynamic index 62 ("x-sync: ok").
      let mut ok_req = get_block();
      ok_req.push(0x80 | 62);
      let mut saw_sync = false;
      let mut ok_done = false;
      feed_all(
        &mut srv,
        &raw_headers(3, &ok_req, true, true),
        |item| match item {
          InboundItem::HeaderField(hf)
            if hf.stream_id() == sid(3)
              && hf.field().name() == b"x-sync"
              && hf.field().value() == b"ok" =>
          {
            saw_sync = true;
          }
          InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3) => ok_done = true,
          _ => {}
        },
      )
      .expect("subsequent request must decode with synced HPACK");
      assert!(saw_sync && ok_done, "HPACK sync after {label}");
    }
  }

  // 2. Malformed response trailers split across HEADERS + CONTINUATION on Client.
  let bad_tr_tails: &[(&str, (&[u8], &[u8]))] = &[
    ("trailer_pseudo", (b":status", b"200")),
    ("trailer_uppercase", (b"X-Trailer-Bad", b"1")),
    ("trailer_nul", (b"x-tr", b"bad\x00val")),
  ];

  for &(label, (bad_name, bad_val)) in bad_tr_tails {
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

    let mut full = Vec::new();
    hpack_literal(&mut full, b"x-ok-tr", b"1", false);
    let split_at = full.len();
    hpack_literal(&mut full, bad_name, bad_val, false);
    hpack_literal(&mut full, b"x-sync", b"ok", true);

    let wire = raw_fragmented_headers(s1.get(), &full, &[split_at], true);
    let mut tr_completed = false;
    let mut rejected = None;
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => tr_completed = true,
      InboundItem::HeadersRejected(se) if se.stream_id() == s1 => {
        rejected = Some(se.error_code());
      }
      _ => {}
    })
    .unwrap_or_else(|e| panic!("fragmented trailer case {label} must be stream error: {e:?}"));
    assert!(!tr_completed, "case {label} must not commit trailers");
    assert_eq!(rejected, Some(H2Error::ProtocolError), "case {label}");
    assert_eq!(
      rst_codes_for(&drain_tx(&mut cli), s1),
      vec![H2Error::ProtocolError],
      "case {label}"
    );

    // Follow-up response references dynamic index 62 ("x-sync: ok").
    let s3 = cli.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut cli);
    let mut ok_resp = status_200_block();
    ok_resp.push(0x80 | 62);
    let mut saw_sync = false;
    let mut ok_done = false;
    feed_all(
      &mut cli,
      &raw_headers(s3.get(), &ok_resp, true, true),
      |item| match item {
        InboundItem::HeaderField(hf)
          if hf.stream_id() == s3
            && hf.field().name() == b"x-sync"
            && hf.field().value() == b"ok" =>
        {
          saw_sync = true;
        }
        InboundItem::HeadersComplete(hc) if hc.stream_id() == s3 => ok_done = true,
        _ => {}
      },
    )
    .expect("subsequent response must decode with synced HPACK");
    assert!(saw_sync && ok_done, "HPACK sync after {label}");
  }
}

#[test]
fn client_decodes_fragmented_100_200_and_trailers_across_continuation() {
  // 1. Fragmented 100 Continue + fragmented 200 OK + DATA + fragmented trailers.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);

    let b100 = hpack_block(&[(b":status", b"100"), (b"x-interim", b"ready")]);
    let b200 = hpack_block(&[
      (b":status", b"200"),
      (b"content-type", b"text/plain"),
      (b"x-server", b"fulmar"),
    ]);
    let btr = hpack_block(&[(b"x-digest", b"sha256=abc"), (b"x-final", b"yes")]);

    let mut wire = Vec::new();
    wire.extend_from_slice(&raw_fragmented_headers(
      s1.get(),
      &b100,
      &[b100.len() / 2],
      false,
    ));
    wire.extend_from_slice(&raw_fragmented_headers(
      s1.get(),
      &b200,
      &[b200.len() / 3, (b200.len() * 2) / 3],
      false,
    ));
    wire.extend_from_slice(&raw_data(s1.get(), b"streamed-body", false));
    wire.extend_from_slice(&raw_fragmented_headers(
      s1.get(),
      &btr,
      &[btr.len() / 2],
      true,
    ));

    let mut current_fields = Vec::new();
    let mut sections = Vec::new();
    let mut body = Vec::new();
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeaderField(hf) if hf.stream_id() == s1 => {
        current_fields.push((hf.field().name().to_vec(), hf.field().value().to_vec()));
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
        sections.push((
          hc.meta().status_code(),
          hc.is_trailers(),
          hc.end_stream(),
          core::mem::take(&mut current_fields),
        ));
      }
      InboundItem::Data(d) if d.stream_id() == s1 => {
        body.extend_from_slice(d.payload());
      }
      _ => {}
    })
    .expect("fragmented 100 + 200 + DATA + trailers must succeed");

    assert_eq!(body, b"streamed-body");
    assert_eq!(sections.len(), 3);
    assert_eq!(
      sections[0],
      (
        Some(100),
        false,
        false,
        vec![
          (b":status".to_vec(), b"100".to_vec()),
          (b"x-interim".to_vec(), b"ready".to_vec()),
        ]
      )
    );
    assert_eq!(
      sections[1],
      (
        Some(200),
        false,
        false,
        vec![
          (b":status".to_vec(), b"200".to_vec()),
          (b"content-type".to_vec(), b"text/plain".to_vec()),
          (b"x-server".to_vec(), b"fulmar".to_vec()),
        ]
      )
    );
    assert_eq!(
      sections[2],
      (
        None,
        true,
        true,
        vec![
          (b"x-digest".to_vec(), b"sha256=abc".to_vec()),
          (b"x-final".to_vec(), b"yes".to_vec()),
        ]
      )
    );
    assert!(cli.stream(s1).is_none());
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());
    assert!(drain_events(&mut cli).is_empty());
  }

  // 2. Fragmented 200 + fragmented response trailers with NO DATA frames.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);

    let b200 = hpack_block(&[(b":status", b"200"), (b"x-body", b"none")]);
    let btr = hpack_block(&[(b"x-trailer-only", b"ok")]);

    let mut wire = Vec::new();
    wire.extend_from_slice(&raw_fragmented_headers(
      s1.get(),
      &b200,
      &[b200.len() / 2],
      false,
    ));
    wire.extend_from_slice(&raw_fragmented_headers(
      s1.get(),
      &btr,
      &[btr.len() / 2],
      true,
    ));

    let mut saw_200 = false;
    let mut saw_trailers = false;
    let mut saw_trailer_field = false;
    feed_all(&mut cli, &wire, |item| match item {
      InboundItem::HeaderField(hf)
        if hf.stream_id() == s1
          && hf.field().name() == b"x-trailer-only"
          && hf.field().value() == b"ok" =>
      {
        saw_trailer_field = true;
      }
      InboundItem::HeadersComplete(hc) if hc.stream_id() == s1 => {
        if hc.is_trailers() {
          assert!(hc.end_stream());
          saw_trailers = true;
        } else {
          assert_eq!(hc.meta().status_code(), Some(200));
          saw_200 = true;
        }
      }
      _ => {}
    })
    .expect("fragmented 200 + trailers without DATA must succeed");

    assert!(saw_200 && saw_trailers && saw_trailer_field);
    assert!(cli.stream(s1).is_none());
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());
  }

  // 3. Fragmented 100 Continue + fragmented 200(END_STREAM=true) split at 3-byte boundaries.
  {
    let mut cli = open_client();
    let s1 = cli.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut cli);

    let b100 = hpack_block(&[(b":status", b"100"), (b"x-a", b"12345")]);
    let b200 = hpack_block(&[(b":status", b"200"), (b"x-b", b"67890")]);
    let splits_100: Vec<usize> = (3..b100.len()).step_by(3).collect();
    let splits_200: Vec<usize> = (3..b200.len()).step_by(3).collect();

    let mut wire = Vec::new();
    wire.extend_from_slice(&raw_fragmented_headers(s1.get(), &b100, &splits_100, false));
    wire.extend_from_slice(&raw_fragmented_headers(s1.get(), &b200, &splits_200, true));

    let mut statuses = Vec::new();
    feed_all(&mut cli, &wire, |item| {
      if let InboundItem::HeadersComplete(hc) = item
        && hc.stream_id() == s1
      {
        statuses.push((hc.meta().status_code(), hc.end_stream()));
      }
    })
    .expect("3-byte fragmented 100 + 200(END_STREAM) must succeed");

    assert_eq!(statuses, vec![(Some(100), false), (Some(200), true)]);
    assert!(cli.stream(s1).is_none());
    assert!(rst_codes_for(&drain_tx(&mut cli), s1).is_empty());
  }
}
