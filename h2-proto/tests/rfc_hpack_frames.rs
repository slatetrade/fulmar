//! Conformance tests for HPACK (RFC 7541) and HTTP/2 framing, settings, ping,
//! and priority handling (RFC 9113, RFC 8441, RFC 9218) on `h2_proto`.
#![cfg(any(feature = "alloc", feature = "std"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, DEFAULT_MAX_FRAME_SIZE, DecodeStatus, Error,
  Event, FRAME_HEADER_LEN, FrameError, FrameHeader, FrameType, H2Error, HeaderField, Headers,
  HpackError, HuffmanMode, InboundItem, InboundState, IndexingPolicy, Limits, MAX_MAX_FRAME_SIZE,
  MAX_STREAM_ID, Role, Server, Setting, Settings, SettingsUpdate, StreamId, StreamState,
  TruncatedDetail,
  frame::{
    Flags, PrioritySpec, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_ENABLE_PUSH,
    SETTING_HEADER_TABLE_SIZE, SETTING_INITIAL_WINDOW_SIZE, SETTING_MAX_CONCURRENT_STREAMS,
    SETTING_MAX_FRAME_SIZE, SETTING_MAX_HEADER_LIST_SIZE, SETTING_NO_RFC7540_PRIORITIES,
    decode_frame, decode_header, decode_payload,
  },
  hpack::{Decoder, DynamicTable, Encoder, EntryMeta, int, max_entries_for_size, static_table},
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

struct OwnedHeaders(Vec<(Vec<u8>, Vec<u8>)>);

impl Headers for OwnedHeaders {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    for (name, value) in &self.0 {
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

fn raw_data(stream: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
  let flags = if end_stream { Flags::END_STREAM } else { 0 };
  raw_frame(0x00, flags, stream, payload)
}

fn raw_priority(stream: u32, exclusive: bool, dependency: u32, weight: u8) -> Vec<u8> {
  let dep_word = if exclusive {
    dependency | 0x8000_0000
  } else {
    dependency & 0x7fff_ffff
  };
  let [d0, d1, d2, d3] = dep_word.to_be_bytes();
  raw_frame(0x02, 0x00, stream, &[d0, d1, d2, d3, weight])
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

fn raw_continuation(stream: u32, block: &[u8], end_headers: bool) -> Vec<u8> {
  let flags = if end_headers { Flags::END_HEADERS } else { 0 };
  raw_frame(0x09, flags, stream, block)
}

fn hpack_push_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u32, value: u64) {
  let mut buf = [0u8; 16];
  let n = int::encode(value, prefix_bits, first_mask, &mut buf).expect("encode hpack int");
  out.extend_from_slice(&buf[..n]);
}

fn hpack_size_update(out: &mut Vec<u8>, new_size: u64) {
  hpack_push_int(out, 0x20, 5, new_size);
}

fn hpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8], index: bool) {
  out.push(if index { 0x40 } else { 0x00 });
  hpack_push_int(out, 0x00, 7, name.len() as u64);
  out.extend_from_slice(name);
  hpack_push_int(out, 0x00, 7, value.len() as u64);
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

fn extract_header_block(wire: &[u8], target_stream: StreamId) -> Vec<u8> {
  let mut out = Vec::new();
  for (hdr, payload) in parse_wire_frames(wire) {
    if hdr.stream_id() == target_stream
      && matches!(
        hdr.frame_type(),
        FrameType::Headers | FrameType::Continuation
      )
    {
      out.extend_from_slice(&payload);
    }
  }
  out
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

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum WireOp {
  SizeUpdate(u64),
  Indexed(u64),
  LiteralIndexed(u64),
  LiteralWithoutIndex(u64),
  LiteralNeverIndex(u64),
}

fn skip_wire_string(rest: &mut &[u8]) {
  let (int_len, str_len) = int::decode(rest, 7).expect("decode string length");
  let total = int_len + usize::try_from(str_len).expect("usize string length");
  *rest = &rest[total..];
}

fn walk_hpack_wire_ops(mut rest: &[u8]) -> Vec<WireOp> {
  let mut ops = Vec::new();
  while let Some(&first) = rest.first() {
    if (first & 0x80) != 0 {
      let (consumed, idx) = int::decode(rest, 7).expect("decode indexed");
      rest = &rest[consumed..];
      ops.push(WireOp::Indexed(idx));
    } else if (first & 0xe0) == 0x20 {
      let (consumed, sz) = int::decode(rest, 5).expect("decode size update");
      rest = &rest[consumed..];
      ops.push(WireOp::SizeUpdate(sz));
    } else {
      let (prefix_bits, kind) = if (first & 0xc0) == 0x40 {
        (6u32, 0u8)
      } else if (first & 0xf0) == 0x10 {
        (4u32, 2u8)
      } else {
        (4u32, 1u8)
      };
      let (consumed, name_idx) = int::decode(rest, prefix_bits).expect("decode literal index");
      rest = &rest[consumed..];
      if name_idx == 0 {
        skip_wire_string(&mut rest);
      }
      skip_wire_string(&mut rest);
      let op = match kind {
        0 => WireOp::LiteralIndexed(name_idx),
        1 => WireOp::LiteralWithoutIndex(name_idx),
        _ => WireOp::LiteralNeverIndex(name_idx),
      };
      ops.push(op);
    }
  }
  ops
}

fn decode_all(decoder: &mut Decoder<'_>, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>, bool)> {
  let mut out = Vec::new();
  let status = decoder
    .decode(block, |field| {
      out.push((
        field.name().to_vec(),
        field.value().to_vec(),
        field.never_index(),
      ));
    })
    .expect("decode hpack block");
  assert_eq!(status, DecodeStatus::Complete);
  out
}

fn extract_settings_params(wire: &[u8], strip_preface: bool) -> Vec<Setting> {
  let body = if strip_preface {
    assert!(wire.starts_with(CLIENT_CONNECTION_PREFACE));
    &wire[CLIENT_CONNECTION_PREFACE.len()..]
  } else {
    wire
  };
  let frames = parse_wire_frames(body);
  let (hdr, payload) = frames.first().expect("initial SETTINGS frame");
  assert_eq!(hdr.frame_type(), FrameType::Settings);
  assert!(!hdr.flags().contains(Flags::ACK));
  assert_eq!(hdr.stream_id(), StreamId::ZERO);
  let raw = decode_payload(*hdr, payload).expect("decode SETTINGS payload");
  let sf = raw.try_unwrap_settings().expect("SETTINGS frame");
  sf.params().collect()
}

// =========================================================================
// HPACK (RFC 7541 & RFC 9113 §4.3 / §6.5.2)
// =========================================================================

#[test]
fn hpack_decode_rejects_truncated_strings_integers_and_literals() {
  // Empty input for prefixed integer decoding fails with Truncated.
  assert_eq!(
    int::decode(&[], 7),
    Err(HpackError::Truncated(TruncatedDetail::new(1)))
  );

  // Literal representations truncated before name/value octets or with truncated
  // multi-octet prefix integers must fail with HpackError::Truncated.
  let cases: &[(&str, &[u8], usize)] = &[
    ("incremental literal without name", &[0x40], 1),
    ("without-index literal without name", &[0x00], 1),
    ("never-index literal without name", &[0x10], 1),
    ("incremental static-name literal without value", &[0x44], 1),
    (
      "without-index static-name literal without value",
      &[0x04],
      1,
    ),
    ("never-index static-name literal without value", &[0x14], 1),
    (
      "literal with complete name missing value length",
      &[0x40, 0x01, b'a'],
      1,
    ),
    ("truncated raw name payload", &[0x40, 0x05, b'a', b'b'], 3),
    (
      "truncated raw value payload",
      &[0x40, 0x01, b'a', 0x04, b'x'],
      3,
    ),
    (
      "truncated huffman value payload",
      &[0x40, 0x01, b'a', 0x83, 0x00],
      2,
    ),
    ("truncated multi-octet indexed header (1 byte)", &[0xff], 1),
    (
      "truncated multi-octet indexed header (2 bytes)",
      &[0xff, 0xf0],
      1,
    ),
    (
      "truncated multi-octet 6-bit literal name index",
      &[0x7f, 0x80],
      1,
    ),
    (
      "truncated multi-octet 4-bit literal name index",
      &[0x0f, 0x80],
      1,
    ),
    (
      "truncated multi-octet never-index name index",
      &[0x1f, 0x80],
      1,
    ),
    ("truncated multi-octet size update", &[0x3f, 0x81], 1),
    ("truncated multi-octet string length", &[0x40, 0x7f], 1),
  ];

  for &(label, block, expected_needed) in cases {
    let mut dec = Decoder::new(4_096);
    let err = dec.decode(block, |_| {}).expect_err(label);
    assert_eq!(
      err,
      HpackError::Truncated(TruncatedDetail::new(expected_needed)),
      "case: {label}"
    );
    assert!(dec.is_invalidated(), "case: {label}");
  }
}

#[test]
fn connection_rejects_truncated_headers_and_push_promise_with_compression_error() {
  assert_eq!(
    HpackError::Truncated(TruncatedDetail::new(1)).to_h2(),
    H2Error::CompressionError
  );

  // Server receiving truncated HEADERS block with END_HEADERS -> COMPRESSION_ERROR.
  {
    let mut server = open_server();
    let bad_req = raw_headers(1, &[0x40, 0x05, b'a'], true, true);
    let err = feed_all(&mut server, &bad_req, |_| {}).expect_err("truncated request HEADERS");
    assert_eq!(err, Error::Protocol(H2Error::CompressionError));
    assert_eq!(server.fatal_error(), Some(H2Error::CompressionError));
    assert!(has_goaway(
      &drain_tx(&mut server),
      H2Error::CompressionError
    ));
  }

  // Client receiving truncated response HEADERS block with END_HEADERS -> COMPRESSION_ERROR.
  {
    let mut client = open_client();
    let s1 = client
      .send_request(&get_headers(), true)
      .expect("send_request");
    let _ = drain_tx(&mut client);
    let bad_resp = raw_headers(s1.get(), &[0xff, 0x80], true, true);
    let err = feed_all(&mut client, &bad_resp, |_| {}).expect_err("truncated response HEADERS");
    assert_eq!(err, Error::Protocol(H2Error::CompressionError));
    assert_eq!(client.fatal_error(), Some(H2Error::CompressionError));
    assert!(has_goaway(
      &drain_tx(&mut client),
      H2Error::CompressionError
    ));
  }

  // Client (with push enabled) receiving truncated PUSH_PROMISE with END_HEADERS -> COMPRESSION_ERROR.
  {
    let mut client = open_client_with_limits(Limits::for_client().with_enable_push(true), &[]);
    let s1 = client
      .send_request(&get_headers(), false)
      .expect("send_request");
    let _ = drain_tx(&mut client);
    let bad_pp = raw_push_promise(s1.get(), 2, &[0x40, 0x04, b'x'], true);
    let err = feed_all(&mut client, &bad_pp, |_| {}).expect_err("truncated PUSH_PROMISE");
    assert_eq!(err, Error::Protocol(H2Error::CompressionError));
    assert_eq!(client.fatal_error(), Some(H2Error::CompressionError));
    assert!(has_goaway(
      &drain_tx(&mut client),
      H2Error::CompressionError
    ));
  }
}

#[test]
fn hpack_decoder_accepts_zero_length_huffman_string_literals() {
  let mut dec = Decoder::new(4_096);
  let block: &[u8] = &[
    // Incremental indexing: static name :path (4), zero-length Huffman value (0x80).
    0x44, 0x80, // Without indexing: raw name "x-k1", zero-length Huffman value (0x80).
    0x00, 0x04, b'x', b'-', b'k', b'1', 0x80,
    // Incremental indexing: zero-length Huffman name and value.
    0x40, 0x80, 0x80, // Without indexing: zero-length Huffman name, raw value "val".
    0x00, 0x80, 0x03, b'v', b'a', b'l',
    // Never indexed: zero-length Huffman name and value.
    0x10, 0x80, 0x80,
  ];
  let fields = decode_all(&mut dec, block);
  assert_eq!(
    fields,
    [
      (b":path".to_vec(), b"".to_vec(), false),
      (b"x-k1".to_vec(), b"".to_vec(), false),
      (b"".to_vec(), b"".to_vec(), false),
      (b"".to_vec(), b"val".to_vec(), false),
      (b"".to_vec(), b"".to_vec(), true),
    ]
  );
  assert_eq!(dec.dynamic_table().len(), 2);
  assert_eq!(dec.dynamic_table().size(), (5 + 32) + 32);

  // Bare decode_into also decodes 0x80 zero-length Huffman strings without heap scratch.
  let mut bytes = [0u8; 256];
  let mut meta = [EntryMeta::default(); 8];
  let mut bare = Decoder::from_buffers(256, &mut bytes, &mut meta).expect("bare decoder");
  let mut scratch = [0u8; 16];
  let mut got = Vec::new();
  let mut bare_block = Vec::new();
  hpack_size_update(&mut bare_block, 256);
  bare_block.extend_from_slice(&[0x00, 0x80, 0x80, 0x04, 0x80]);
  let status = bare
    .decode_into(&bare_block, &mut scratch, |field| {
      got.push((field.name().to_vec(), field.value().to_vec()));
    })
    .expect("bare decode_into");
  assert_eq!(status, DecodeStatus::Complete);
  assert_eq!(
    got,
    [
      (b"".to_vec(), b"".to_vec()),
      (b":path".to_vec(), b"".to_vec()),
    ]
  );
}

#[test]
fn hpack_auto_huffman_selects_huffman_only_when_strictly_shorter() {
  let mut enc = Encoder::new(4_096);
  assert_eq!(enc.huffman_mode(), HuffmanMode::Auto);
  let mut dec = Decoder::new(4_096);

  let encode_path_val = |encoder: &mut Encoder<'_>, val: &[u8]| -> Vec<u8> {
    let mut buf = Vec::new();
    encoder
      .encode_field_vec(b":path", val, IndexingPolicy::WithoutIndexing, &mut buf)
      .expect("encode :path");
    assert_eq!(buf[0], 0x04);
    buf
  };

  // Empty, 1-byte, and 2-byte "aa" (10 bits -> 2 bytes) do not shrink strictly -> H=0.
  let empty_wire = encode_path_val(&mut enc, b"");
  assert_eq!(empty_wire, [0x04, 0x00]);
  let one_wire = encode_path_val(&mut enc, b"a");
  assert_eq!(one_wire, [0x04, 0x01, b'a']);
  let two_wire = encode_path_val(&mut enc, b"aa");
  assert_eq!(two_wire, [0x04, 0x02, b'a', b'a']);

  // 3-byte "aaa" (15 bits -> 2 bytes < 3) and 8-byte "aaaaaaaa" (5 bytes < 8) -> H=1.
  let three_wire = encode_path_val(&mut enc, b"aaa");
  assert_eq!(three_wire[1], 0x82);
  assert_eq!(three_wire.len(), 4);
  let eight_wire = encode_path_val(&mut enc, b"aaaaaaaa");
  assert_eq!(eight_wire[1], 0x85);
  assert_eq!(eight_wire.len(), 7);

  // Incompressible bytes (8-bit 'Z' and low control bytes) stay raw -> H=0.
  let z_wire = encode_path_val(&mut enc, b"ZZZZ");
  assert_eq!(z_wire, [0x04, 0x04, b'Z', b'Z', b'Z', b'Z']);
  let ctrl_wire = encode_path_val(&mut enc, b"\x00\x01\x02\x03");
  assert_eq!(ctrl_wire, [0x04, 0x04, 0x00, 0x01, 0x02, 0x03]);

  // Multi-octet length (> 126 bytes): compressible uses H=1, incompressible uses H=0.
  let long_a = vec![b'a'; 140];
  let long_a_wire = encode_path_val(&mut enc, &long_a);
  assert_eq!(long_a_wire[1], 0x80 | 88);
  assert_eq!(long_a_wire.len(), 1 + 1 + 88);

  let long_z = vec![b'Z'; 140];
  let long_z_wire = encode_path_val(&mut enc, &long_z);
  assert_eq!(long_z_wire[1], 0x7f);
  assert_eq!(long_z_wire[2], 13);
  assert_eq!(&long_z_wire[3..], long_z.as_slice());

  // Contrast with Always (H=1 even for empty/1-byte/incompressible) and Never (H=0 always).
  enc.set_huffman_mode(HuffmanMode::Always);
  assert_eq!(encode_path_val(&mut enc, b""), [0x04, 0x80]);
  assert_eq!(encode_path_val(&mut enc, b"a")[1] & 0x80, 0x80);
  assert_eq!(encode_path_val(&mut enc, b"ZZZZ")[1] & 0x80, 0x80);

  enc.set_huffman_mode(HuffmanMode::Never);
  assert_eq!(encode_path_val(&mut enc, b"aaaaaaaa")[1], 0x08);

  // Every Auto-encoded block round-trips identically through Decoder.
  let check_cases: &[(&[u8], &[u8])] = &[
    (&empty_wire, b""),
    (&one_wire, b"a"),
    (&two_wire, b"aa"),
    (&three_wire, b"aaa"),
    (&eight_wire, b"aaaaaaaa"),
    (&z_wire, b"ZZZZ"),
    (&ctrl_wire, b"\x00\x01\x02\x03"),
    (&long_a_wire, &long_a),
    (&long_z_wire, &long_z),
  ];
  for &(wire, expected_val) in check_cases {
    let decoded = decode_all(&mut dec, wire);
    assert_eq!(decoded, [(b":path".to_vec(), expected_val.to_vec(), false)]);
  }
}

#[test]
fn hpack_static_table_matches_all_61_rfc7541_appendix_a_entries() {
  const EXPECTED: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
  ];

  assert_eq!(static_table::STATIC_TABLE_LEN, 61);
  assert_eq!(static_table::entry(0), None);
  assert_eq!(static_table::entry(62), None);

  let mut dec = Decoder::new(4_096);
  for (offset, &(exp_name, exp_val)) in EXPECTED.iter().enumerate() {
    let idx = offset + 1;
    assert_eq!(
      static_table::entry(idx),
      Some((exp_name, exp_val)),
      "static entry {idx}"
    );
    assert_eq!(
      static_table::find_name_value(exp_name, exp_val),
      Some(idx),
      "find_name_value {idx}"
    );
    let first_name_idx = EXPECTED
      .iter()
      .position(|&(n, _)| n == exp_name)
      .expect("name in expected")
      + 1;
    assert_eq!(
      static_table::find_name(exp_name),
      Some(first_name_idx),
      "find_name {idx}"
    );
    let decoded = decode_all(&mut dec, &[0x80 | (idx as u8)]);
    assert_eq!(decoded, [(exp_name.to_vec(), exp_val.to_vec(), false)]);
  }
}

#[test]
fn hpack_dynamic_table_exact_capacity_and_enlarged_over_128_entries() {
  // Part 1: Exact capacity with N minimum-sized (32-octet empty) entries.
  {
    const N: usize = 16;
    const CAP: u32 = (N * 32) as u32;
    assert_eq!(max_entries_for_size(CAP as usize), N);
    let mut heap_table = DynamicTable::new(CAP);
    let mut raw_bytes = [0u8; CAP as usize];
    let mut raw_meta = [EntryMeta::default(); N];
    let mut bare_table =
      DynamicTable::from_buffers(CAP, &mut raw_bytes, &mut raw_meta).expect("bare table");

    for _ in 0..N {
      heap_table.insert(b"", b"").expect("heap insert empty");
      bare_table.insert(b"", b"").expect("bare insert empty");
    }
    let check_table = |tbl: &DynamicTable<'_>| {
      assert_eq!(tbl.len(), N);
      assert_eq!(tbl.size(), CAP as usize);
      assert_eq!(tbl.get(0), Some((b"".as_slice(), b"".as_slice())));
      assert_eq!(tbl.get(N - 1), Some((b"".as_slice(), b"".as_slice())));
      assert_eq!(
        tbl.get_hpack(61 + N),
        Some((b"".as_slice(), b"".as_slice()))
      );
      assert_eq!(tbl.get(N), None);
    };
    check_table(&heap_table);
    check_table(&bare_table);

    // Decoder with 4096-byte table holds 128 concurrent empty entries (indices 62..=189).
    let mut dec = Decoder::new(4_096);
    let mut fill_block = Vec::with_capacity(128 * 3);
    for _ in 0..128 {
      fill_block.extend_from_slice(&[0x40, 0x00, 0x00]);
    }
    let decoded = decode_all(&mut dec, &fill_block);
    assert_eq!(decoded.len(), 128);
    assert_eq!(dec.dynamic_table().len(), 128);
    assert_eq!(dec.dynamic_table().size(), 4_096);

    let mut read_back = Vec::new();
    hpack_push_int(&mut read_back, 0x80, 7, 62);
    hpack_push_int(&mut read_back, 0x80, 7, 189);
    let back = decode_all(&mut dec, &read_back);
    assert_eq!(
      back,
      [
        (b"".to_vec(), b"".to_vec(), false),
        (b"".to_vec(), b"".to_vec(), false),
      ]
    );
  }

  // Part 2: Enlarged (> 4096) table holding 150 concurrent small entries without wrap/eviction.
  {
    let mut enc = Encoder::new(8_192);
    enc
      .set_peer_max_table_size(8_192)
      .expect("raise encoder peer max");
    let mut dec = Decoder::new(8_192);

    let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0u32..150)
      .map(|i| (b"x-e".to_vec(), format!("{i:03}").into_bytes()))
      .collect();

    let mut first_block = Vec::new();
    for (name, val) in &pairs {
      enc
        .encode_field_vec(name, val, IndexingPolicy::Index, &mut first_block)
        .expect("encode entry");
    }
    let decoded_first = decode_all(&mut dec, &first_block);
    assert_eq!(decoded_first.len(), 150);
    assert_eq!(enc.dynamic_table().len(), 150);
    assert_eq!(dec.dynamic_table().len(), 150);
    assert_eq!(enc.dynamic_table().size(), 150 * 38);
    assert_eq!(dec.dynamic_table().size(), 150 * 38);

    // Every single entry must now be addressable via Indexed Header Field without re-emitting.
    let mut second_block = Vec::new();
    for (name, val) in &pairs {
      enc
        .encode_field_vec(name, val, IndexingPolicy::Index, &mut second_block)
        .expect("encode indexed entry");
    }
    let ops = walk_hpack_wire_ops(&second_block);
    assert_eq!(ops.len(), 150);
    for (i, op) in ops.iter().enumerate() {
      let expected_idx = (62 + (149 - i)) as u64;
      assert_eq!(*op, WireOp::Indexed(expected_idx));
    }

    let decoded_second = decode_all(&mut dec, &second_block);
    let expected_second: Vec<(Vec<u8>, Vec<u8>, bool)> =
      pairs.into_iter().map(|(n, v)| (n, v, false)).collect();
    assert_eq!(decoded_second, expected_second);
  }
}

#[test]
fn hpack_decoder_oversized_incremental_entry_delivers_and_clears_table() {
  let mut dec = Decoder::new(128);

  // Block 1: establish size 128 and insert a 41-byte entry at index 62.
  let mut b1 = Vec::new();
  hpack_size_update(&mut b1, 128);
  hpack_literal(&mut b1, b"x-old", b"val1", true);
  assert_eq!(
    decode_all(&mut dec, &b1),
    [(b"x-old".to_vec(), b"val1".to_vec(), false)]
  );
  assert_eq!(dec.dynamic_table().len(), 1);
  assert_eq!(dec.dynamic_table().size(), 41);

  // Block 2: incremental entry of 129 bytes (5 + 92 + 32 > 128) succeeds, delivers field, and empties table.
  let big_val = [b'b'; 92];
  let mut b2 = Vec::new();
  hpack_literal(&mut b2, b"x-big", &big_val, true);
  assert_eq!(
    decode_all(&mut dec, &b2),
    [(b"x-big".to_vec(), big_val.to_vec(), false)]
  );
  assert!(dec.dynamic_table().is_empty());
  assert_eq!(dec.dynamic_table().size(), 0);

  // Block 3: next inserted entry receives index 62 and is immediately addressable.
  let mut b3 = Vec::new();
  hpack_literal(&mut b3, b"x-next", b"ok", true);
  b3.push(0xbe); // index 62
  assert_eq!(
    decode_all(&mut dec, &b3),
    [
      (b"x-next".to_vec(), b"ok".to_vec(), false),
      (b"x-next".to_vec(), b"ok".to_vec(), false),
    ]
  );
  assert_eq!(dec.dynamic_table().len(), 1);
  assert_eq!(dec.dynamic_table().size(), 40);

  // Block 4: entry equal to exact max_size (4 + 92 + 32 = 128) is delivered and stored at index 62.
  let eq_val = [b'e'; 92];
  let mut b4 = Vec::new();
  hpack_literal(&mut b4, b"x-eq", &eq_val, true);
  assert_eq!(
    decode_all(&mut dec, &b4),
    [(b"x-eq".to_vec(), eq_val.to_vec(), false)]
  );
  assert_eq!(dec.dynamic_table().len(), 1);
  assert_eq!(dec.dynamic_table().size(), 128);
  assert_eq!(
    dec.dynamic_table().get_hpack(62),
    Some((b"x-eq".as_slice(), eq_val.as_slice()))
  );

  // Block 5: exact-size entry is retrievable via index 62.
  assert_eq!(
    decode_all(&mut dec, &[0xbe]),
    [(b"x-eq".to_vec(), eq_val.to_vec(), false)]
  );
}

#[test]
fn hpack_encoder_emits_without_indexing_for_entry_exceeding_table_max() {
  let mut enc = Encoder::new(128).with_huffman_mode(HuffmanMode::Never);
  let mut dec = Decoder::new(128);

  // Flush and apply initial size update (128).
  let mut init_upd = [0u8; 8];
  let upd_len = enc
    .flush_table_size_updates(&mut init_upd)
    .expect("flush initial update");
  assert!(decode_all(&mut dec, &init_upd[..upd_len]).is_empty());

  // On an empty table, an entry > max_size (6 + 91 + 32 = 129 > 128) emits 0x00 (without indexing).
  let huge_val = [b'v'; 91];
  let mut wire1 = Vec::new();
  enc
    .encode_field_vec(b"x-huge", &huge_val, IndexingPolicy::Index, &mut wire1)
    .expect("encode oversized on empty table");
  assert_eq!(wire1[0], 0x00);
  assert!(enc.dynamic_table().is_empty());
  assert_eq!(
    decode_all(&mut dec, &wire1),
    [(b"x-huge".to_vec(), huge_val.to_vec(), false)]
  );
  assert!(dec.dynamic_table().is_empty());

  // Populate dynamic table with ("x-keep", "yes") (41 bytes).
  let mut wire2 = Vec::new();
  enc
    .encode_field_vec(b"x-keep", b"yes", IndexingPolicy::Index, &mut wire2)
    .expect("insert x-keep");
  assert_eq!(wire2[0], 0x40);
  let _ = decode_all(&mut dec, &wire2);
  assert_eq!(enc.dynamic_table().len(), 1);

  // Oversized custom entry with IndexingPolicy::Index emits 0x00 and preserves x-keep in table.
  let mut wire3 = Vec::new();
  enc
    .encode_field_vec(b"x-huge", &huge_val, IndexingPolicy::Index, &mut wire3)
    .expect("encode oversized on populated table");
  assert_eq!(wire3[0], 0x00);
  assert_eq!(enc.dynamic_table().len(), 1);
  assert_eq!(
    enc.dynamic_table().get_hpack(62),
    Some((b"x-keep".as_slice(), b"yes".as_slice()))
  );
  let _ = decode_all(&mut dec, &wire3);
  assert_eq!(dec.dynamic_table().len(), 1);

  // Oversized static-name entry (:path + 92 bytes = 129 > 128) emits 0x04 (without indexing), preserving table.
  let path_val = [b'p'; 92];
  let mut wire4 = Vec::new();
  enc
    .encode_field_vec(b":path", &path_val, IndexingPolicy::Index, &mut wire4)
    .expect("encode oversized static name");
  assert_eq!(wire4[0], 0x04);
  assert_eq!(enc.dynamic_table().len(), 1);
  let _ = decode_all(&mut dec, &wire4);

  // Existing entry x-keep is still indexed at 62.
  let mut wire5 = Vec::new();
  enc
    .encode_field_vec(b"x-keep", b"yes", IndexingPolicy::Index, &mut wire5)
    .expect("encode x-keep indexed");
  assert_eq!(wire5, [0xbe]);
  let _ = decode_all(&mut dec, &wire5);

  // Exact-size entry (4 + 92 + 32 = 128) DOES use incremental indexing (0x40) and replaces table.
  let eq_val = [b'e'; 92];
  let mut wire6 = Vec::new();
  enc
    .encode_field_vec(b"x-eq", &eq_val, IndexingPolicy::Index, &mut wire6)
    .expect("encode exact max_size");
  assert_eq!(wire6[0], 0x40);
  assert_eq!(enc.dynamic_table().len(), 1);
  assert_eq!(enc.dynamic_table().size(), 128);
  assert_eq!(
    decode_all(&mut dec, &wire6),
    [(b"x-eq".to_vec(), eq_val.to_vec(), false)]
  );
  assert_eq!(dec.dynamic_table().len(), 1);
  assert_eq!(dec.dynamic_table().size(), 128);
}

#[test]
fn hpack_literal_without_indexing_new_and_static_names_selective() {
  let mut enc = Encoder::new(4_096).with_huffman_mode(HuffmanMode::Never);
  let mut dec = Decoder::new(4_096);

  // New name, raw.
  let mut w1 = Vec::new();
  enc
    .encode_field_vec(b"x-plain", b"abc", IndexingPolicy::WithoutIndexing, &mut w1)
    .expect("encode new name raw");
  assert_eq!(w1[0], 0x00);
  assert_eq!(w1[1], 0x07);
  assert!(enc.dynamic_table().is_empty());
  assert_eq!(
    decode_all(&mut dec, &w1),
    [(b"x-plain".to_vec(), b"abc".to_vec(), false)]
  );

  // Static name index < 15 (:path = 4).
  let mut w2 = Vec::new();
  enc
    .encode_field_vec(b":path", b"/item", IndexingPolicy::WithoutIndexing, &mut w2)
    .expect("encode static < 15");
  assert_eq!(w2[0], 0x04);
  assert!(enc.dynamic_table().is_empty());
  assert_eq!(
    decode_all(&mut dec, &w2),
    [(b":path".to_vec(), b"/item".to_vec(), false)]
  );

  // Static name index >= 15 (user-agent = 58 -> [0x0f, 43]).
  let mut w3 = Vec::new();
  enc
    .encode_field_vec(
      b"user-agent",
      b"agent/1",
      IndexingPolicy::WithoutIndexing,
      &mut w3,
    )
    .expect("encode static >= 15");
  assert_eq!(&w3[..2], [0x0f, 43]);
  assert!(enc.dynamic_table().is_empty());
  assert_eq!(
    decode_all(&mut dec, &w3),
    [(b"user-agent".to_vec(), b"agent/1".to_vec(), false)]
  );

  // Huffman-encoded literal without indexing.
  enc.set_huffman_mode(HuffmanMode::Always);
  let mut w4 = Vec::new();
  enc
    .encode_field_vec(
      b"x-huff",
      b"aaaaaa",
      IndexingPolicy::WithoutIndexing,
      &mut w4,
    )
    .expect("encode huffman without indexing");
  assert_eq!(w4[0], 0x00);
  assert_ne!(w4[1] & 0x80, 0);
  assert!(enc.dynamic_table().is_empty());
  assert_eq!(
    decode_all(&mut dec, &w4),
    [(b"x-huff".to_vec(), b"aaaaaa".to_vec(), false)]
  );
  assert!(dec.dynamic_table().is_empty());

  // Selective indexing inside a multi-header block leaves unindexed fields out of the dynamic table.
  enc.set_huffman_mode(HuffmanMode::Never);
  let selective_fields: &[(&[u8], &[u8], IndexingPolicy)] = &[
    (b"x-idx-1", b"v1", IndexingPolicy::Index),
    (b"x-skip-new", b"v2", IndexingPolicy::WithoutIndexing),
    (
      b"content-type",
      b"text/plain",
      IndexingPolicy::WithoutIndexing,
    ),
    (b"x-idx-2", b"v3", IndexingPolicy::Index),
  ];
  let mut block = Vec::new();
  enc
    .encode_block(selective_fields.iter().copied(), &mut block)
    .expect("encode selective block");
  assert_eq!(
    walk_hpack_wire_ops(&block),
    [
      WireOp::LiteralIndexed(0),
      WireOp::LiteralWithoutIndex(0),
      WireOp::LiteralWithoutIndex(31),
      WireOp::LiteralIndexed(0),
    ]
  );
  assert_eq!(enc.dynamic_table().len(), 2);
  let decoded = decode_all(&mut dec, &block);
  assert_eq!(
    decoded,
    [
      (b"x-idx-1".to_vec(), b"v1".to_vec(), false),
      (b"x-skip-new".to_vec(), b"v2".to_vec(), false),
      (b"content-type".to_vec(), b"text/plain".to_vec(), false),
      (b"x-idx-2".to_vec(), b"v3".to_vec(), false),
    ]
  );
  assert_eq!(dec.dynamic_table().len(), 2);
  assert_eq!(
    dec.dynamic_table().get_hpack(62),
    Some((b"x-idx-2".as_slice(), b"v3".as_slice()))
  );
  assert_eq!(
    dec.dynamic_table().get_hpack(63),
    Some((b"x-idx-1".as_slice(), b"v1".as_slice()))
  );
}

#[test]
fn hpack_indexed_header_field_single_and_multibyte_indices() {
  let mut enc = Encoder::new(32_768);
  enc
    .set_peer_max_table_size(32_768)
    .expect("set peer max 32768");
  let mut dec = Decoder::new(32_768);

  // Insert 195 entries (each 38 bytes; total 7410 <= 32768) spanning dynamic indices 62..=256.
  let mut fill = Vec::new();
  for i in 0u32..195 {
    let val = format!("{i:03}");
    enc
      .encode_field_vec(b"x-i", val.as_bytes(), IndexingPolicy::Index, &mut fill)
      .expect("fill dynamic table");
  }
  let _ = decode_all(&mut dec, &fill);
  assert_eq!(enc.dynamic_table().len(), 195);
  assert_eq!(dec.dynamic_table().len(), 195);

  let cases: &[(&[u8], &[u8], &[u8])] = &[
    // 1-byte static indices (2 and 61).
    (b":method", b"GET", &[0x82]),
    (b"www-authenticate", b"", &[0xbd]),
    // 1-byte dynamic boundaries (62 and 126).
    (b"x-i", b"194", &[0xbe]),
    (b"x-i", b"130", &[0xfe]),
    // 2-byte dynamic boundaries (127, 128, and 254).
    (b"x-i", b"129", &[0xff, 0x00]),
    (b"x-i", b"128", &[0xff, 0x01]),
    (b"x-i", b"002", &[0xff, 0x7f]),
    // 3-byte dynamic boundaries (255 and 256).
    (b"x-i", b"001", &[0xff, 0x80, 0x01]),
    (b"x-i", b"000", &[0xff, 0x81, 0x01]),
  ];

  for &(name, val, expected_wire) in cases {
    let mut wire = Vec::new();
    enc
      .encode_field_vec(name, val, IndexingPolicy::Index, &mut wire)
      .expect("encode indexed");
    assert_eq!(wire, expected_wire, "wire mismatch for value {val:?}");
    assert_eq!(
      decode_all(&mut dec, &wire),
      [(name.to_vec(), val.to_vec(), false)]
    );
  }

  // Also verify multi-byte index 127 (0xff 0x00) on a bare Encoder::from_buffers without hash places.
  let mut bytes = [0u8; 4_096];
  let mut meta = [EntryMeta::default(); 128];
  let mut bare_enc = Encoder::from_buffers(4_096, &mut bytes, &mut meta).expect("bare encoder");
  let mut bare_dec = Decoder::new(4_096);
  let mut scratch = [0u8; 64];
  let mut bare_fill = Vec::new();
  for i in 0u32..66 {
    let val = format!("{i:02}");
    let n = bare_enc
      .encode_field(b"x-b", val.as_bytes(), IndexingPolicy::Index, &mut scratch)
      .expect("bare fill");
    bare_fill.extend_from_slice(&scratch[..n]);
  }
  let _ = decode_all(&mut bare_dec, &bare_fill);

  // Entry "01" is at index 126 (0xfe) and entry "00" is at index 127 (0xff 0x00).
  let n126 = bare_enc
    .encode_field(b"x-b", b"01", IndexingPolicy::Index, &mut scratch)
    .expect("bare 126");
  assert_eq!(&scratch[..n126], [0xfe]);
  let n127 = bare_enc
    .encode_field(b"x-b", b"00", IndexingPolicy::Index, &mut scratch)
    .expect("bare 127");
  assert_eq!(&scratch[..n127], [0xff, 0x00]);
  assert_eq!(
    decode_all(&mut bare_dec, &[0xfe, 0xff, 0x00]),
    [
      (b"x-b".to_vec(), b"01".to_vec(), false),
      (b"x-b".to_vec(), b"00".to_vec(), false),
    ]
  );
}

#[test]
fn hpack_encoder_uses_dynamic_name_index_with_fifo_ordering() {
  let mut enc = Encoder::new(4_096).with_huffman_mode(HuffmanMode::Never);
  let mut dec = Decoder::new(4_096);

  // Block 1: new custom name -> 0x40; dynamic table: [62: v1].
  let mut b1 = Vec::new();
  enc
    .encode_field_vec(b"x-custom-hdr", b"v1", IndexingPolicy::Index, &mut b1)
    .expect("b1");
  assert_eq!(b1[0], 0x40);
  assert_eq!(
    decode_all(&mut dec, &b1),
    [(b"x-custom-hdr".to_vec(), b"v1".to_vec(), false)]
  );

  // Block 2: new value for same name -> 6-bit prefix index 62 (0x40 | 62 = 0x7e); table: [62: v2, 63: v1].
  let mut b2 = Vec::new();
  enc
    .encode_field_vec(b"x-custom-hdr", b"v2", IndexingPolicy::Index, &mut b2)
    .expect("b2");
  assert_eq!(b2, [0x7e, 0x02, b'v', b'2']);
  assert_eq!(
    decode_all(&mut dec, &b2),
    [(b"x-custom-hdr".to_vec(), b"v2".to_vec(), false)]
  );

  // Block 3: insert another name to shift x-custom-hdr to index 63; table: [62: o1, 63: v2, 64: v1].
  let mut b3 = Vec::new();
  enc
    .encode_field_vec(b"x-shift", b"o1", IndexingPolicy::Index, &mut b3)
    .expect("b3");
  let _ = decode_all(&mut dec, &b3);

  // Block 4: incremental indexing with 6-bit prefix overflow at index 63 -> [0x7f, 0x00].
  let mut b4 = Vec::new();
  enc
    .encode_field_vec(b"x-custom-hdr", b"v3", IndexingPolicy::Index, &mut b4)
    .expect("b4");
  assert_eq!(b4, [0x7f, 0x00, 0x02, b'v', b'3']);
  assert_eq!(
    decode_all(&mut dec, &b4),
    [(b"x-custom-hdr".to_vec(), b"v3".to_vec(), false)]
  );

  // Block 5: without indexing references newest dynamic index 62 via 4-bit prefix [0x0f, 0x2f].
  let mut b5 = Vec::new();
  enc
    .encode_field_vec(
      b"x-custom-hdr",
      b"v4",
      IndexingPolicy::WithoutIndexing,
      &mut b5,
    )
    .expect("b5");
  assert_eq!(b5, [0x0f, 0x2f, 0x02, b'v', b'4']);
  assert_eq!(
    decode_all(&mut dec, &b5),
    [(b"x-custom-hdr".to_vec(), b"v4".to_vec(), false)]
  );

  // Verify FIFO indices remained synchronized and unmodified by Block 5.
  assert_eq!(enc.dynamic_table().len(), 4);
  assert_eq!(dec.dynamic_table().len(), 4);
  assert_eq!(
    dec.dynamic_table().get_hpack(62),
    Some((b"x-custom-hdr".as_slice(), b"v3".as_slice()))
  );
  assert_eq!(
    dec.dynamic_table().get_hpack(63),
    Some((b"x-shift".as_slice(), b"o1".as_slice()))
  );
  assert_eq!(
    dec.dynamic_table().get_hpack(64),
    Some((b"x-custom-hdr".as_slice(), b"v2".as_slice()))
  );
  assert_eq!(
    dec.dynamic_table().get_hpack(65),
    Some((b"x-custom-hdr".as_slice(), b"v1".as_slice()))
  );
}

#[test]
fn hpack_never_indexed_skips_existing_dynamic_and_static_matches() {
  let mut enc = Encoder::new(4_096).with_huffman_mode(HuffmanMode::Never);
  let mut dec = Decoder::new(4_096);

  // Insert non-sensitive ("x-secret-tok", "top-value") at dynamic index 62.
  let mut b1 = Vec::new();
  enc
    .encode_field_vec(
      b"x-secret-tok",
      b"top-value",
      IndexingPolicy::Index,
      &mut b1,
    )
    .expect("insert non-sensitive");
  let _ = decode_all(&mut dec, &b1);
  assert_eq!(enc.dynamic_table().len(), 1);

  // Encoding the identical (name, value) as NeverIndex must emit 0x1f 0x2f (dynamic name 62), NOT 0xbe.
  let mut b2 = Vec::new();
  enc
    .encode_field_vec(
      b"x-secret-tok",
      b"top-value",
      IndexingPolicy::NeverIndex,
      &mut b2,
    )
    .expect("encode sensitive exact match");
  assert_eq!(b2, *b"\x1f\x2f\x09top-value");
  assert_eq!(enc.dynamic_table().len(), 1);
  assert_eq!(
    decode_all(&mut dec, &b2),
    [(b"x-secret-tok".to_vec(), b"top-value".to_vec(), true)]
  );

  // Encoding the same dynamic name with a fresh value as NeverIndex also uses 0x1f 0x2f.
  let mut b3 = Vec::new();
  enc
    .encode_field_vec(
      b"x-secret-tok",
      b"fresh-val",
      IndexingPolicy::NeverIndex,
      &mut b3,
    )
    .expect("encode sensitive name match");
  assert_eq!(&b3[..2], [0x1f, 0x2f]);
  assert_eq!(enc.dynamic_table().len(), 1);
  assert_eq!(
    decode_all(&mut dec, &b3),
    [(b"x-secret-tok".to_vec(), b"fresh-val".to_vec(), true)]
  );

  // Exact static match marked NeverIndex must emit 0x14 (not 0x84).
  let mut b4 = Vec::new();
  enc
    .encode_field_vec(b":path", b"/", IndexingPolicy::NeverIndex, &mut b4)
    .expect("encode sensitive static match");
  assert_eq!(b4, [0x14, 0x01, b'/']);
  assert_eq!(
    decode_all(&mut dec, &b4),
    [(b":path".to_vec(), b"/".to_vec(), true)]
  );

  // Connection-level end-to-end check: sensitive HeaderField never reuses indexed match.
  let mut client = open_client();
  let mut server = open_server();
  let req1 = [
    HeaderField::new(b":method", b"GET"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"a.example"),
    HeaderField::new(b":path", b"/"),
    HeaderField::new(b"x-secret-tok", b"top-value"),
  ];
  let s1 = client.send_request(&req1, true).expect("req1");
  let wire1 = drain_tx(&mut client);
  feed_all(&mut server, &wire1, |_| {}).expect("server req1");

  let req2 = [
    HeaderField::new(b":method", b"GET"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"a.example"),
    HeaderField::new(b":path", b"/"),
    HeaderField::never_indexed(b"x-secret-tok", b"top-value"),
  ];
  let s3 = client.send_request(&req2, true).expect("req2");
  assert_ne!(s1, s3);
  let wire2 = drain_tx(&mut client);
  let block2 = extract_header_block(&wire2, s3);
  let ops2 = walk_hpack_wire_ops(&block2);
  assert!(
    matches!(ops2.last(), Some(WireOp::LiteralNeverIndex(idx)) if *idx >= 62),
    "expected never-indexed dynamic name reference, got {ops2:?}"
  );

  let mut saw_never_indexed = false;
  feed_all(&mut server, &wire2, |item| {
    if let InboundItem::HeaderField(hf) = item
      && hf.stream_id() == s3
      && hf.field().name() == b"x-secret-tok"
    {
      assert_eq!(hf.field().value(), b"top-value");
      assert!(hf.field().never_index());
      saw_never_indexed = true;
    }
  })
  .expect("server req2");
  assert!(saw_never_indexed);
}

#[test]
fn hpack_decoder_accepts_zero_length_literal_names() {
  let mut dec = Decoder::new(4_096);
  let block: &[u8] = &[
    // Incremental indexing with empty name.
    0x40, 0x00, 0x03, b'f', b'o', b'o', // Without indexing with empty name.
    0x00, 0x00, 0x03, b'b', b'a', b'r', // Never indexed with empty name.
    0x10, 0x00, 0x03, b'b', b'a', b'z',
    // Indexed lookup of the stored empty-name entry (index 62).
    0xbe,
  ];
  assert_eq!(
    decode_all(&mut dec, block),
    [
      (b"".to_vec(), b"foo".to_vec(), false),
      (b"".to_vec(), b"bar".to_vec(), false),
      (b"".to_vec(), b"baz".to_vec(), true),
      (b"".to_vec(), b"foo".to_vec(), false),
    ]
  );
  assert_eq!(dec.dynamic_table().len(), 1);
  assert_eq!(dec.dynamic_table().size(), 35);
}

#[test]
fn hpack_decoder_rejects_table_size_updates_exceeding_limit_and_u32_overflow() {
  // Exceeding protocol limit by 1, non-zero after 0, and 32-bit overflow values.
  let over_4096 = [4_097u64, 1u64 << 32, (1u64 << 32) + 16, u64::MAX];
  for bad_size in over_4096 {
    let mut dec = Decoder::new(4_096);
    let mut block = Vec::new();
    hpack_size_update(&mut block, bad_size);
    block.push(0x82);
    assert_eq!(
      dec.decode(&block, |_| {}),
      Err(HpackError::InvalidTableSizeUpdate),
      "size {bad_size} must fail against limit 4096"
    );
    assert!(dec.is_invalidated());
  }

  // Non-zero (1) and 2^32 (which wraps to 0 under u32 truncation) fail against limit 0.
  for bad_size in [1u64, 1u64 << 32] {
    let mut dec = Decoder::new(0);
    let mut block = Vec::new();
    hpack_size_update(&mut block, bad_size);
    assert_eq!(
      dec.decode(&block, |_| {}),
      Err(HpackError::InvalidTableSizeUpdate),
      "size {bad_size} must fail against limit 0"
    );
  }

  // Update 0 followed by 1 after reducing limit to 0 fails.
  {
    let mut dec = Decoder::new(4_096);
    dec.set_protocol_max_size(0).expect("reduce to 0");
    assert_eq!(
      dec.decode(&[0x20, 0x21], |_| {}),
      Err(HpackError::InvalidTableSizeUpdate)
    );
  }

  // 2^32 fails even when protocol limit is u32::MAX.
  {
    let mut dec = Decoder::new(u32::MAX);
    let mut block = Vec::new();
    hpack_size_update(&mut block, u64::from(u32::MAX) + 1);
    assert_eq!(
      dec.decode(&block, |_| {}),
      Err(HpackError::InvalidTableSizeUpdate)
    );
  }

  // Connection<Server> maps 32-bit overflow size update to GOAWAY(COMPRESSION_ERROR).
  {
    let mut server = open_server();
    let mut block = Vec::new();
    hpack_size_update(&mut block, 1u64 << 32);
    block.extend_from_slice(&get_block());
    let err = feed_all(&mut server, &raw_headers(1, &block, true, true), |_| {})
      .expect_err("2^32 size update on connection");
    assert_eq!(err, Error::Protocol(H2Error::CompressionError));
    assert!(has_goaway(
      &drain_tx(&mut server),
      H2Error::CompressionError
    ));
  }
}

#[test]
fn hpack_zero_table_size_emits_size_zero_keeps_static_indexed_and_table_empty() {
  // Raw Encoder with peer table size 0.
  {
    let mut enc = Encoder::new(4_096);
    enc.set_peer_max_table_size(0).expect("peer max 0");
    assert_eq!(enc.target_table_size(), 0);
    let mut wire = Vec::new();
    let fields: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":path", b"/", IndexingPolicy::Index),
      (b"x-custom", b"val", IndexingPolicy::Index),
    ];
    enc
      .encode_block(fields.iter().copied(), &mut wire)
      .expect("encode with table size 0");
    assert_eq!(
      walk_hpack_wire_ops(&wire),
      [
        WireOp::SizeUpdate(0),
        WireOp::Indexed(2),
        WireOp::Indexed(4),
        WireOp::LiteralWithoutIndex(0),
      ]
    );
    assert_eq!(wire[0], 0x20);
    assert!(enc.dynamic_table().is_empty());

    let mut dec = Decoder::disabled();
    assert_eq!(
      decode_all(&mut dec, &wire),
      [
        (b":method".to_vec(), b"GET".to_vec(), false),
        (b":path".to_vec(), b"/".to_vec(), false),
        (b"x-custom".to_vec(), b"val".to_vec(), false),
      ]
    );
    assert!(dec.dynamic_table().is_empty());
  }

  // Connection<Client> when server advertises SETTINGS_HEADER_TABLE_SIZE = 0.
  {
    let mut client =
      open_client_with_limits(Limits::for_client(), &[(SETTING_HEADER_TABLE_SIZE, 0)]);
    let req = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-client", b"hello"),
    ]);
    let s1 = client.send_request(&req, true).expect("client request");
    let block = extract_header_block(&drain_tx(&mut client), s1);
    assert_eq!(block[0], 0x20);
    assert_eq!(
      walk_hpack_wire_ops(&block),
      [
        WireOp::SizeUpdate(0),
        WireOp::Indexed(2),
        WireOp::Indexed(7),
        WireOp::LiteralWithoutIndex(1),
        WireOp::Indexed(4),
        WireOp::LiteralWithoutIndex(0),
      ]
    );
    let mut dec = Decoder::disabled();
    let decoded = decode_all(&mut dec, &block);
    assert_eq!(decoded.len(), 5);
    assert!(dec.dynamic_table().is_empty());
  }

  // Connection<Server> when client advertises SETTINGS_HEADER_TABLE_SIZE = 0.
  {
    let mut server =
      open_server_with_limits(Limits::for_server(), &[(SETTING_HEADER_TABLE_SIZE, 0)]);
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), true, true),
      |_| {},
    )
    .expect("request");
    let resp = SliceHeaders(&[(b":status", b"200"), (b"x-server", b"world")]);
    server
      .send_response(sid(1), &resp, true)
      .expect("server response");
    let block = extract_header_block(&drain_tx(&mut server), sid(1));
    assert_eq!(&block[..3], [0x20, 0x88, 0x00]);
    assert_eq!(
      walk_hpack_wire_ops(&block),
      [
        WireOp::SizeUpdate(0),
        WireOp::Indexed(8),
        WireOp::LiteralWithoutIndex(0),
      ]
    );
    let mut dec = Decoder::disabled();
    assert_eq!(
      decode_all(&mut dec, &block),
      [
        (b":status".to_vec(), b"200".to_vec(), false),
        (b"x-server".to_vec(), b"world".to_vec(), false),
      ]
    );
    assert!(dec.dynamic_table().is_empty());
  }
}

#[test]
fn hpack_dynamic_table_shrink_enlarge_and_zero_resizes_stay_synchronized() {
  let mut enc = Encoder::new(4_096).with_huffman_mode(HuffmanMode::Never);
  let mut dec = Decoder::new(4_096);

  // Insert 4 entries of 42 bytes each (total 168 bytes).
  let init_fields: &[(&[u8], &[u8], IndexingPolicy)] = &[
    (b"x-h1", b"value1", IndexingPolicy::Index),
    (b"x-h2", b"value2", IndexingPolicy::Index),
    (b"x-h3", b"value3", IndexingPolicy::Index),
    (b"x-h4", b"value4", IndexingPolicy::Index),
  ];
  let mut b1 = Vec::new();
  enc
    .encode_block(init_fields.iter().copied(), &mut b1)
    .expect("b1");
  let _ = decode_all(&mut dec, &b1);
  assert_eq!(enc.dynamic_table().len(), 4);
  assert_eq!(dec.dynamic_table().len(), 4);

  // Shrink to 100: evicts x-h1 and x-h2; surviving x-h4 (62) and x-h3 (63) remain indexed on wire.
  enc.set_max_table_size(100).expect("shrink to 100");
  let probe_fields: &[(&[u8], &[u8], IndexingPolicy)] = &[
    (b"x-h4", b"value4", IndexingPolicy::WithoutIndexing),
    (b"x-h3", b"value3", IndexingPolicy::WithoutIndexing),
    (b"x-h1", b"value1", IndexingPolicy::WithoutIndexing),
  ];
  let mut b2 = Vec::new();
  enc
    .encode_block(probe_fields.iter().copied(), &mut b2)
    .expect("b2");
  assert_eq!(
    walk_hpack_wire_ops(&b2),
    [
      WireOp::SizeUpdate(100),
      WireOp::Indexed(62),
      WireOp::Indexed(63),
      WireOp::LiteralWithoutIndex(0),
    ]
  );
  assert_eq!(
    decode_all(&mut dec, &b2),
    [
      (b"x-h4".to_vec(), b"value4".to_vec(), false),
      (b"x-h3".to_vec(), b"value3".to_vec(), false),
      (b"x-h1".to_vec(), b"value1".to_vec(), false),
    ]
  );
  assert_eq!(dec.dynamic_table().max_size(), 100);
  assert_eq!(dec.dynamic_table().len(), 2);

  // Enlarge to 512: emits size update 512 and fits 8 new 42-byte entries alongside the 2 survivors (420 bytes).
  enc.set_max_table_size(512).expect("enlarge to 512");
  let new_entries: Vec<(Vec<u8>, Vec<u8>)> = (5u32..13)
    .map(|i| {
      (
        format!("x-n{i:02}").into_bytes(),
        format!("v{i:04}").into_bytes(),
      )
    })
    .collect();
  let mut b3 = Vec::new();
  for (name, val) in &new_entries {
    enc
      .encode_field_vec(name, val, IndexingPolicy::Index, &mut b3)
      .expect("encode post-enlarge");
  }
  let ops3 = walk_hpack_wire_ops(&b3);
  assert_eq!(ops3[0], WireOp::SizeUpdate(512));
  let _ = decode_all(&mut dec, &b3);
  assert_eq!(enc.dynamic_table().len(), 10);
  assert_eq!(dec.dynamic_table().len(), 10);
  assert_eq!(dec.dynamic_table().max_size(), 512);
  assert_eq!(dec.dynamic_table().size(), 420);

  // All 10 entries (2 survivors + 8 new) encode as indexed header fields.
  let mut b4 = Vec::new();
  enc
    .encode_field_vec(b"x-h3", b"value3", IndexingPolicy::Index, &mut b4)
    .expect("index survivor x-h3");
  enc
    .encode_field_vec(b"x-h4", b"value4", IndexingPolicy::Index, &mut b4)
    .expect("index survivor x-h4");
  for (name, val) in &new_entries {
    enc
      .encode_field_vec(name, val, IndexingPolicy::Index, &mut b4)
      .expect("index new entry");
  }
  let ops4 = walk_hpack_wire_ops(&b4);
  assert_eq!(ops4.len(), 10);
  assert!(ops4.iter().all(|op| matches!(op, WireOp::Indexed(_))));
  assert_eq!(decode_all(&mut dec, &b4).len(), 10);

  // Repeated resizes including 0 keep encoder and decoder tables synchronized.
  let steps: &[(u32, &[u8])] = &[
    (0, b"z0"),
    (256, b"z1"),
    (64, b"z2"),
    (0, b"z3"),
    (192, b"z4"),
  ];
  for &(next_size, header_val) in steps {
    enc.set_max_table_size(next_size).expect("resize");
    let mut blk = Vec::new();
    enc
      .encode_field_vec(b"x-step", header_val, IndexingPolicy::Index, &mut blk)
      .expect("encode step");
    assert_eq!(
      walk_hpack_wire_ops(&blk)[0],
      WireOp::SizeUpdate(u64::from(next_size))
    );
    assert_eq!(
      decode_all(&mut dec, &blk),
      [(b"x-step".to_vec(), header_val.to_vec(), false)]
    );
    assert_eq!(dec.dynamic_table().max_size(), next_size);
    assert_eq!(dec.dynamic_table().len(), enc.dynamic_table().len());
    if next_size == 0 {
      assert!(dec.dynamic_table().is_empty());
    }
  }
}

#[test]
fn hpack_pending_table_size_updates_collapse_and_reset_after_emission() {
  let mut enc = Encoder::new(4_096);
  let mut dec = Decoder::new(4_096);

  let flush_ops = |encoder: &mut Encoder<'_>, decoder: &mut Decoder<'_>| -> Vec<WireOp> {
    let mut buf = [0u8; 32];
    let n = encoder
      .flush_table_size_updates(&mut buf)
      .expect("flush size updates");
    let ops = walk_hpack_wire_ops(&buf[..n]);
    assert!(decode_all(decoder, &buf[..n]).is_empty());
    ops
  };

  // Monotonically decreasing sequence collapses to a single update.
  enc.set_max_table_size(2_048).expect("2048");
  enc.set_max_table_size(1_024).expect("1024");
  enc.set_max_table_size(256).expect("256");
  assert_eq!(flush_ops(&mut enc, &mut dec), [WireOp::SizeUpdate(256)]);
  assert_eq!(dec.dynamic_table().max_size(), 256);

  // Pending state resets after emission.
  assert!(flush_ops(&mut enc, &mut dec).is_empty());

  // Shrink-grow-shrink-grow sequence collapses to [minimum, final].
  enc.set_max_table_size(64).expect("64");
  enc.set_max_table_size(1_024).expect("1024");
  enc.set_max_table_size(128).expect("128");
  enc.set_max_table_size(512).expect("512");
  assert_eq!(
    flush_ops(&mut enc, &mut dec),
    [WireOp::SizeUpdate(64), WireOp::SizeUpdate(512)]
  );
  assert_eq!(dec.dynamic_table().max_size(), 512);
  assert!(flush_ops(&mut enc, &mut dec).is_empty());

  // Shrink-grow-shrink back to the minimum collapses to a single update.
  enc.set_max_table_size(100).expect("100");
  enc.set_max_table_size(300).expect("300");
  enc.set_max_table_size(100).expect("100 again");
  assert_eq!(flush_ops(&mut enc, &mut dec), [WireOp::SizeUpdate(100)]);
  assert_eq!(dec.dynamic_table().max_size(), 100);

  // Grow then shrink below the initial size collapses to a single final update.
  enc.set_max_table_size(500).expect("500");
  enc.set_max_table_size(32).expect("32");
  assert_eq!(flush_ops(&mut enc, &mut dec), [WireOp::SizeUpdate(32)]);
  assert_eq!(dec.dynamic_table().max_size(), 32);
  assert!(flush_ops(&mut enc, &mut dec).is_empty());
}

#[test]
fn hpack_encoder_clamps_table_size_and_rejects_above_peer_max() {
  // Desired > default peer max (4096) starts clamped at 4096 until peer raises it.
  let mut large = Encoder::new(8_192);
  assert_eq!(large.peer_max_table_size(), 4_096);
  assert_eq!(large.target_table_size(), 4_096);
  large
    .set_peer_max_table_size(8_192)
    .expect("peer raises to 8192");
  assert_eq!(large.peer_max_table_size(), 8_192);
  assert_eq!(large.target_table_size(), 8_192);

  // Desired < default peer max clamps to local limit and queues initial update.
  let mut enc = Encoder::new(256);
  assert_eq!(enc.peer_max_table_size(), 4_096);
  assert_eq!(enc.target_table_size(), 256);
  let mut buf = [0u8; 16];
  let n = enc
    .flush_table_size_updates(&mut buf)
    .expect("flush initial 256");
  assert_eq!(walk_hpack_wire_ops(&buf[..n]), [WireOp::SizeUpdate(256)]);

  // Raising peer limit above local desired keeps target clamped at local 256.
  enc
    .set_peer_max_table_size(8_192)
    .expect("peer raises to 8192");
  assert_eq!(enc.peer_max_table_size(), 8_192);
  assert_eq!(enc.target_table_size(), 256);

  // Shrinking peer limit below local cap lowers active table size and flags pending update.
  enc
    .set_peer_max_table_size(128)
    .expect("peer shrinks to 128");
  assert_eq!(enc.target_table_size(), 128);
  assert_eq!(enc.dynamic_table().max_size(), 128);
  let n = enc
    .flush_table_size_updates(&mut buf)
    .expect("flush shrink 128");
  assert_eq!(walk_hpack_wire_ops(&buf[..n]), [WireOp::SizeUpdate(128)]);

  // Raising peer limit to 512 restores target only up to local desired limit (256).
  enc
    .set_peer_max_table_size(512)
    .expect("peer raises to 512");
  assert_eq!(enc.target_table_size(), 256);
  let n = enc
    .flush_table_size_updates(&mut buf)
    .expect("flush restore 256");
  assert_eq!(walk_hpack_wire_ops(&buf[..n]), [WireOp::SizeUpdate(256)]);

  // Lowering peer limit from 512 to 300 (still >= 256) still flags a pending update for RFC 9113 §4.3.1.
  enc
    .set_peer_max_table_size(300)
    .expect("peer lowers to 300");
  assert_eq!(enc.peer_max_table_size(), 300);
  assert_eq!(enc.target_table_size(), 256);
  let n = enc
    .flush_table_size_updates(&mut buf)
    .expect("flush reduction ack 256");
  assert_eq!(walk_hpack_wire_ops(&buf[..n]), [WireOp::SizeUpdate(256)]);

  // Raising local max above peer_max_table_size (301 > 300) MUST fail without mutating state.
  assert_eq!(
    enc.set_max_table_size(301),
    Err(HpackError::InvalidTableSizeUpdate)
  );
  assert_eq!(enc.target_table_size(), 256);
  assert_eq!(enc.dynamic_table().max_size(), 256);

  // Raising local max to exact peer_max_table_size (300) succeeds; 301 still fails.
  enc.set_max_table_size(300).expect("exact peer_max 300");
  assert_eq!(enc.target_table_size(), 300);
  assert_eq!(enc.dynamic_table().max_size(), 300);
  assert_eq!(
    enc.set_max_table_size(301),
    Err(HpackError::InvalidTableSizeUpdate)
  );
  assert_eq!(enc.target_table_size(), 300);
}

#[test]
fn connection_clamps_outbound_encoder_table_to_min_of_local_and_peer() {
  // Both directions: (local encoder limit, peer SETTINGS_HEADER_TABLE_SIZE), minimum is always 128.
  for (local_enc_cap, peer_table_size) in [(128u32, 8_192u32), (8_192u32, 128u32)] {
    // Client side.
    {
      let mut client = open_client_with_limits(
        Limits::for_client().with_encoder_table_size(local_enc_cap),
        &[(SETTING_HEADER_TABLE_SIZE, peer_table_size)],
      );
      let mut dec = Decoder::new(128);

      let req1 = SliceHeaders(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/"),
        (b"x-k1", b"val1"),
        (b"x-k2", b"val2"),
        (b"x-k3", b"val3"),
        (b"x-k4", b"val4"),
      ]);
      let s1 = client.send_request(&req1, true).expect("client req1");
      let block1 = extract_header_block(&drain_tx(&mut client), s1);
      assert_eq!(walk_hpack_wire_ops(&block1)[0], WireOp::SizeUpdate(128));
      let decoded1 = decode_all(&mut dec, &block1);
      assert_eq!(decoded1.len(), 8);
      assert_eq!(dec.dynamic_table().max_size(), 128);
      assert_eq!(dec.dynamic_table().len(), 3);
      assert_eq!(dec.dynamic_table().size(), 120);

      // x-k1 was evicted under 128-byte cap, so req2 must NOT reference it by dynamic index.
      let req2 = SliceHeaders(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example"),
        (b":path", b"/"),
        (b"x-k4", b"val4"),
        (b"x-k1", b"val1"),
      ]);
      let s3 = client.send_request(&req2, true).expect("client req2");
      let block2 = extract_header_block(&drain_tx(&mut client), s3);
      assert_eq!(
        walk_hpack_wire_ops(&block2),
        [
          WireOp::Indexed(2),
          WireOp::Indexed(7),
          WireOp::LiteralIndexed(1),
          WireOp::Indexed(4),
          WireOp::Indexed(63),
          WireOp::LiteralIndexed(0),
        ]
      );
      assert_eq!(decode_all(&mut dec, &block2).len(), 6);
    }

    // Server side.
    {
      let mut server = open_server_with_limits(
        Limits::for_server().with_encoder_table_size(local_enc_cap),
        &[(SETTING_HEADER_TABLE_SIZE, peer_table_size)],
      );
      feed_all(
        &mut server,
        &raw_headers(1, &get_block(), true, true),
        |_| {},
      )
      .expect("req1");
      feed_all(
        &mut server,
        &raw_headers(3, &get_block(), true, true),
        |_| {},
      )
      .expect("req3");
      let mut dec = Decoder::new(128);

      let resp1 = SliceHeaders(&[
        (b":status", b"200"),
        (b"x-s1", b"val1"),
        (b"x-s2", b"val2"),
        (b"x-s3", b"val3"),
        (b"x-s4", b"val4"),
      ]);
      server
        .send_response(sid(1), &resp1, true)
        .expect("server resp1");
      let block1 = extract_header_block(&drain_tx(&mut server), sid(1));
      assert_eq!(walk_hpack_wire_ops(&block1)[0], WireOp::SizeUpdate(128));
      assert_eq!(decode_all(&mut dec, &block1).len(), 5);
      assert_eq!(dec.dynamic_table().max_size(), 128);
      assert_eq!(dec.dynamic_table().len(), 3);

      let resp2 = SliceHeaders(&[(b":status", b"200"), (b"x-s4", b"val4"), (b"x-s1", b"val1")]);
      server
        .send_response(sid(3), &resp2, true)
        .expect("server resp2");
      let block2 = extract_header_block(&drain_tx(&mut server), sid(3));
      assert_eq!(
        walk_hpack_wire_ops(&block2),
        [
          WireOp::Indexed(8),
          WireOp::Indexed(62),
          WireOp::LiteralIndexed(0),
        ]
      );
      assert_eq!(decode_all(&mut dec, &block2).len(), 3);
    }
  }
}

#[test]
fn hpack_handles_large_u32_table_sizes_and_multioctet_updates() {
  for large_size in [0x7fff_ffff_u32, 0x8000_0000_u32, u32::MAX] {
    let mut enc = Encoder::new(large_size);
    enc
      .set_peer_max_table_size(large_size)
      .expect("peer max large");
    assert_eq!(enc.peer_max_table_size(), large_size);
    assert_eq!(enc.target_table_size(), large_size);

    let mut dec = Decoder::new(large_size);
    let mut b1 = Vec::new();
    enc
      .encode_field_vec(b"x-large-tbl", b"ok", IndexingPolicy::Index, &mut b1)
      .expect("encode with large size update");

    let mut expected_prefix = [0u8; 8];
    let prefix_len =
      int::encode(u64::from(large_size), 5, 0x20, &mut expected_prefix).expect("encode prefix");
    assert_eq!(prefix_len, 6);
    assert_eq!(&b1[..prefix_len], &expected_prefix[..prefix_len]);

    assert_eq!(
      decode_all(&mut dec, &b1),
      [(b"x-large-tbl".to_vec(), b"ok".to_vec(), false)]
    );
    assert_eq!(dec.protocol_max_size(), large_size);
    assert_eq!(dec.dynamic_table().max_size(), large_size);

    let mut b2 = Vec::new();
    enc
      .encode_field_vec(b"x-large-tbl", b"ok", IndexingPolicy::Index, &mut b2)
      .expect("encode indexed after large update");
    assert_eq!(b2, [0xbe]);
    assert_eq!(
      decode_all(&mut dec, &b2),
      [(b"x-large-tbl".to_vec(), b"ok".to_vec(), false)]
    );
  }

  // Encoder may cap its active table size below a u32::MAX peer limit.
  let mut capped = Encoder::new(4_096);
  capped
    .set_peer_max_table_size(u32::MAX)
    .expect("peer u32::MAX");
  assert_eq!(capped.peer_max_table_size(), u32::MAX);
  assert_eq!(capped.target_table_size(), 4_096);

  // Connection<Client> accepts peer SETTINGS_HEADER_TABLE_SIZE = u32::MAX.
  let mut client = open_client_with_limits(
    Limits::for_client(),
    &[(SETTING_HEADER_TABLE_SIZE, u32::MAX)],
  );
  assert_eq!(client.peer_settings().header_table_size(), u32::MAX);
  let s1 = client.send_request(&get_headers(), true).expect("request");
  assert!(!extract_header_block(&drain_tx(&mut client), s1).is_empty());

  // Connection<Server> advertising u32::MAX accepts a 6-octet u32::MAX dynamic table size update.
  let mut server =
    open_server_with_limits(Limits::for_server().with_header_table_size(u32::MAX), &[]);
  assert_eq!(server.local_settings().header_table_size(), u32::MAX);
  let mut req_block = Vec::new();
  hpack_size_update(&mut req_block, u64::from(u32::MAX));
  req_block.extend_from_slice(&get_block());
  hpack_literal(&mut req_block, b"x-big-table", b"yes", true);
  let mut completed = false;
  feed_all(
    &mut server,
    &raw_headers(1, &req_block, true, true),
    |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1)) {
        completed = true;
      }
    },
  )
  .expect("server accepts u32::MAX size update");
  assert!(completed);
}

#[test]
fn connection_allows_large_outbound_header_lists_when_peer_omits_limit() {
  let large_val = vec![b'Z'; 3_600];

  // Client side: > 64 KiB request header list succeeds when peer omits SETTINGS_MAX_HEADER_LIST_SIZE.
  {
    let mut client = open_client_with_limits(
      Limits::for_client().with_max_outbound_octets(128 * 1024),
      &[],
    );
    assert_eq!(client.peer_settings().max_header_list_size(), None);

    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![
      (b":method".to_vec(), b"GET".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/".to_vec()),
    ];
    for i in 0u32..20 {
      pairs.push((format!("x-big-{i:02}").into_bytes(), large_val.clone()));
    }
    let headers = OwnedHeaders(pairs);
    let s1 = client
      .send_request(&headers, true)
      .expect("large request allowed without peer limit");
    let wire = drain_tx(&mut client);
    let frames = parse_wire_frames(&wire);
    assert!(frames.len() >= 5, "expected HEADERS + CONTINUATION frames");
    let block = extract_header_block(&wire, s1);
    assert!(block.len() > 65_536);

    let mut dec = Decoder::new(4_096).with_max_header_list_size(None);
    let decoded = decode_all(&mut dec, &block);
    assert_eq!(decoded.len(), 24);

    // Once peer advertises a 64 KiB cap, the same request is rejected.
    feed_all(
      &mut client,
      &raw_settings(&[(SETTING_MAX_HEADER_LIST_SIZE, 65_536)]),
      |_| {},
    )
    .expect("peer advertises 64 KiB limit");
    assert_eq!(
      client.send_request(&headers, true),
      Err(Error::HeaderListTooLarge)
    );
  }

  // Server side: > 64 KiB response header list succeeds when client omits SETTINGS_MAX_HEADER_LIST_SIZE.
  {
    let mut server = open_server_with_limits(
      Limits::for_server().with_max_outbound_octets(128 * 1024),
      &[],
    );
    assert_eq!(server.peer_settings().max_header_list_size(), None);
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), true, true),
      |_| {},
    )
    .expect("request");

    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![(b":status".to_vec(), b"200".to_vec())];
    for i in 0u32..20 {
      pairs.push((format!("x-resp-{i:02}").into_bytes(), large_val.clone()));
    }
    let headers = OwnedHeaders(pairs);
    server
      .send_response(sid(1), &headers, true)
      .expect("large response allowed without peer limit");
    let block = extract_header_block(&drain_tx(&mut server), sid(1));
    assert!(block.len() > 65_536);
    let mut dec = Decoder::new(4_096).with_max_header_list_size(None);
    assert_eq!(decode_all(&mut dec, &block).len(), 21);
  }
}

// =========================================================================
// Frames, Settings, Ping & Priorities (RFC 9113 §§4, 6.5, 6.7; RFC 8441; RFC 9218)
// =========================================================================

#[test]
fn frame_decode_and_connection_eof_reject_truncated_payload() {
  // Frame codec: complete 9-octet header with truncated payload -> FrameError::Truncated.
  let full_ping = raw_ping([1, 2, 3, 4, 5, 6, 7, 8], false);
  for cut in [0usize, 4, 7] {
    let err = decode_frame(&full_ping[..FRAME_HEADER_LEN + cut], DEFAULT_MAX_FRAME_SIZE)
      .expect_err("truncated PING payload");
    assert_eq!(err, FrameError::Truncated(TruncatedDetail::new(8 - cut)));
  }

  let full_data = raw_data(1, b"0123456789", false);
  assert_eq!(
    decode_frame(&full_data[..FRAME_HEADER_LEN + 3], DEFAULT_MAX_FRAME_SIZE),
    Err(FrameError::Truncated(TruncatedDetail::new(7)))
  );

  let ping_hdr = decode_header(&full_ping[..FRAME_HEADER_LEN]).expect("ping header");
  assert_eq!(
    decode_payload(ping_hdr, &[1, 2, 3, 4, 5]),
    Err(FrameError::Truncated(TruncatedDetail::new(3)))
  );

  // Connection<Server>: EOF mid-PING payload fails with PROTOCOL_ERROR.
  {
    let mut server = open_server();
    feed_all(&mut server, &full_ping[..FRAME_HEADER_LEN + 4], |_| {}).expect("partial PING");
    assert_eq!(server.inbound_state(), InboundState::InFrame);
    assert_eq!(
      server.handle_eof(),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(server.is_closed());
    assert!(has_goaway(&drain_tx(&mut server), H2Error::ProtocolError));
  }

  // Connection<Server>: EOF mid-DATA payload on an open stream fails with PROTOCOL_ERROR.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    feed_all(&mut server, &full_data[..FRAME_HEADER_LEN + 3], |_| {}).expect("partial DATA");
    assert_eq!(server.inbound_state(), InboundState::InFrame);
    assert_eq!(
      server.handle_eof(),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(has_goaway(&drain_tx(&mut server), H2Error::ProtocolError));
  }

  // Connection<Client>: EOF mid-HEADERS payload fails; completing the frame allows clean EOF.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);
    let resp = raw_headers(s1.get(), &status_200_block(), true, true);
    feed_all(&mut client, &resp[..FRAME_HEADER_LEN + 2], |_| {}).expect("partial HEADERS");
    assert_eq!(client.inbound_state(), InboundState::InFrame);
    assert_eq!(
      client.handle_eof(),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(has_goaway(&drain_tx(&mut client), H2Error::ProtocolError));
  }
  {
    let mut client = open_client();
    feed_all(&mut client, &full_ping[..FRAME_HEADER_LEN + 4], |_| {}).expect("part 1");
    assert_eq!(client.inbound_state(), InboundState::InFrame);
    feed_all(&mut client, &full_ping[FRAME_HEADER_LEN + 4..], |_| {}).expect("part 2");
    assert_eq!(client.inbound_state(), InboundState::Boundary);
    client.handle_eof().expect("clean EOF on frame boundary");
  }
}

#[test]
fn non_splittable_outbound_frame_enforces_peer_max_frame_size_boundary() {
  // Codec enforces 24-bit wire upper bound (16_777_215).
  assert!(
    FrameHeader::new(
      MAX_MAX_FRAME_SIZE,
      FrameType::Unknown(0xfe),
      Flags::EMPTY,
      StreamId::ZERO
    )
    .is_ok()
  );
  assert_eq!(
    FrameHeader::new(
      MAX_MAX_FRAME_SIZE + 1,
      FrameType::Unknown(0xfe),
      Flags::EMPTY,
      StreamId::ZERO
    ),
    Err(FrameError::PayloadTooLarge(MAX_MAX_FRAME_SIZE + 1))
  );

  // Connection::go_away at default peer SETTINGS_MAX_FRAME_SIZE (16_384).
  {
    let mut client = open_client();
    let over = vec![b'd'; (DEFAULT_MAX_FRAME_SIZE as usize) - 8 + 1];
    assert!(matches!(
      client.go_away(H2Error::NoError, &over),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());
    assert!(!client.is_going_away());

    let exact = vec![b'd'; (DEFAULT_MAX_FRAME_SIZE as usize) - 8];
    client
      .go_away(H2Error::NoError, &exact)
      .expect("exact default max_frame_size");
    let frames = parse_wire_frames(&drain_tx(&mut client));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::GoAway);
    assert_eq!(frames[0].0.length(), DEFAULT_MAX_FRAME_SIZE);
  }

  // Connection::go_away at custom peer SETTINGS_MAX_FRAME_SIZE (20_000).
  {
    let peer_max = 20_000u32;
    let mut client =
      open_client_with_limits(Limits::for_client(), &[(SETTING_MAX_FRAME_SIZE, peer_max)]);
    let over = vec![b'e'; (peer_max as usize) - 8 + 1];
    assert!(matches!(
      client.go_away(H2Error::NoError, &over),
      Err(Error::InvalidState(_))
    ));
    assert!(client.poll_transmit().is_none());

    let exact = vec![b'e'; (peer_max as usize) - 8];
    client
      .go_away(H2Error::NoError, &exact)
      .expect("exact custom max_frame_size");
    let frames = parse_wire_frames(&drain_tx(&mut client));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::GoAway);
    assert_eq!(frames[0].0.length(), peer_max);
  }

  // Server::send_whole_response (single unsplit DATA frame) rejects max + 1 and accepts exact max.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), true, true),
      |_| {},
    )
    .expect("open s1");
    let resp = SliceHeaders(&[(b":status", b"200")]);
    let max_head = max_head_len(10, 1);

    let mut called = false;
    assert_eq!(
      server.send_whole_response(sid(1), &resp, max_head, 16_385, |_| {
        called = true;
        true
      }),
      Err(Error::FlowControlBlocked)
    );
    assert!(!called);
    assert!(server.poll_transmit().is_none());

    let mut captured = Vec::new();
    server
      .send_whole_response(sid(1), &resp, max_head, 16_384, |run| {
        captured.extend_from_slice(run);
        true
      })
      .expect("exact max_frame_size whole response");
    assert!(captured.len() >= FRAME_HEADER_LEN);
    let data_hdr = decode_header(&captured[captured.len() - FRAME_HEADER_LEN..])
      .expect("decode trailing DATA header");
    assert_eq!(data_hdr.frame_type(), FrameType::Data);
    assert_eq!(data_hdr.length(), DEFAULT_MAX_FRAME_SIZE);
    assert!(data_hdr.flags().contains(Flags::END_STREAM));
  }
}

#[test]
fn unknown_extension_frames_on_nonzero_streams_are_ignored() {
  // Server: unknown frames coalesced with initial SETTINGS, on open stream, idle stream, and closed stream.
  {
    let mut server = Connection::<Server>::new(Limits::for_server());
    server.start().expect("server start");
    let _ = drain_tx(&mut server);

    let mut init = Vec::from(CLIENT_CONNECTION_PREFACE);
    init.extend_from_slice(&raw_settings(&[]));
    init.extend_from_slice(&raw_frame(0xfe, 0xff, 7, b"ext-init"));
    init.extend_from_slice(&raw_settings_ack());
    feed_all(&mut server, &init, |_| {}).expect("handshake + coalesced unknown");
    let _ = drain_tx(&mut server);
    let _ = drain_events(&mut server);
    assert!(server.peer_settings_received());
    assert!(server.stream(sid(7)).is_none());
    assert_eq!(server.last_peer_stream_id(), StreamId::ZERO);

    // Open stream 1, feed unknown on open stream 1 and missing/idle streams 99 and 2.
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    let mut ext = raw_frame(0xab, 0x55, 1, b"on-open");
    ext.extend_from_slice(&raw_frame(0xcd, 0x01, 99, b"on-idle-odd"));
    ext.extend_from_slice(&raw_frame(0xef, 0x00, 2, b"on-idle-even"));
    feed_all(&mut server, &ext, |_| {}).expect("unknown on open & idle streams");
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
    assert_eq!(
      server.stream(sid(1)).expect("s1 open").state(),
      StreamState::Open
    );
    assert!(server.stream(sid(99)).is_none());
    assert_eq!(server.last_peer_stream_id(), sid(1));

    // Stream 3 can still open (unknown frame on 99 did not advance peer stream IDs).
    feed_all(
      &mut server,
      &raw_headers(3, &get_block(), true, true),
      |_| {},
    )
    .expect("open s3");
    assert_eq!(server.last_peer_stream_id(), sid(3));

    // Close stream 1 and feed unknown frame on closed stream 1.
    feed_all(&mut server, &raw_data(1, &[], true), |_| {}).expect("end s1 remote");
    server
      .send_response(sid(1), &SliceHeaders(&[(b":status", b"200")]), true)
      .expect("resp s1");
    let _ = drain_tx(&mut server);
    assert!(server.stream(sid(1)).is_none());
    feed_all(&mut server, &raw_frame(0xfa, 0x00, 1, b"on-closed"), |_| {})
      .expect("unknown on closed stream");
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
  }

  // Client: unknown frames coalesced with initial SETTINGS, on open stream, and on missing stream.
  {
    let mut client = Connection::<Client>::new(Limits::for_client());
    client.start().expect("client start");
    let _ = drain_tx(&mut client);

    let mut init = raw_settings(&[]);
    init.extend_from_slice(&raw_frame(0xfb, 0x77, 11, b"ext-cli-init"));
    init.extend_from_slice(&raw_settings_ack());
    feed_all(&mut client, &init, |_| {}).expect("client handshake + coalesced unknown");
    let _ = drain_tx(&mut client);
    let _ = drain_events(&mut client);
    assert!(client.peer_settings_received());

    let s1 = client.send_request(&get_headers(), false).expect("s1");
    let _ = drain_tx(&mut client);
    let mut ext = raw_frame(0xbc, 0x0f, s1.get(), b"cli-open");
    ext.extend_from_slice(&raw_frame(0xde, 0x02, 55, b"cli-missing"));
    feed_all(&mut client, &ext, |_| {}).expect("client ignores unknown frames");
    assert!(drain_events(&mut client).is_empty());
    assert!(drain_tx(&mut client).is_empty());
    assert_eq!(
      client.stream(s1).expect("s1 open").state(),
      StreamState::Open
    );
  }
}

#[test]
fn zero_length_unpadded_end_stream_data_succeeds_without_consuming_window() {
  // Server receiving empty unpadded END_STREAM DATA on an open stream.
  {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    let conn_before = server.conn_recv_window_available();
    let stream_before = server
      .stream(sid(1))
      .expect("s1 active")
      .recv_window_available();

    let mut saw_empty_end = false;
    feed_all(&mut server, &raw_data(1, &[], true), |item| {
      if let InboundItem::Data(d) = item {
        assert_eq!(d.stream_id(), sid(1));
        assert!(d.payload().is_empty());
        assert!(d.end_stream());
        saw_empty_end = true;
      }
    })
    .expect("empty END_STREAM DATA succeeds");

    assert!(saw_empty_end);
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
    assert_eq!(server.conn_recv_window_available(), conn_before);
    assert_eq!(server.conn_recv_window_unconsumed(), 0);
    let view = server.stream(sid(1)).expect("s1 half-closed remote");
    assert_eq!(view.state(), StreamState::HalfClosedRemote);
    assert_eq!(view.recv_window_available(), stream_before);
    assert_eq!(view.recv_window_unconsumed(), 0);
  }

  // Client receiving empty unpadded END_STREAM DATA closes a half-closed-local stream cleanly.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);
    feed_all(
      &mut client,
      &raw_headers(s1.get(), &status_200_block(), false, true),
      |_| {},
    )
    .expect("response headers");
    let conn_before = client.conn_recv_window_available();

    let mut saw_empty_end = false;
    feed_all(&mut client, &raw_data(s1.get(), &[], true), |item| {
      if let InboundItem::Data(d) = item {
        assert_eq!(d.stream_id(), s1);
        assert!(d.payload().is_empty());
        assert!(d.end_stream());
        saw_empty_end = true;
      }
    })
    .expect("client empty END_STREAM DATA");

    assert!(saw_empty_end);
    assert!(drain_events(&mut client).is_empty());
    assert!(drain_tx(&mut client).is_empty());
    assert_eq!(client.conn_recv_window_available(), conn_before);
    assert!(client.stream(s1).is_none());
    assert_eq!(client.active_local_streams(), 0);
  }
}

#[test]
fn headers_with_priority_flag_parses_five_octets_and_rejects_short_payload() {
  let prio_bytes: [u8; 5] = [0x80, 0x00, 0x00, 0x05, 0x20]; // exclusive=true, dep=5, weight=32

  // Valid HEADERS + PRIORITY on codec, Server, and Client.
  {
    let mut payload = Vec::from(prio_bytes);
    payload.extend_from_slice(&get_block());
    let wire = raw_frame(
      0x01,
      Flags::PRIORITY | Flags::END_HEADERS | Flags::END_STREAM,
      1,
      &payload,
    );

    let (consumed, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("decode HEADERS+PRIO");
    assert_eq!(consumed, wire.len());
    let hf = raw.try_unwrap_headers().expect("HeadersFrame");
    assert_eq!(hf.priority(), Some(PrioritySpec::new(true, sid(5), 32)));
    assert_eq!(hf.fragment(), get_block().as_slice());

    let mut server = open_server();
    let mut completed = false;
    feed_all(&mut server, &wire, |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(1)) {
        completed = true;
      }
    })
    .expect("server accepts HEADERS+PRIORITY");
    assert!(completed);

    // Valid HEADERS + PADDED + PRIORITY.
    let mut padded_payload = vec![2u8]; // pad_len = 2
    padded_payload.extend_from_slice(&prio_bytes);
    padded_payload.extend_from_slice(&get_block());
    padded_payload.extend_from_slice(&[0u8, 0u8]);
    let padded_wire = raw_frame(
      0x01,
      Flags::PADDED | Flags::PRIORITY | Flags::END_HEADERS | Flags::END_STREAM,
      3,
      &padded_payload,
    );
    let mut completed_3 = false;
    feed_all(&mut server, &padded_wire, |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3)) {
        completed_3 = true;
      }
    })
    .expect("server accepts HEADERS+PADDED+PRIORITY");
    assert!(completed_3);
  }

  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);
    let mut resp_payload = Vec::from(prio_bytes);
    resp_payload.extend_from_slice(&status_200_block());
    let wire = raw_frame(
      0x01,
      Flags::PRIORITY | Flags::END_HEADERS | Flags::END_STREAM,
      s1.get(),
      &resp_payload,
    );
    let mut completed = false;
    feed_all(&mut client, &wire, |item| {
      if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s1) {
        completed = true;
      }
    })
    .expect("client accepts response HEADERS+PRIORITY");
    assert!(completed);
  }

  // Payloads shorter than 5 octets with FLAG_PRIORITY fail with FRAME_SIZE_ERROR.
  for short_len in 0usize..5 {
    let payload = &prio_bytes[..short_len];
    let wire = raw_frame(0x01, Flags::PRIORITY | Flags::END_HEADERS, 1, payload);
    assert_eq!(
      decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE),
      Err(FrameError::FrameSizeError)
    );

    let mut server = open_server();
    assert_eq!(
      feed_all(&mut server, &wire, |_| {}),
      Err(Error::Protocol(H2Error::FrameSizeError))
    );
    assert!(has_goaway(&drain_tx(&mut server), H2Error::FrameSizeError));

    let mut client = open_client();
    let _ = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);
    assert_eq!(
      feed_all(&mut client, &wire, |_| {}),
      Err(Error::Protocol(H2Error::FrameSizeError))
    );
    assert!(has_goaway(&drain_tx(&mut client), H2Error::FrameSizeError));
  }

  // FLAG_PADDED | FLAG_PRIORITY with 5-byte payload (1 pad_len + only 4 bytes < 5) -> FRAME_SIZE_ERROR.
  {
    let wire = raw_frame(
      0x01,
      Flags::PADDED | Flags::PRIORITY | Flags::END_HEADERS,
      1,
      &[0, 0, 0, 0, 0],
    );
    assert_eq!(
      decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE),
      Err(FrameError::FrameSizeError)
    );
    let mut server = open_server();
    assert_eq!(
      feed_all(&mut server, &wire, |_| {}),
      Err(Error::Protocol(H2Error::FrameSizeError))
    );
    assert!(has_goaway(&drain_tx(&mut server), H2Error::FrameSizeError));
  }
}

#[test]
fn headers_with_padded_flag_and_zero_payload_fails_with_frame_size_error() {
  for flags in [Flags::PADDED | Flags::END_HEADERS, Flags::PADDED] {
    let wire = raw_frame(0x01, flags, 1, &[]);
    assert_eq!(
      decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE),
      Err(FrameError::FrameSizeError)
    );

    let mut server = open_server();
    assert_eq!(
      feed_all(&mut server, &wire, |_| {}),
      Err(Error::Protocol(H2Error::FrameSizeError))
    );
    assert_eq!(server.fatal_error(), Some(H2Error::FrameSizeError));
    assert!(has_goaway(&drain_tx(&mut server), H2Error::FrameSizeError));

    let mut client = open_client();
    let _ = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);
    assert_eq!(
      feed_all(&mut client, &wire, |_| {}),
      Err(Error::Protocol(H2Error::FrameSizeError))
    );
    assert_eq!(client.fatal_error(), Some(H2Error::FrameSizeError));
    assert!(has_goaway(&drain_tx(&mut client), H2Error::FrameSizeError));
  }
}

#[test]
fn headers_on_stream_zero_closes_connection_and_blocks_subsequent_requests() {
  // Client receiving HEADERS on stream 0 fails with PROTOCOL_ERROR and rejects later send_request.
  {
    let mut client = open_client();
    let bad = raw_headers(0, &status_200_block(), true, true);
    assert_eq!(
      feed_all(&mut client, &bad, |_| {}),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(client.is_closed());
    assert_eq!(client.fatal_error(), Some(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut client), H2Error::ProtocolError));

    assert_eq!(
      client.send_request(&get_headers(), true),
      Err(Error::Closed)
    );
    assert!(client.poll_transmit().is_none());
    assert_eq!(client.send_ping([1; 8]), Err(Error::Closed));
  }

  // Server receiving HEADERS on stream 0 fails with PROTOCOL_ERROR and rejects later operations.
  {
    let mut server = open_server();
    let bad = raw_headers(0, &get_block(), true, true);
    assert_eq!(
      feed_all(&mut server, &bad, |_| {}),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut server), H2Error::ProtocolError));
    assert_eq!(server.send_ping([2; 8]), Err(Error::Closed));
  }
}

#[test]
fn continuation_with_mismatched_stream_id_fails_with_protocol_error() {
  let req = get_block();
  let mid = req.len() / 2;

  // Server: HEADERS(stream=1, !END_HEADERS) followed by CONTINUATION(stream=3) -> PROTOCOL_ERROR.
  for bad_stream in [3u32, 0u32] {
    let mut server = open_server();
    feed_all(
      &mut server,
      &raw_headers(1, &req[..mid], true, false),
      |_| {},
    )
    .expect("incomplete HEADERS");
    assert_eq!(server.inbound_state(), InboundState::InFieldBlock(sid(1)));

    assert_eq!(
      feed_all(
        &mut server,
        &raw_continuation(bad_stream, &req[mid..], true),
        |_| {}
      ),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert_eq!(server.fatal_error(), Some(H2Error::ProtocolError));
    assert!(has_goaway(&drain_tx(&mut server), H2Error::ProtocolError));
  }

  // Client: two open streams (1 and 3); HEADERS(1, !END_HEADERS) then CONTINUATION(3) -> PROTOCOL_ERROR.
  {
    let mut client = open_client();
    let s1 = client.send_request(&get_headers(), true).expect("s1");
    let s3 = client.send_request(&get_headers(), true).expect("s3");
    let _ = drain_tx(&mut client);
    let resp = status_200_block();
    let rmid = resp.len() / 2;

    feed_all(
      &mut client,
      &raw_headers(s1.get(), &resp[..rmid], true, false),
      |_| {},
    )
    .expect("incomplete response HEADERS");
    assert_eq!(client.inbound_state(), InboundState::InFieldBlock(s1));

    assert_eq!(
      feed_all(
        &mut client,
        &raw_continuation(s3.get(), &resp[rmid..], true),
        |_| {}
      ),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(has_goaway(&drain_tx(&mut client), H2Error::ProtocolError));
  }
}

#[test]
fn client_rejects_plaintext_http1_response_regardless_of_max_frame_size() {
  let responses: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.0 400 Bad Request\r\n\r\n",
  ];
  // "HTT" as 24-bit length is 0x485454 = 4_740_180; test both below (16_384) and above (5_000_000).
  for max_frame_size in [DEFAULT_MAX_FRAME_SIZE, 5_000_000] {
    for &http1 in responses {
      let limits = Limits::for_client()
        .with_max_frame_size(max_frame_size)
        .expect("valid max_frame_size");
      let mut client = Connection::<Client>::new(limits);
      client.start().expect("client start");
      let _ = drain_tx(&mut client);

      let err = feed_all(&mut client, http1, |_| {})
        .expect_err("plaintext HTTP/1.x must fail before SETTINGS");
      assert_eq!(err, Error::Protocol(H2Error::ProtocolError));
      assert!(client.is_closed());
      assert_eq!(client.fatal_error(), Some(H2Error::ProtocolError));
      assert!(has_goaway(&drain_tx(&mut client), H2Error::ProtocolError));
    }
  }
}

#[test]
fn incoming_pings_emit_matching_ping_acks_with_identical_payloads() {
  fn verify_role<R: Role>(mut conn: Connection<R>) {
    // Single non-ACK PING.
    let single = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    feed_all(&mut conn, &raw_ping(single, false), |_| {}).expect("single ping");
    let frames = parse_wire_frames(&drain_tx(&mut conn));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::Ping);
    assert!(frames[0].0.flags().contains(Flags::ACK));
    assert_eq!(frames[0].0.stream_id(), StreamId::ZERO);
    assert_eq!(frames[0].1, single);

    let events = drain_events(&mut conn);
    assert_eq!(events.len(), 1);
    let pe = events[0].try_unwrap_ping().expect("Ping event");
    assert!(!pe.is_ack());
    assert_eq!(pe.opaque_data(), &single);

    // Multiple distinct coalesced non-ACK PING frames.
    let batch: [[u8; 8]; 4] = [*b"alpha-01", *b"bravo-02", *b"charl-03", *b"delta-04"];
    let mut wire = Vec::new();
    for p in batch {
      wire.extend_from_slice(&raw_ping(p, false));
    }
    feed_all(&mut conn, &wire, |_| {}).expect("batch pings");

    let ack_frames = parse_wire_frames(&drain_tx(&mut conn));
    assert_eq!(ack_frames.len(), batch.len());
    for ((hdr, payload), expected) in ack_frames.iter().zip(batch) {
      assert_eq!(hdr.frame_type(), FrameType::Ping);
      assert!(hdr.flags().contains(Flags::ACK));
      assert_eq!(hdr.stream_id(), StreamId::ZERO);
      assert_eq!(*payload, expected);
    }

    let batch_events = drain_events(&mut conn);
    assert_eq!(batch_events.len(), batch.len());
    for (&ev, expected) in batch_events.iter().zip(batch) {
      let pe = ev.try_unwrap_ping().expect("Ping event");
      assert!(!pe.is_ack());
      assert_eq!(pe.opaque_data(), &expected);
    }
  }

  verify_role(open_client());
  verify_role(open_server());
}

#[test]
fn outbound_pings_match_ack_payloads_and_enforce_pending_limit() {
  fn verify_role<R: Role>(mut conn: Connection<R>) {
    let p1 = *b"ping-001";
    let p2 = *b"ping-002";
    let p3 = *b"ping-003";
    let p4 = *b"ping-004";
    let wrong = *b"wrong-99";

    conn.send_ping(p1).expect("p1");
    conn.send_ping(p2).expect("p2");
    let sent = parse_wire_frames(&drain_tx(&mut conn));
    assert_eq!(sent.len(), 2);
    for ((hdr, payload), expected) in sent.iter().zip([p1, p2]) {
      assert_eq!(hdr.frame_type(), FrameType::Ping);
      assert!(!hdr.flags().contains(Flags::ACK));
      assert_eq!(hdr.stream_id(), StreamId::ZERO);
      assert_eq!(*payload, expected);
    }

    // Pending limit (2) reached -> 3rd ping rejected with WouldBlock.
    assert_eq!(conn.send_ping(p3), Err(Error::WouldBlock));
    assert!(conn.poll_transmit().is_none());

    // Mismatched PING ACK delivers event but does NOT free a pending slot.
    feed_all(&mut conn, &raw_ping(wrong, true), |_| {}).expect("mismatched ping ack");
    let ev = conn.poll_event().expect("mismatched ack event");
    let pe = ev.try_unwrap_ping().expect("Ping event");
    assert!(pe.is_ack());
    assert_eq!(pe.opaque_data(), &wrong);
    assert_eq!(conn.send_ping(p3), Err(Error::WouldBlock));

    // Matching ACK for p2 frees exactly one slot (out-of-order match).
    feed_all(&mut conn, &raw_ping(p2, true), |_| {}).expect("ack p2");
    let ev = conn.poll_event().expect("ack p2 event");
    let pe = ev.try_unwrap_ping().expect("Ping event");
    assert!(pe.is_ack());
    assert_eq!(pe.opaque_data(), &p2);

    conn.send_ping(p3).expect("p3 after p2 ack");
    let _ = drain_tx(&mut conn);
    assert_eq!(conn.send_ping(p4), Err(Error::WouldBlock));

    // Matching ACKs for p1 and p3 free both slots.
    let mut acks = raw_ping(p1, true);
    acks.extend_from_slice(&raw_ping(p3, true));
    feed_all(&mut conn, &acks, |_| {}).expect("ack p1 and p3");
    let events = drain_events(&mut conn);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].try_unwrap_ping().expect("p1").opaque_data(), &p1);
    assert_eq!(events[1].try_unwrap_ping().expect("p3").opaque_data(), &p3);

    conn.send_ping(p4).expect("p4 after freeing slots");
    conn.send_ping(*b"ping-005").expect("p5");
  }

  verify_role(open_client_with_limits(
    Limits::for_client().with_max_pending_pings(2),
    &[],
  ));
  verify_role(open_server_with_limits(
    Limits::for_server().with_max_pending_pings(2),
    &[],
  ));
}

#[test]
fn endpoint_may_continue_sending_ping_after_peer_goaway() {
  fn verify_role<R: Role>(mut conn: Connection<R>) {
    feed_all(&mut conn, &raw_goaway(0, H2Error::NoError.code()), |_| {}).expect("peer GOAWAY");
    assert!(conn.is_going_away());
    assert_eq!(conn.peer_goaway_last_stream_id(), Some(StreamId::ZERO));
    let _ = drain_events(&mut conn);

    let p1 = *b"post-go1";
    conn.send_ping(p1).expect("send_ping after GOAWAY");
    let frames = parse_wire_frames(&drain_tx(&mut conn));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0.frame_type(), FrameType::Ping);
    assert!(!frames[0].0.flags().contains(Flags::ACK));
    assert_eq!(frames[0].1, p1);

    feed_all(&mut conn, &raw_ping(p1, true), |_| {}).expect("peer PING ACK");
    let pe = conn
      .poll_event()
      .expect("ping ack event")
      .try_unwrap_ping()
      .expect("Ping event");
    assert!(pe.is_ack());
    assert_eq!(pe.opaque_data(), &p1);

    let p2 = *b"post-go2";
    conn.send_ping(p2).expect("second send_ping after GOAWAY");
    let frames2 = parse_wire_frames(&drain_tx(&mut conn));
    assert_eq!(frames2.len(), 1);
    assert_eq!(frames2[0].1, p2);
  }

  verify_role(open_client());
  verify_role(open_server());
}

#[test]
fn valid_priority_frames_ignored_across_idle_open_closed_and_post_goaway() {
  // Server side.
  {
    let mut server = open_server();

    // Idle stream 99 depending on idle stream 101 -> ignored, does not open or advance IDs.
    feed_all(&mut server, &raw_priority(99, false, 101, 16), |_| {}).expect("PRIORITY on idle");
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
    assert!(server.stream(sid(99)).is_none());
    assert_eq!(server.last_peer_stream_id(), StreamId::ZERO);

    // Open stream 1, send PRIORITY on open stream 1 referencing uncreated dependency 55.
    feed_all(
      &mut server,
      &raw_headers(1, &get_block(), false, true),
      |_| {},
    )
    .expect("open s1");
    let win_before = server.stream(sid(1)).expect("s1").recv_window_available();
    feed_all(&mut server, &raw_priority(1, true, 55, 64), |_| {}).expect("PRIORITY on open");
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
    assert_eq!(
      server.stream(sid(1)).expect("s1").state(),
      StreamState::Open
    );
    assert_eq!(
      server.stream(sid(1)).expect("s1").recv_window_available(),
      win_before
    );
    assert!(server.stream(sid(55)).is_none());

    // HEADERS with FLAG_PRIORITY referencing uncreated dependency 77 on stream 3.
    let mut hp = vec![0x80, 0x00, 0x00, 77, 200];
    hp.extend_from_slice(&get_block());
    let mut s3_ok = false;
    feed_all(
      &mut server,
      &raw_frame(
        0x01,
        Flags::PRIORITY | Flags::END_HEADERS | Flags::END_STREAM,
        3,
        &hp,
      ),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == sid(3)) {
          s3_ok = true;
        }
      },
    )
    .expect("HEADERS+PRIORITY with uncreated dep");
    assert!(s3_ok);
    assert!(server.stream(sid(77)).is_none());
    assert_eq!(server.last_peer_stream_id(), sid(3));

    // Close stream 1 and feed PRIORITY on closed stream 1.
    feed_all(&mut server, &raw_data(1, &[], true), |_| {}).expect("end s1");
    server
      .send_response(sid(1), &SliceHeaders(&[(b":status", b"200")]), true)
      .expect("resp s1");
    let _ = drain_tx(&mut server);
    assert!(server.stream(sid(1)).is_none());
    feed_all(&mut server, &raw_priority(1, false, 0, 10), |_| {}).expect("PRIORITY on closed");
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());

    // Post-GOAWAY PRIORITY on stream 99 (above last_stream_id = 3).
    server
      .finish_graceful_shutdown()
      .expect("finish graceful shutdown");
    let _ = drain_tx(&mut server);
    feed_all(&mut server, &raw_priority(99, false, 0, 1), |_| {}).expect("PRIORITY post-GOAWAY");
    assert!(drain_events(&mut server).is_empty());
    assert!(drain_tx(&mut server).is_empty());
  }

  // Client side.
  {
    let mut client = open_client();
    feed_all(&mut client, &raw_priority(99, false, 101, 16), |_| {})
      .expect("client PRIORITY on idle");
    assert!(drain_events(&mut client).is_empty());
    assert!(drain_tx(&mut client).is_empty());

    let s1 = client.send_request(&get_headers(), true).expect("s1");
    let _ = drain_tx(&mut client);
    feed_all(&mut client, &raw_priority(s1.get(), true, 55, 32), |_| {})
      .expect("client PRIORITY on open");
    assert!(drain_events(&mut client).is_empty());

    // Response HEADERS with FLAG_PRIORITY referencing uncreated dependency 77 closes s1.
    let mut hp = vec![0x80, 0x00, 0x00, 77, 128];
    hp.extend_from_slice(&status_200_block());
    let mut completed = false;
    feed_all(
      &mut client,
      &raw_frame(
        0x01,
        Flags::PRIORITY | Flags::END_HEADERS | Flags::END_STREAM,
        s1.get(),
        &hp,
      ),
      |item| {
        if matches!(item, InboundItem::HeadersComplete(hc) if hc.stream_id() == s1) {
          completed = true;
        }
      },
    )
    .expect("client response HEADERS+PRIORITY");
    assert!(completed);
    assert!(client.stream(s1).is_none());

    // PRIORITY on closed stream 1 and after peer GOAWAY.
    feed_all(&mut client, &raw_priority(s1.get(), false, 0, 10), |_| {})
      .expect("client PRIORITY on closed");
    feed_all(&mut client, &raw_goaway(1, H2Error::NoError.code()), |_| {}).expect("peer GOAWAY");
    let _ = drain_events(&mut client);
    feed_all(&mut client, &raw_priority(99, false, 0, 5), |_| {})
      .expect("client PRIORITY post-GOAWAY");
    assert!(drain_events(&mut client).is_empty());
    assert!(drain_tx(&mut client).is_empty());
  }
}

#[test]
fn initial_settings_advertises_custom_header_table_size() {
  for table_size in [8_192u32, 512, 0] {
    let mut client =
      Connection::<Client>::new(Limits::for_client().with_header_table_size(table_size));
    client.start().expect("client start");
    let cli_wire = drain_tx(&mut client);
    let cli_params = extract_settings_params(&cli_wire, true);
    assert!(
      cli_params.contains(&Setting::new(SETTING_HEADER_TABLE_SIZE, table_size)),
      "client initial SETTINGS missing HEADER_TABLE_SIZE={table_size}: {cli_params:?}"
    );

    let mut server =
      Connection::<Server>::new(Limits::for_server().with_header_table_size(table_size));
    server.start().expect("server start");
    let srv_wire = drain_tx(&mut server);
    let srv_params = extract_settings_params(&srv_wire, false);
    assert!(
      srv_params.contains(&Setting::new(SETTING_HEADER_TABLE_SIZE, table_size)),
      "server initial SETTINGS missing HEADER_TABLE_SIZE={table_size}: {srv_params:?}"
    );

    feed_all(&mut server, &cli_wire, |_| {}).expect("server reads client initial");
    feed_all(&mut client, &srv_wire, |_| {}).expect("client reads server initial");
    assert_eq!(server.peer_settings().header_table_size(), table_size);
    assert_eq!(client.peer_settings().header_table_size(), table_size);
  }
}

#[test]
fn initial_settings_advertises_custom_max_concurrent_streams() {
  for (cli_limit, srv_limit) in [(42u32, 77u32), (0u32, 0u32)] {
    let mut client =
      Connection::<Client>::new(Limits::for_client().with_max_concurrent_streams(cli_limit));
    client.start().expect("client start");
    let cli_wire = drain_tx(&mut client);
    let cli_params = extract_settings_params(&cli_wire, true);
    assert!(
      cli_params.contains(&Setting::new(SETTING_MAX_CONCURRENT_STREAMS, cli_limit)),
      "client initial SETTINGS missing MAX_CONCURRENT_STREAMS={cli_limit}: {cli_params:?}"
    );

    let mut server =
      Connection::<Server>::new(Limits::for_server().with_max_concurrent_streams(srv_limit));
    server.start().expect("server start");
    let srv_wire = drain_tx(&mut server);
    let srv_params = extract_settings_params(&srv_wire, false);
    assert!(
      srv_params.contains(&Setting::new(SETTING_MAX_CONCURRENT_STREAMS, srv_limit)),
      "server initial SETTINGS missing MAX_CONCURRENT_STREAMS={srv_limit}: {srv_params:?}"
    );

    feed_all(&mut server, &cli_wire, |_| {}).expect("server reads client initial");
    feed_all(&mut client, &srv_wire, |_| {}).expect("client reads server initial");
    assert_eq!(
      server.peer_settings().max_concurrent_streams(),
      Some(cli_limit)
    );
    assert_eq!(
      client.peer_settings().max_concurrent_streams(),
      Some(srv_limit)
    );
  }
}

#[test]
fn initial_settings_advertises_custom_max_frame_size() {
  let cli_max = 32_768u32;
  let srv_max = 65_536u32;

  let mut client = Connection::<Client>::new(
    Limits::for_client()
      .with_max_frame_size(cli_max)
      .expect("client max frame size"),
  );
  client.start().expect("client start");
  let cli_wire = drain_tx(&mut client);
  let cli_params = extract_settings_params(&cli_wire, true);
  assert!(
    cli_params.contains(&Setting::new(SETTING_MAX_FRAME_SIZE, cli_max)),
    "client initial SETTINGS missing MAX_FRAME_SIZE={cli_max}: {cli_params:?}"
  );

  let mut server = Connection::<Server>::new(
    Limits::for_server()
      .with_max_frame_size(srv_max)
      .expect("server max frame size"),
  );
  server.start().expect("server start");
  let srv_wire = drain_tx(&mut server);
  let srv_params = extract_settings_params(&srv_wire, false);
  assert!(
    srv_params.contains(&Setting::new(SETTING_MAX_FRAME_SIZE, srv_max)),
    "server initial SETTINGS missing MAX_FRAME_SIZE={srv_max}: {srv_params:?}"
  );

  feed_all(&mut server, &cli_wire, |_| {}).expect("server reads client initial");
  feed_all(&mut client, &srv_wire, |_| {}).expect("client reads server initial");
  assert_eq!(server.peer_settings().max_frame_size(), cli_max);
  assert_eq!(client.peer_settings().max_frame_size(), srv_max);
}

#[test]
fn local_config_rejects_max_frame_size_below_rfc_minimum() {
  for invalid in [0u32, 1, 1_024, 16_383, MAX_MAX_FRAME_SIZE + 1, u32::MAX] {
    assert_eq!(
      Limits::for_client().with_max_frame_size(invalid),
      Err(FrameError::ProtocolError),
      "client Limits rejected {invalid}"
    );
    assert_eq!(
      Limits::for_server().with_max_frame_size(invalid),
      Err(FrameError::ProtocolError),
      "server Limits rejected {invalid}"
    );
    assert_eq!(
      Settings::new().with_max_frame_size(invalid),
      Err(FrameError::ProtocolError),
      "Settings rejected {invalid}"
    );
    assert_eq!(
      SettingsUpdate::new().with_max_frame_size(invalid),
      Err(FrameError::ProtocolError),
      "SettingsUpdate rejected {invalid}"
    );
  }

  for valid in [DEFAULT_MAX_FRAME_SIZE, 32_768, MAX_MAX_FRAME_SIZE] {
    assert_eq!(
      Limits::for_client()
        .with_max_frame_size(valid)
        .expect("valid client limits")
        .max_frame_size(),
      valid
    );
    assert_eq!(
      Limits::for_server()
        .with_max_frame_size(valid)
        .expect("valid server limits")
        .max_frame_size(),
      valid
    );
    assert_eq!(
      Settings::new()
        .with_max_frame_size(valid)
        .expect("valid settings")
        .max_frame_size(),
      valid
    );
    assert_eq!(
      SettingsUpdate::new()
        .with_max_frame_size(valid)
        .expect("valid update")
        .max_frame_size(),
      Some(valid)
    );
  }
}

#[test]
fn settings_validation_accepts_full_rfc_boundaries_and_unknown_ids() {
  let valid_entries: &[(u16, u32)] = &[
    // Unknown identifiers across full 16-bit space including > 0x7fff.
    (0x0000, 0),
    (0x0007, u32::MAX),
    (0x000a, 0x1234_5678),
    (0x8000, 0),
    (0x8001, u32::MAX),
    (0xffff, u32::MAX),
    // Known identifiers at exact lower and upper boundaries.
    (SETTING_HEADER_TABLE_SIZE, 0),
    (SETTING_HEADER_TABLE_SIZE, u32::MAX),
    (SETTING_ENABLE_PUSH, 0),
    (SETTING_ENABLE_PUSH, 1),
    (SETTING_MAX_CONCURRENT_STREAMS, 0),
    (SETTING_MAX_CONCURRENT_STREAMS, u32::MAX),
    (SETTING_INITIAL_WINDOW_SIZE, 0),
    (SETTING_INITIAL_WINDOW_SIZE, MAX_STREAM_ID),
    (SETTING_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE),
    (SETTING_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE),
    (SETTING_MAX_HEADER_LIST_SIZE, 0),
    (SETTING_MAX_HEADER_LIST_SIZE, u32::MAX),
    (SETTING_ENABLE_CONNECT_PROTOCOL, 0),
    (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    (SETTING_NO_RFC7540_PRIORITIES, 0),
    (SETTING_NO_RFC7540_PRIORITIES, 1),
  ];

  for &(id, value) in valid_entries {
    assert_eq!(
      Setting::new(id, value).validate(),
      Ok(()),
      "Setting ({id:#06x}, {value}) must validate"
    );
  }

  let encode_pairs = |pairs: &[(u16, u32)]| -> Vec<u8> {
    let mut payload = Vec::with_capacity(pairs.len() * 6);
    for &(id, value) in pairs {
      payload.extend_from_slice(&id.to_be_bytes());
      payload.extend_from_slice(&value.to_be_bytes());
    }
    payload
  };

  // Lower boundaries.
  let low = Settings::decode_payload(&encode_pairs(&[
    (0x8000, u32::MAX),
    (SETTING_HEADER_TABLE_SIZE, 0),
    (SETTING_ENABLE_PUSH, 0),
    (SETTING_MAX_CONCURRENT_STREAMS, 0),
    (SETTING_INITIAL_WINDOW_SIZE, 0),
    (SETTING_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE),
    (SETTING_MAX_HEADER_LIST_SIZE, 0),
    (SETTING_ENABLE_CONNECT_PROTOCOL, 0),
    (SETTING_NO_RFC7540_PRIORITIES, 0),
  ]))
  .expect("decode lower boundaries");
  assert_eq!(low.header_table_size(), 0);
  assert!(!low.enable_push());
  assert_eq!(low.max_concurrent_streams(), Some(0));
  assert_eq!(low.initial_window_size(), 0);
  assert_eq!(low.max_frame_size(), DEFAULT_MAX_FRAME_SIZE);
  assert_eq!(low.max_header_list_size(), Some(0));
  assert!(!low.enable_connect_protocol());
  assert!(!low.no_rfc7540_priorities());

  // Upper boundaries.
  let high = Settings::decode_payload(&encode_pairs(&[
    (0xffff, u32::MAX),
    (SETTING_HEADER_TABLE_SIZE, u32::MAX),
    (SETTING_ENABLE_PUSH, 1),
    (SETTING_MAX_CONCURRENT_STREAMS, u32::MAX),
    (SETTING_INITIAL_WINDOW_SIZE, MAX_STREAM_ID),
    (SETTING_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE),
    (SETTING_MAX_HEADER_LIST_SIZE, u32::MAX),
    (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    (SETTING_NO_RFC7540_PRIORITIES, 1),
  ]))
  .expect("decode upper boundaries");
  assert_eq!(high.header_table_size(), u32::MAX);
  assert!(high.enable_push());
  assert_eq!(high.max_concurrent_streams(), Some(u32::MAX));
  assert_eq!(high.initial_window_size(), MAX_STREAM_ID);
  assert_eq!(high.max_frame_size(), MAX_MAX_FRAME_SIZE);
  assert_eq!(high.max_header_list_size(), Some(u32::MAX));
  assert!(high.enable_connect_protocol());
  assert!(high.no_rfc7540_priorities());

  // Connection<Server> accepts client boundary SETTINGS including ENABLE_PUSH=1 and unknown > 0x7fff.
  let server = open_server_with_limits(
    Limits::for_server(),
    &[
      (0x8000, 0),
      (0xffff, u32::MAX),
      (SETTING_HEADER_TABLE_SIZE, u32::MAX),
      (SETTING_ENABLE_PUSH, 1),
      (SETTING_MAX_CONCURRENT_STREAMS, 0),
      (SETTING_INITIAL_WINDOW_SIZE, MAX_STREAM_ID),
      (SETTING_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE),
      (SETTING_MAX_HEADER_LIST_SIZE, 0),
      (SETTING_ENABLE_CONNECT_PROTOCOL, 0),
      (SETTING_NO_RFC7540_PRIORITIES, 1),
    ],
  );
  assert_eq!(server.peer_settings().header_table_size(), u32::MAX);
  assert!(server.peer_settings().enable_push());
  assert_eq!(server.peer_settings().max_concurrent_streams(), Some(0));
  assert_eq!(server.peer_settings().initial_window_size(), MAX_STREAM_ID);
  assert_eq!(server.peer_settings().max_frame_size(), MAX_MAX_FRAME_SIZE);
  assert_eq!(server.peer_settings().max_header_list_size(), Some(0));

  // Connection<Client> accepts server boundary SETTINGS (ENABLE_PUSH=0, ENABLE_CONNECT_PROTOCOL 0->1).
  let client = open_client_with_limits(
    Limits::for_client(),
    &[
      (0x8001, u32::MAX),
      (SETTING_HEADER_TABLE_SIZE, 0),
      (SETTING_ENABLE_PUSH, 0),
      (SETTING_MAX_CONCURRENT_STREAMS, u32::MAX),
      (SETTING_INITIAL_WINDOW_SIZE, 0),
      (SETTING_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE),
      (SETTING_MAX_HEADER_LIST_SIZE, u32::MAX),
      (SETTING_ENABLE_CONNECT_PROTOCOL, 0),
      (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    ],
  );
  assert_eq!(client.peer_settings().header_table_size(), 0);
  assert!(!client.peer_settings().enable_push());
  assert_eq!(
    client.peer_settings().max_concurrent_streams(),
    Some(u32::MAX)
  );
  assert_eq!(client.peer_settings().initial_window_size(), 0);
  assert_eq!(
    client.peer_settings().max_frame_size(),
    DEFAULT_MAX_FRAME_SIZE
  );
  assert_eq!(
    client.peer_settings().max_header_list_size(),
    Some(u32::MAX)
  );
  assert!(client.peer_settings().enable_connect_protocol());
}

#[test]
fn settings_max_frame_size_rejects_zero_and_out_of_range_values() {
  for bad in [0u32, 1, 16_383, MAX_MAX_FRAME_SIZE + 1, u32::MAX] {
    // Codec validation.
    assert_eq!(
      Setting::new(SETTING_MAX_FRAME_SIZE, bad).validate(),
      Err(FrameError::ProtocolError),
      "codec validate {bad}"
    );
    let mut payload = [0u8; 6];
    payload[..2].copy_from_slice(&SETTING_MAX_FRAME_SIZE.to_be_bytes());
    payload[2..6].copy_from_slice(&bad.to_be_bytes());
    assert_eq!(
      Settings::decode_payload(&payload),
      Err(FrameError::ProtocolError),
      "decode_payload {bad}"
    );

    // Client initial SETTINGS and post-handshake SETTINGS.
    for post_handshake in [false, true] {
      let mut client = if post_handshake {
        open_client()
      } else {
        let mut c = Connection::<Client>::new(Limits::for_client());
        c.start().expect("client start");
        let _ = drain_tx(&mut c);
        c
      };
      assert_eq!(
        feed_all(
          &mut client,
          &raw_settings(&[(SETTING_MAX_FRAME_SIZE, bad)]),
          |_| {}
        ),
        Err(Error::Protocol(H2Error::ProtocolError)),
        "client {bad} (post={post_handshake})"
      );
      assert!(client.is_closed());
      assert_eq!(client.fatal_error(), Some(H2Error::ProtocolError));
      assert_eq!(
        client.peer_settings().max_frame_size(),
        DEFAULT_MAX_FRAME_SIZE
      );
      assert!(has_goaway(&drain_tx(&mut client), H2Error::ProtocolError));
    }

    // Server initial SETTINGS and post-handshake SETTINGS.
    for post_handshake in [false, true] {
      let mut server = if post_handshake {
        open_server()
      } else {
        let mut s = Connection::<Server>::new(Limits::for_server());
        s.start().expect("server start");
        let _ = drain_tx(&mut s);
        s
      };
      let mut wire = if post_handshake {
        Vec::new()
      } else {
        Vec::from(CLIENT_CONNECTION_PREFACE)
      };
      wire.extend_from_slice(&raw_settings(&[(SETTING_MAX_FRAME_SIZE, bad)]));
      assert_eq!(
        feed_all(&mut server, &wire, |_| {}),
        Err(Error::Protocol(H2Error::ProtocolError)),
        "server {bad} (post={post_handshake})"
      );
      assert!(server.is_closed());
      assert_eq!(server.fatal_error(), Some(H2Error::ProtocolError));
      assert_eq!(
        server.peer_settings().max_frame_size(),
        DEFAULT_MAX_FRAME_SIZE
      );
      assert!(has_goaway(&drain_tx(&mut server), H2Error::ProtocolError));
    }
  }
}

#[test]
fn duplicate_header_table_size_in_single_settings_evicts_encoder_table() {
  // Client side: single SETTINGS carrying [0, 4096] evicts encoder dynamic table before restoring 4096.
  {
    let mut client = open_client();
    let mut dec = Decoder::new(4_096);
    let req = SliceHeaders(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/"),
      (b"x-cached", b"alpha"),
    ]);

    let s1 = client.send_request(&req, true).expect("req1");
    let b1 = extract_header_block(&drain_tx(&mut client), s1);
    let _ = decode_all(&mut dec, &b1);
    assert_eq!(dec.dynamic_table().len(), 2);

    // Single SETTINGS frame: 0 then 4096.
    feed_all(
      &mut client,
      &raw_settings(&[
        (SETTING_HEADER_TABLE_SIZE, 0),
        (SETTING_HEADER_TABLE_SIZE, 4_096),
      ]),
      |_| {},
    )
    .expect("duplicate table size SETTINGS");
    let _ = drain_tx(&mut client);
    assert_eq!(client.peer_settings().header_table_size(), 4_096);

    // Next request must emit SizeUpdate(0), SizeUpdate(4096), and re-encode x-cached literally.
    let s3 = client.send_request(&req, true).expect("req2");
    let b2 = extract_header_block(&drain_tx(&mut client), s3);
    assert_eq!(
      walk_hpack_wire_ops(&b2),
      [
        WireOp::SizeUpdate(0),
        WireOp::SizeUpdate(4_096),
        WireOp::Indexed(2),
        WireOp::Indexed(7),
        WireOp::LiteralIndexed(1),
        WireOp::Indexed(4),
        WireOp::LiteralIndexed(0),
      ]
    );
    assert_eq!(decode_all(&mut dec, &b2).len(), 5);
    assert_eq!(dec.dynamic_table().max_size(), 4_096);

    // Subsequent request indexes the re-inserted entries under the restored 4096 table.
    let s5 = client.send_request(&req, true).expect("req3");
    let b3 = extract_header_block(&drain_tx(&mut client), s5);
    assert_eq!(
      walk_hpack_wire_ops(&b3),
      [
        WireOp::Indexed(2),
        WireOp::Indexed(7),
        WireOp::Indexed(63),
        WireOp::Indexed(4),
        WireOp::Indexed(62),
      ]
    );
    assert_eq!(decode_all(&mut dec, &b3).len(), 5);

    // Reverse order in single SETTINGS: [4096, 0] leaves table disabled at 0.
    feed_all(
      &mut client,
      &raw_settings(&[
        (SETTING_HEADER_TABLE_SIZE, 4_096),
        (SETTING_HEADER_TABLE_SIZE, 0),
      ]),
      |_| {},
    )
    .expect("duplicate [4096, 0]");
    let _ = drain_tx(&mut client);
    assert_eq!(client.peer_settings().header_table_size(), 0);
    let s7 = client.send_request(&req, true).expect("req4");
    let b4 = extract_header_block(&drain_tx(&mut client), s7);
    assert_eq!(
      walk_hpack_wire_ops(&b4),
      [
        WireOp::SizeUpdate(0),
        WireOp::Indexed(2),
        WireOp::Indexed(7),
        WireOp::LiteralWithoutIndex(1),
        WireOp::Indexed(4),
        WireOp::LiteralWithoutIndex(0),
      ]
    );
  }

  // Server side: single SETTINGS carrying [0, 4096] evicts server encoder table.
  {
    let mut server = open_server();
    for s in [1u32, 3, 5] {
      feed_all(
        &mut server,
        &raw_headers(s, &get_block(), true, true),
        |_| {},
      )
      .expect("req");
    }
    let mut dec = Decoder::new(4_096);
    let resp = SliceHeaders(&[(b":status", b"200"), (b"x-cached", b"alpha")]);

    server.send_response(sid(1), &resp, true).expect("resp1");
    let b1 = extract_header_block(&drain_tx(&mut server), sid(1));
    assert_eq!(
      walk_hpack_wire_ops(&b1),
      [WireOp::Indexed(8), WireOp::LiteralIndexed(0)]
    );
    let _ = decode_all(&mut dec, &b1);

    feed_all(
      &mut server,
      &raw_settings(&[
        (SETTING_HEADER_TABLE_SIZE, 0),
        (SETTING_HEADER_TABLE_SIZE, 4_096),
      ]),
      |_| {},
    )
    .expect("server duplicate SETTINGS");
    let _ = drain_tx(&mut server);

    server.send_response(sid(3), &resp, true).expect("resp2");
    let b2 = extract_header_block(&drain_tx(&mut server), sid(3));
    assert_eq!(
      walk_hpack_wire_ops(&b2),
      [
        WireOp::SizeUpdate(0),
        WireOp::SizeUpdate(4_096),
        WireOp::Indexed(8),
        WireOp::LiteralIndexed(0),
      ]
    );
    let _ = decode_all(&mut dec, &b2);

    server.send_response(sid(5), &resp, true).expect("resp3");
    let b3 = extract_header_block(&drain_tx(&mut server), sid(5));
    assert_eq!(
      walk_hpack_wire_ops(&b3),
      [WireOp::Indexed(8), WireOp::Indexed(62)]
    );
    let _ = decode_all(&mut dec, &b3);
  }
}

#[test]
fn outbound_settings_defer_until_ack_and_apply_fifo_one_by_one() {
  fn verify_role<R: Role>(mut conn: Connection<R>, handshake_without_ack: &[u8]) {
    conn.start().expect("start");
    let _ = drain_tx(&mut conn);
    feed_all(&mut conn, handshake_without_ack, |_| {}).expect("peer initial SETTINGS");
    let _ = drain_tx(&mut conn);
    let _ = drain_events(&mut conn);

    // Before initial ACK arrives, local_settings stays at RFC defaults.
    assert_eq!(conn.local_settings().header_table_size(), 4_096);
    assert_eq!(conn.local_settings().max_concurrent_streams(), None);
    assert_eq!(
      conn.local_settings().max_frame_size(),
      DEFAULT_MAX_FRAME_SIZE
    );
    assert_eq!(conn.local_settings().initial_window_size(), 65_535);

    // Initial ACK activates the configured Limits snapshot.
    feed_all(&mut conn, &raw_settings_ack(), |_| {}).expect("initial ACK");
    assert_eq!(conn.poll_event(), Some(Event::SettingsAck));
    assert_eq!(conn.local_settings().header_table_size(), 2_048);
    assert_eq!(conn.local_settings().max_concurrent_streams(), Some(64));
    assert_eq!(conn.local_settings().max_frame_size(), 32_768);
    assert_eq!(conn.local_settings().initial_window_size(), 65_535);

    // Pipeline three distinct updates before any peer ACK arrives.
    conn
      .update_settings(
        SettingsUpdate::new()
          .with_max_concurrent_streams(Some(32))
          .with_initial_window_size(32_768)
          .expect("valid win"),
      )
      .expect("update 1");
    conn
      .update_settings(
        SettingsUpdate::new()
          .with_max_frame_size(24_576)
          .expect("valid frame"),
      )
      .expect("update 2");
    conn
      .update_settings(
        SettingsUpdate::new()
          .with_header_table_size(512)
          .with_max_concurrent_streams(Some(16)),
      )
      .expect("update 3");
    let _ = drain_tx(&mut conn);

    // Still unchanged before any ACK arrives.
    assert_eq!(conn.local_settings().header_table_size(), 2_048);
    assert_eq!(conn.local_settings().max_concurrent_streams(), Some(64));
    assert_eq!(conn.local_settings().max_frame_size(), 32_768);
    assert_eq!(conn.local_settings().initial_window_size(), 65_535);

    // ACK #1 applies ONLY update 1.
    feed_all(&mut conn, &raw_settings_ack(), |_| {}).expect("ACK 1");
    assert_eq!(conn.poll_event(), Some(Event::SettingsAck));
    assert_eq!(conn.local_settings().header_table_size(), 2_048);
    assert_eq!(conn.local_settings().max_concurrent_streams(), Some(32));
    assert_eq!(conn.local_settings().max_frame_size(), 32_768);
    assert_eq!(conn.local_settings().initial_window_size(), 32_768);

    // ACK #2 applies update 2 (preserving update 1, deferring update 3).
    feed_all(&mut conn, &raw_settings_ack(), |_| {}).expect("ACK 2");
    assert_eq!(conn.poll_event(), Some(Event::SettingsAck));
    assert_eq!(conn.local_settings().header_table_size(), 2_048);
    assert_eq!(conn.local_settings().max_concurrent_streams(), Some(32));
    assert_eq!(conn.local_settings().max_frame_size(), 24_576);
    assert_eq!(conn.local_settings().initial_window_size(), 32_768);

    // ACK #3 applies update 3.
    feed_all(&mut conn, &raw_settings_ack(), |_| {}).expect("ACK 3");
    assert_eq!(conn.poll_event(), Some(Event::SettingsAck));
    assert_eq!(conn.local_settings().header_table_size(), 512);
    assert_eq!(conn.local_settings().max_concurrent_streams(), Some(16));
    assert_eq!(conn.local_settings().max_frame_size(), 24_576);
    assert_eq!(conn.local_settings().initial_window_size(), 32_768);

    // Unsolicited 4th ACK fails with PROTOCOL_ERROR (FIFO queue is empty).
    assert_eq!(
      feed_all(&mut conn, &raw_settings_ack(), |_| {}),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
    assert!(has_goaway(&drain_tx(&mut conn), H2Error::ProtocolError));
  }

  let cli_limits = Limits::for_client()
    .with_header_table_size(2_048)
    .with_max_concurrent_streams(64)
    .with_max_frame_size(32_768)
    .expect("valid max frame");
  verify_role(Connection::<Client>::new(cli_limits), &raw_settings(&[]));

  let srv_limits = Limits::for_server()
    .with_header_table_size(2_048)
    .with_max_concurrent_streams(64)
    .with_max_frame_size(32_768)
    .expect("valid max frame");
  let mut srv_init = Vec::from(CLIENT_CONNECTION_PREFACE);
  srv_init.extend_from_slice(&raw_settings(&[]));
  verify_role(Connection::<Server>::new(srv_limits), &srv_init);
}

#[test]
fn subsequent_settings_omitting_max_concurrent_streams_preserves_limit() {
  let mut client =
    open_client_with_limits(Limits::for_client(), &[(SETTING_MAX_CONCURRENT_STREAMS, 2)]);
  assert_eq!(client.peer_settings().max_concurrent_streams(), Some(2));

  // Second empty SETTINGS frame omits MAX_CONCURRENT_STREAMS -> limit remains 2.
  feed_all(&mut client, &raw_settings(&[]), |_| {}).expect("empty SETTINGS");
  let _ = drain_tx(&mut client);
  let ev1 = client
    .poll_event()
    .expect("PeerSettings")
    .try_unwrap_peer_settings()
    .expect("SettingsEvent");
  assert!(!ev1.is_initial());
  assert_eq!(ev1.peer_settings().max_concurrent_streams(), Some(2));
  assert_eq!(client.peer_settings().max_concurrent_streams(), Some(2));

  // Third SETTINGS frame changing an unrelated setting also preserves limit 2.
  feed_all(
    &mut client,
    &raw_settings(&[(SETTING_MAX_FRAME_SIZE, 20_000)]),
    |_| {},
  )
  .expect("unrelated SETTINGS");
  let _ = drain_tx(&mut client);
  let _ = drain_events(&mut client);
  assert_eq!(client.peer_settings().max_frame_size(), 20_000);
  assert_eq!(client.peer_settings().max_concurrent_streams(), Some(2));

  // Concurrency enforcement still caps active local streams at 2.
  let _ = client.send_request(&get_headers(), false).expect("s1");
  let _ = client.send_request(&get_headers(), false).expect("s3");
  assert_eq!(
    client.send_request(&get_headers(), false),
    Err(Error::MaxConcurrentStreams)
  );
}

#[test]
fn client_enforces_peer_max_header_list_size_on_requests_and_trailers() {
  // Exact boundary = 222 octets (name.len() + value.len() + 32 per field):
  //   :method(7)+GET(3)+32 = 42
  //   :scheme(7)+https(5)+32 = 44
  //   :authority(10)+a.example(9)+32 = 51
  //   :path(5)+/(1)+32 = 38
  //   pseudo sum = 175
  //   x-pad(5) + 10 bytes + 32 = 47 -> 175 + 47 = 222 (raw bytes = 62)
  //   x-pad(5) + 11 bytes + 32 = 48 -> 175 + 48 = 223 (raw bytes = 63 << 222)
  let mut client =
    open_client_with_limits(Limits::for_client(), &[(SETTING_MAX_HEADER_LIST_SIZE, 222)]);

  let over_req = SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/"),
    (b"x-pad", b"0123456789a"),
  ]);
  assert_eq!(
    client.send_request(&over_req, false),
    Err(Error::HeaderListTooLarge)
  );
  assert!(client.poll_transmit().is_none());
  assert_eq!(client.active_local_streams(), 0);

  let exact_req = SliceHeaders(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"a.example"),
    (b":path", b"/"),
    (b"x-pad", b"0123456789"),
  ]);
  let s1 = client
    .send_request(&exact_req, false)
    .expect("exact 222-byte request succeeds");
  assert_eq!(s1, sid(1));
  let _ = drain_tx(&mut client);

  // Trailers: 6 short fields (each 4 + 1 + 32 = 37; 6 * 37 = 222, raw bytes = 30).
  // One extra byte in the 6th trailer (223 total, raw bytes = 31 << 222) must be rejected.
  let over_trailers = SliceHeaders(&[
    (b"x-t1", b"1"),
    (b"x-t2", b"2"),
    (b"x-t3", b"3"),
    (b"x-t4", b"4"),
    (b"x-t5", b"5"),
    (b"x-t6", b"67"),
  ]);
  assert_eq!(
    client.send_trailers(s1, &over_trailers),
    Err(Error::HeaderListTooLarge)
  );
  assert!(client.poll_transmit().is_none());
  assert_eq!(
    client.stream(s1).expect("s1 stays open").state(),
    StreamState::Open
  );

  let exact_trailers = SliceHeaders(&[
    (b"x-t1", b"1"),
    (b"x-t2", b"2"),
    (b"x-t3", b"3"),
    (b"x-t4", b"4"),
    (b"x-t5", b"5"),
    (b"x-t6", b"6"),
  ]);
  client
    .send_trailers(s1, &exact_trailers)
    .expect("exact 222-byte trailers succeed");
  assert!(!drain_tx(&mut client).is_empty());
  assert_eq!(
    client.stream(s1).expect("s1 half-closed local").state(),
    StreamState::HalfClosedLocal
  );

  // Rejected initial request did not burn stream IDs: next valid request gets stream 3.
  let s3 = client
    .send_request(&exact_req, true)
    .expect("next valid request");
  assert_eq!(s3, sid(3));
}

#[test]
fn server_rejects_enable_push_one_without_emitting_or_misaligning_ack() {
  // Case 1: pipelined enable_push(false), then rejected enable_push(true), then valid update.
  {
    let mut server = open_server();
    server
      .update_settings(SettingsUpdate::new().with_enable_push(false))
      .expect("server may send ENABLE_PUSH=0");
    let wire1 = drain_tx(&mut server);
    assert_eq!(
      extract_settings_params(&wire1, false),
      [Setting::new(SETTING_ENABLE_PUSH, 0)]
    );

    // Attempting to send ENABLE_PUSH=1 fails without emitting any frame or pending entry.
    assert!(matches!(
      server.update_settings(SettingsUpdate::new().with_enable_push(true)),
      Err(Error::InvalidState(_))
    ));
    assert!(server.poll_transmit().is_none());

    server
      .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(32)))
      .expect("subsequent valid update");
    let _ = drain_tx(&mut server);

    // Exactly two ACKs align with the two accepted updates.
    feed_all(&mut server, &raw_settings_ack(), |_| {}).expect("ACK 1");
    assert!(!server.local_settings().enable_push());
    assert_eq!(server.local_settings().max_concurrent_streams(), Some(128));

    feed_all(&mut server, &raw_settings_ack(), |_| {}).expect("ACK 2");
    assert_eq!(server.local_settings().max_concurrent_streams(), Some(32));

    // A 3rd ACK proves no phantom pending entry was queued by the rejected update.
    assert_eq!(
      feed_all(&mut server, &raw_settings_ack(), |_| {}),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
  }

  // Case 2: after ENABLE_PUSH=0 is already acknowledged, rejecting ENABLE_PUSH=1 leaves queue empty.
  {
    let mut server = open_server();
    server
      .update_settings(SettingsUpdate::new().with_enable_push(false))
      .expect("ENABLE_PUSH=0");
    let _ = drain_tx(&mut server);
    feed_all(&mut server, &raw_settings_ack(), |_| {}).expect("ACK ENABLE_PUSH=0");
    assert!(!server.local_settings().enable_push());

    assert!(matches!(
      server.update_settings(SettingsUpdate::new().with_enable_push(true)),
      Err(Error::InvalidState(_))
    ));
    assert!(server.poll_transmit().is_none());

    server
      .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(16)))
      .expect("update after rejection");
    let _ = drain_tx(&mut server);

    // Single ACK immediately applies Some(16); a second ACK fails as unsolicited.
    feed_all(&mut server, &raw_settings_ack(), |_| {}).expect("ACK Some(16)");
    assert_eq!(server.local_settings().max_concurrent_streams(), Some(16));
    assert_eq!(
      feed_all(&mut server, &raw_settings_ack(), |_| {}),
      Err(Error::Protocol(H2Error::ProtocolError))
    );
  }
}

#[test]
fn endpoint_may_continue_sending_settings_after_peer_goaway() {
  fn verify_role<R: Role>(mut conn: Connection<R>) {
    feed_all(&mut conn, &raw_goaway(0, H2Error::NoError.code()), |_| {}).expect("peer GOAWAY");
    assert!(conn.is_going_away());
    assert_eq!(conn.peer_goaway_last_stream_id(), Some(StreamId::ZERO));
    let _ = drain_events(&mut conn);

    conn
      .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(32)))
      .expect("update_settings after GOAWAY");
    let wire = drain_tx(&mut conn);
    assert_eq!(
      extract_settings_params(&wire, false),
      [Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 32)]
    );

    feed_all(&mut conn, &raw_settings_ack(), |_| {}).expect("peer SETTINGS ACK");
    assert_eq!(conn.poll_event(), Some(Event::SettingsAck));
    assert_eq!(conn.local_settings().max_concurrent_streams(), Some(32));
  }

  verify_role(open_client());
  verify_role(open_server());
}
