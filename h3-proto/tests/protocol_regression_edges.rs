//! Clean-room HTTP/3 edge-case tests covering trailer field-section limits
//! (RFC 9114 §4.2.2, RFC 9204) and mid-DATA QUIC stream truncation (RFC 9114 §7.1).
#![cfg(feature = "std")]
#![forbid(unsafe_code)]

use h3_proto::{
  Client, Connection, Error, Event, Frame, General, H3Error, Limits, Role, Server, StreamId,
  StreamKind, StreamRole, varint,
};

const CLIENT_CTRL: StreamId = StreamId::new(2);
const CLIENT_QPACK_ENC: StreamId = StreamId::new(6);
const SERVER_CTRL: StreamId = StreamId::new(3);
const SERVER_QPACK_ENC: StreamId = StreamId::new(7);

fn push_varint(out: &mut Vec<u8>, v: u64) {
  let mut tmp = [0u8; 8];
  let n = varint::encode(v, &mut tmp).expect("varint encode");
  out.extend_from_slice(&tmp[..n]);
}

fn push_frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
  push_varint(out, ty);
  push_varint(out, payload.len() as u64);
  out.extend_from_slice(payload);
}

fn push_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, high_mask: u8, value: u64) {
  let max_prefix = (1u64 << prefix_bits) - 1;
  if value < max_prefix {
    out.push(high_mask | (value as u8));
  } else {
    out.push(high_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
      out.push(((rem as u8) & 0x7f) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
}

fn encode_qpack_literal_section(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut out = vec![0x00, 0x00]; // RIC=0, Sign=0, DeltaBase=0
  for &(name, value) in fields {
    push_prefixed_int(&mut out, 3, 0x20, name.len() as u64);
    out.extend_from_slice(name);
    push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
    out.extend_from_slice(value);
  }
  out
}

fn encode_raw_headers_frame(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let qpack = encode_qpack_literal_section(fields);
  let mut frame = Vec::new();
  push_frame(&mut frame, 0x01, &qpack);
  frame
}

fn encode_settings_control(settings: &[(u64, u64)]) -> Vec<u8> {
  let mut payload = Vec::new();
  for &(id, val) in settings {
    push_varint(&mut payload, id);
    push_varint(&mut payload, val);
  }
  let mut ctrl = vec![0x00];
  push_frame(&mut ctrl, 0x04, &payload);
  ctrl
}

fn encode_qpack_set_capacity(cap: u64) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x20, cap);
  out
}

fn encode_qpack_insert_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x40, name.len() as u64);
  out.extend_from_slice(name);
  push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
  out.extend_from_slice(value);
  out
}

fn drain_local_uni<Ro: Role>(conn: &mut Connection<Ro, General>) {
  let mut next_uni = if Ro::IS_CLIENT { 2u64 } else { 3u64 };
  while let Some(kind) = conn.poll_transmit().map(|tx| tx.kind()) {
    if let StreamKind::OpenUni(role) = kind {
      conn.provide_stream(role, StreamId::new(next_uni));
      next_uni += 4;
    }
  }
}

fn start_server(limits: Limits, peer_settings: &[(u64, u64)]) -> Connection<Server, General> {
  let mut conn = Connection::<Server, General>::new(limits);
  conn.start().expect("server start");
  drain_local_uni(&mut conn);
  let ctrl = encode_settings_control(peer_settings);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(CLIENT_CTRL, &ctrl, &mut scratch)
      .expect("client SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn start_client(limits: Limits, peer_settings: &[(u64, u64)]) -> Connection<Client, General> {
  let mut conn = Connection::<Client, General>::new(limits);
  conn.start().expect("client start");
  drain_local_uni(&mut conn);
  let ctrl = encode_settings_control(peer_settings);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(SERVER_CTRL, &ctrl, &mut scratch)
      .expect("server SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn open_client_request(conn: &mut Connection<Client, General>, stream_id: StreamId, path: &str) {
  conn
    .open_request(
      stream_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
      ],
    )
    .expect("open_request");
  while conn.poll_transmit().is_some() {}
}

fn standard_post_headers() -> Vec<u8> {
  encode_raw_headers_frame(&[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/upload"),
  ])
}

fn standard_200_headers() -> Vec<u8> {
  encode_raw_headers_frame(&[(b":status", b"200")])
}

fn assert_stream_excessive_load<Ro: Role>(
  conn: &mut Connection<Ro, General>,
  stream_id: StreamId,
  bytes: &[u8],
) {
  let mut scratch = [0u8; 4096];
  let got = {
    let mut frames = conn
      .handle_stream(stream_id, bytes, &mut scratch)
      .expect("stream-scoped limit error must not fail handle_stream directly");
    let mut err = None;
    loop {
      match frames.next() {
        Ok(Some(_)) => {}
        Ok(None) => break,
        Err(e) => {
          err = Some(e);
          break;
        }
      }
    }
    err
  };
  assert_eq!(
    got,
    Some(H3Error::ExcessiveLoad),
    "expected stream-scoped H3_EXCESSIVE_LOAD on {stream_id:?}"
  );

  while let Some(ev) = conn.poll_event() {
    assert!(
      !ev.is_conn_error(),
      "trailer limit exceeded must stay stream-scoped, got {ev:?}"
    );
  }
  let mut saw_reset = false;
  while let Some(tx) = conn.poll_transmit() {
    if tx.kind()
      == (StreamKind::ResetStream {
        id: stream_id,
        code: H3Error::ExcessiveLoad.code(),
      })
    {
      saw_reset = true;
    }
  }
  assert!(
    saw_reset,
    "expected ResetStream(H3_EXCESSIVE_LOAD) for {stream_id:?}"
  );
}

fn assert_server_sibling_healthy(conn: &mut Connection<Server, General>, sibling: StreamId) {
  conn.provide_stream(StreamRole::Request, sibling);
  let req = encode_raw_headers_frame(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/sibling"),
  ]);
  let mut scratch = [0u8; 512];
  let mut frames = conn
    .handle_stream(sibling, &req, &mut scratch)
    .expect("sibling request stream must survive stream-scoped trailer error");
  assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  assert!(frames.next().expect("end").is_none());
}

fn assert_client_sibling_healthy(conn: &mut Connection<Client, General>, sibling: StreamId) {
  open_client_request(conn, sibling, "/sibling");
  let resp = standard_200_headers();
  let mut scratch = [0u8; 512];
  let mut frames = conn
    .handle_stream(sibling, &resp, &mut scratch)
    .expect("sibling response stream must survive stream-scoped trailer error");
  assert!(matches!(
    frames.next(),
    Ok(Some(Frame::Response { interim: false, .. }))
  ));
  assert!(frames.next().expect("end").is_none());
}

#[test]
fn trailing_headers_exceeding_wire_length_limit_rejected_before_buffering() {
  let limits = Limits::new().with_max_field_section(1_024, 16);

  // Server side: trailing HEADERS declares 1,025 payload octets (> 1,024), with only 4 bytes sent.
  let mut server = start_server(limits, &[]);
  let req_id = StreamId::new(0);
  server.provide_stream(StreamRole::Request, req_id);
  let mut wire = standard_post_headers();
  push_frame(&mut wire, 0x00, b"body");
  push_varint(&mut wire, 0x01); // HEADERS frame type
  push_varint(&mut wire, 1_025); // exceeds limits.bytes (1,024)
  wire.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // partial payload only
  assert_stream_excessive_load(&mut server, req_id, &wire);
  assert_server_sibling_healthy(&mut server, StreamId::new(4));

  // Client side: response trailing HEADERS declares 1,025 payload octets with only 4 bytes sent.
  let mut client = start_client(limits, &[]);
  open_client_request(&mut client, req_id, "/stream");
  let mut resp_wire = standard_200_headers();
  push_frame(&mut resp_wire, 0x00, b"ok");
  push_varint(&mut resp_wire, 0x01);
  push_varint(&mut resp_wire, 1_025);
  resp_wire.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
  assert_stream_excessive_load(&mut client, req_id, &resp_wire);
  assert_client_sibling_healthy(&mut client, StreamId::new(4));
}

#[test]
fn trailing_headers_exceeding_decoded_static_size_and_line_limits_rejected() {
  let limits = Limits::new().with_max_field_section(1_024, 16);

  // Static QPACK entry 58 (`strict-transport-security: max-age=31536000; includesubdomains; preload`)
  // encodes as a single byte `0xfa` (`11_111010`) and expands to 25 + 44 + 32 = 101 octets.
  // 11 repetitions => 13 wire bytes (<< 1,024), 11 lines (<= 16), 1,111 decoded octets (> 1,024).
  let mut static_bomb_payload = vec![0x00, 0x00];
  static_bomb_payload.extend(std::iter::repeat_n(0xfa_u8, 11));
  let mut static_bomb_frame = Vec::new();
  push_frame(&mut static_bomb_frame, 0x01, &static_bomb_payload);

  // Server receiving static-expanded trailers after DATA.
  let mut server = start_server(limits, &[]);
  let req_id = StreamId::new(0);
  server.provide_stream(StreamRole::Request, req_id);
  let mut wire = standard_post_headers();
  push_frame(&mut wire, 0x00, b"body");
  wire.extend_from_slice(&static_bomb_frame);
  assert_stream_excessive_load(&mut server, req_id, &wire);
  assert_server_sibling_healthy(&mut server, StreamId::new(4));

  // Server receiving bodyless static-expanded trailers directly after leading HEADERS.
  let mut server_bodyless = start_server(limits, &[]);
  server_bodyless.provide_stream(StreamRole::Request, req_id);
  let mut bodyless = standard_post_headers();
  bodyless.extend_from_slice(&static_bomb_frame);
  assert_stream_excessive_load(&mut server_bodyless, req_id, &bodyless);
  assert_server_sibling_healthy(&mut server_bodyless, StreamId::new(4));

  // Client receiving static-expanded response trailers.
  let mut client = start_client(limits, &[]);
  open_client_request(&mut client, req_id, "/static-trailers");
  let mut resp_wire = standard_200_headers();
  push_frame(&mut resp_wire, 0x00, b"ok");
  resp_wire.extend_from_slice(&static_bomb_frame);
  assert_stream_excessive_load(&mut client, req_id, &resp_wire);
  assert_client_sibling_healthy(&mut client, StreamId::new(4));

  // Line-count limit: 17 short literal trailers = 612 decoded octets (<= 1,024) but 17 > 16 lines.
  let many_lines = [(b"x-t".as_slice(), b"v".as_slice()); 17];
  let many_lines_frame = encode_raw_headers_frame(&many_lines);

  let mut server_lines = start_server(limits, &[]);
  server_lines.provide_stream(StreamRole::Request, req_id);
  let mut wire_lines = standard_post_headers();
  push_frame(&mut wire_lines, 0x00, b"body");
  wire_lines.extend_from_slice(&many_lines_frame);
  assert_stream_excessive_load(&mut server_lines, req_id, &wire_lines);
  assert_server_sibling_healthy(&mut server_lines, StreamId::new(4));
}

#[test]
fn trailing_headers_qpack_dynamic_table_expansion_enforces_size_and_line_limits() {
  let limits = Limits::new()
    .with_max_field_section(1_024, 16)
    .with_qpack(4_096, 4, 4_096);
  let peer_dyn = [(0x01, 4_096), (0x07, 4)];

  // Insert one 237-byte entry (`"x-big"` + 200 `'a'`s + 32 overhead) into dynamic table (abs 0).
  // With MaxTableCapacity = 4,096 => MaxEntries = 128, RIC = 1 encodes as `0x02`, Sign=0 DeltaBase=0
  // encodes as `0x00`, and pre-base relative index 0 encodes as `0x80`.
  let mut enc_big = vec![0x02]; // QPACK encoder uni stream type
  enc_big.extend_from_slice(&encode_qpack_set_capacity(4_096));
  enc_big.extend_from_slice(&encode_qpack_insert_literal(b"x-big", &[b'a'; 200]));

  // Control: 4 references = 948 decoded octets (<= 1,024) decodes cleanly as Frame::Trailers.
  let mut control_trailers = Vec::new();
  push_frame(
    &mut control_trailers,
    0x01,
    &[0x02, 0x00, 0x80, 0x80, 0x80, 0x80],
  );

  // Bomb: 5 references = 7 wire octets (<< 1,024), 5 lines (<= 16), 1,185 decoded octets (> 1,024).
  let mut bomb_trailers = Vec::new();
  push_frame(
    &mut bomb_trailers,
    0x01,
    &[0x02, 0x00, 0x80, 0x80, 0x80, 0x80, 0x80],
  );

  // Server side: positive control on stream 0, then dynamic-expanded bomb on stream 4.
  let mut server = start_server(limits, &peer_dyn);
  let mut scratch = [0u8; 4096];
  {
    let mut f = server
      .handle_stream(CLIENT_QPACK_ENC, &enc_big, &mut scratch)
      .expect("client encoder stream");
    assert!(f.next().expect("no frames").is_none());
  }

  let ok_id = StreamId::new(0);
  server.provide_stream(StreamRole::Request, ok_id);
  let mut ok_wire = standard_post_headers();
  push_frame(&mut ok_wire, 0x00, b"ok");
  ok_wire.extend_from_slice(&control_trailers);
  {
    let mut f = server
      .handle_stream(ok_id, &ok_wire, &mut scratch)
      .expect("control request with 4 dynamic trailers");
    assert!(matches!(f.next(), Ok(Some(Frame::Request(_)))));
    assert!(matches!(f.next(), Ok(Some(Frame::Data(_)))));
    let Some(Frame::Trailers(mut tr)) = f.next().expect("control trailers") else {
      panic!("expected Frame::Trailers for in-bounds dynamic trailers");
    };
    let mut count = 0usize;
    while let Some(pair) = tr.next().expect("trailer pair") {
      assert_eq!(pair.name(), "x-big");
      assert_eq!(pair.value().len(), 200);
      count += 1;
    }
    assert_eq!(count, 4);
    assert!(f.next().expect("end").is_none());
  }

  let bomb_id = StreamId::new(4);
  server.provide_stream(StreamRole::Request, bomb_id);
  let mut bomb_wire = standard_post_headers();
  push_frame(&mut bomb_wire, 0x00, b"body");
  bomb_wire.extend_from_slice(&bomb_trailers);
  assert_stream_excessive_load(&mut server, bomb_id, &bomb_wire);
  assert_server_sibling_healthy(&mut server, StreamId::new(8));

  // Client side: server sends dynamic-expanded response trailers exceeding 1,024 decoded octets.
  let mut client = start_client(limits, &peer_dyn);
  {
    let mut f = client
      .handle_stream(SERVER_QPACK_ENC, &enc_big, &mut scratch)
      .expect("server encoder stream");
    assert!(f.next().expect("no frames").is_none());
  }
  open_client_request(&mut client, StreamId::new(0), "/dyn-bomb");
  let mut resp_bomb = standard_200_headers();
  push_frame(&mut resp_bomb, 0x00, b"ok");
  resp_bomb.extend_from_slice(&bomb_trailers);
  assert_stream_excessive_load(&mut client, StreamId::new(0), &resp_bomb);
  assert_client_sibling_healthy(&mut client, StreamId::new(4));

  // Dynamic line-count limit: small 36-byte entry referenced 17 times (612 bytes <= 1,024, 17 > 16).
  let mut enc_small = vec![0x02];
  enc_small.extend_from_slice(&encode_qpack_set_capacity(4_096));
  enc_small.extend_from_slice(&encode_qpack_insert_literal(b"x-s", b"v"));

  let mut line_bomb_payload = vec![0x02, 0x00];
  line_bomb_payload.extend(std::iter::repeat_n(0x80_u8, 17));
  let mut line_bomb_frame = Vec::new();
  push_frame(&mut line_bomb_frame, 0x01, &line_bomb_payload);

  let mut server_lines = start_server(limits, &peer_dyn);
  {
    let mut f = server_lines
      .handle_stream(CLIENT_QPACK_ENC, &enc_small, &mut scratch)
      .expect("small encoder stream");
    assert!(f.next().expect("no frames").is_none());
  }
  server_lines.provide_stream(StreamRole::Request, StreamId::new(0));
  let mut wire_lines = standard_post_headers();
  push_frame(&mut wire_lines, 0x00, b"body");
  wire_lines.extend_from_slice(&line_bomb_frame);
  assert_stream_excessive_load(&mut server_lines, StreamId::new(0), &wire_lines);
  assert_server_sibling_healthy(&mut server_lines, StreamId::new(4));
}

#[test]
fn quic_fin_mid_data_frame_fails_with_frame_error_for_server_and_client() {
  let req_id = StreamId::new(0);
  let mut scratch = [0u8; 1024];

  // 1. Server: DATA frame declares 10 bytes, peer sends 4 bytes then QUIC FIN -> H3_FRAME_ERROR.
  {
    let mut server = start_server(Limits::new(), &[]);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = standard_post_headers();
    push_varint(&mut wire, 0x00); // DATA frame type
    push_varint(&mut wire, 10); // declared payload length = 10
    wire.extend_from_slice(b"part"); // only 4 of 10 bytes

    {
      let mut frames = server
        .handle_stream(req_id, &wire, &mut scratch)
        .expect("partial DATA frame must buffer cleanly before FIN");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
      let Some(Frame::Data(item)) = frames.next().expect("partial DATA payload") else {
        panic!("expected partial Frame::Data");
      };
      assert_eq!(item.payload(), b"part");
      assert!(frames.next().expect("end of available bytes").is_none());
    }
    assert_eq!(
      server.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert_eq!(
      server.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 2. Server: DATA header declares 10 bytes, 0 payload bytes delivered before FIN -> H3_FRAME_ERROR.
  {
    let mut server = start_server(Limits::new(), &[]);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = standard_post_headers();
    wire.extend_from_slice(&[0x00, 0x0a]);
    {
      let mut frames = server
        .handle_stream(req_id, &wire, &mut scratch)
        .expect("DATA header accepted");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
      assert!(frames.next().expect("no payload yet").is_none());
    }
    assert_eq!(
      server.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert_eq!(
      server.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 3. Server: truncated DATA length varint followed by FIN -> H3_FRAME_ERROR.
  {
    let mut server = start_server(Limits::new(), &[]);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = standard_post_headers();
    wire.extend_from_slice(&[0x00, 0x40]); // 2-byte varint missing second byte
    {
      let mut frames = server
        .handle_stream(req_id, &wire, &mut scratch)
        .expect("truncated DATA length varint buffered");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
      assert!(frames.next().expect("incomplete frame header").is_none());
    }
    assert_eq!(
      server.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert_eq!(
      server.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 4. Server with Content-Length: 10: mid-DATA FIN yields H3_FRAME_ERROR (not H3_MESSAGE_ERROR),
  //    whereas a complete 4-byte DATA frame followed by FIN yields stream-scoped H3_MESSAGE_ERROR.
  {
    let cl_headers = encode_raw_headers_frame(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/cl"),
      (b"content-length", b"10"),
    ]);

    let mut server_mid = start_server(Limits::new(), &[]);
    server_mid.provide_stream(StreamRole::Request, req_id);
    let mut mid_wire = cl_headers.clone();
    push_varint(&mut mid_wire, 0x00);
    push_varint(&mut mid_wire, 10);
    mid_wire.extend_from_slice(b"part");
    {
      let mut frames = server_mid
        .handle_stream(req_id, &mid_wire, &mut scratch)
        .expect("partial DATA with Content-Length");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
      assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
      assert!(frames.next().expect("end").is_none());
    }
    assert_eq!(
      server_mid.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert_eq!(
      server_mid.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );

    // Control: frame boundary is intact (4-byte DATA frame complete), short of Content-Length: 10.
    let mut server_short = start_server(Limits::new(), &[]);
    server_short.provide_stream(StreamRole::Request, req_id);
    let mut short_wire = cl_headers;
    push_frame(&mut short_wire, 0x00, b"part");
    {
      let mut frames = server_short
        .handle_stream(req_id, &short_wire, &mut scratch)
        .expect("short complete DATA");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
      assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
      assert!(frames.next().expect("end").is_none());
    }
    assert_eq!(
      server_short.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert!(server_short.poll_event().is_none());
  }

  // 5. Client receiving response: DATA declares 8 bytes, 3 delivered byte-by-byte, then FIN -> H3_FRAME_ERROR.
  {
    let mut client = start_client(Limits::new(), &[]);
    open_client_request(&mut client, req_id, "/truncated-body");
    let mut wire = standard_200_headers();
    push_varint(&mut wire, 0x00);
    push_varint(&mut wire, 8);
    wire.extend_from_slice(b"abc");

    let mut seen_resp = false;
    let mut body = Vec::new();
    for byte in &wire {
      let mut frames = client
        .handle_stream(req_id, core::slice::from_ref(byte), &mut scratch)
        .expect("1-byte chunked partial DATA");
      while let Some(frame) = frames.next().expect("frame") {
        match frame {
          Frame::Response { interim: false, .. } => seen_resp = true,
          Frame::Data(item) => body.extend_from_slice(item.payload()),
          _ => panic!("unexpected frame variant"),
        }
      }
    }
    assert!(seen_resp);
    assert_eq!(body, b"abc");
    assert_eq!(
      client.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert_eq!(
      client.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }
}
