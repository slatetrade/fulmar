//! Normative RFC 6455 and RFC 7692 tests for `websocket-proto` through the public API.

#![cfg(feature = "std")]

use core::time::Duration;
use std::collections::BTreeSet;
use websocket_proto::{
  Instant, Negotiated,
  connection::{
    Connection, ConnectionConfig, EncodeError, Event, FragmentKind, HandleError, MessageKind, role,
  },
  frame::{CloseCode, Decoded, FrameHeader, Opcode, mask},
  handshake::{
    ExtraHeaders,
    h1::{
      Accept, ClientHandshake, ClientHandshakeError, ClientOptions, ClientProgress,
      PendingClientHandshake, ServerHandshake, ServerHandshakeError, ServerProgress,
    },
  },
};

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TestInstant(u64);

impl Instant for TestInstant {
  fn checked_add_duration(self, dur: Duration) -> Option<Self> {
    let micros: u64 = dur.as_micros().try_into().ok()?;
    self.0.checked_add(micros).map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
    self.0.checked_sub(earlier.0).map(Duration::from_micros)
  }
}

struct TestRng(u64);

impl rand_core::TryRng for TestRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    let mut b = [0u8; 4];
    self.try_fill_bytes(&mut b)?;
    Ok(u32::from_le_bytes(b))
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    let mut b = [0u8; 8];
    self.try_fill_bytes(&mut b)?;
    Ok(u64::from_le_bytes(b))
  }

  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    for d in dest {
      self.0 ^= self.0 << 13;
      self.0 ^= self.0 >> 7;
      self.0 ^= self.0 << 17;
      *d = (self.0 & 0xFF) as u8;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
  Start(MessageKind, bool),
  Text(String),
  Bin(Vec<u8>),
  End,
  Ping(Vec<u8>),
  Pong(Vec<u8>),
  CloseRecv(u16, String),
  Closed(u16, bool),
}

fn server_conn(negotiated: &Negotiated) -> Connection<TestInstant, role::Server> {
  Connection::new(
    negotiated,
    ConnectionConfig::new(),
    role::Server::new(),
    TestInstant(0),
  )
}

fn client_conn(
  negotiated: &Negotiated,
  seed: u64,
) -> Connection<TestInstant, role::Client<TestRng>> {
  Connection::new(
    negotiated,
    ConnectionConfig::new(),
    role::Client::new(TestRng(seed)),
    TestInstant(0),
  )
}

fn drain<Ro: role::Role>(conn: &mut Connection<TestInstant, Ro>, wire: &[u8]) -> Vec<Ev> {
  let mut buf = wire.to_vec();
  let mut evs = conn.handle(TestInstant(0), &mut buf).unwrap();
  let mut out = Vec::new();
  while let Some(ev) = evs.next() {
    match ev {
      Event::MessageStart(s) => out.push(Ev::Start(s.kind(), s.compressed())),
      Event::TextChunk(t) => {
        let mut s = String::from(t.prefix());
        s.push_str(t.body());
        out.push(Ev::Text(s));
      }
      Event::BinaryChunk(b) => out.push(Ev::Bin(b.to_vec())),
      Event::MessageEnd => out.push(Ev::End),
      Event::Ping(p) => out.push(Ev::Ping(p.as_slice().to_vec())),
      Event::Pong(p) => out.push(Ev::Pong(p.as_slice().to_vec())),
      Event::CloseReceived(c) => out.push(Ev::CloseRecv(c.code().as_u16(), c.reason().to_owned())),
      Event::Closed(c) => out.push(Ev::Closed(c.code().as_u16(), c.clean())),
      other => panic!("unexpected event: {other:?}"),
    }
  }
  out
}

fn encode_wire_frame(
  opcode: Opcode,
  fin: bool,
  rsv1: bool,
  rsv2: bool,
  rsv3: bool,
  mask_key: Option<[u8; 4]>,
  payload: &[u8],
) -> Vec<u8> {
  let header = FrameHeader::new(opcode, payload.len() as u64)
    .with_fin(fin)
    .with_rsv1(rsv1)
    .with_rsv2(rsv2)
    .with_rsv3(rsv3)
    .with_mask(mask_key);
  let mut wire = vec![0u8; 14 + payload.len()];
  let n = header.encode(&mut wire).unwrap();
  wire.truncate(n);
  let mut body = payload.to_vec();
  if let Some(key) = mask_key {
    mask(&mut body, key, 0);
  }
  wire.extend_from_slice(&body);
  wire
}

fn decode_single_frame(wire: &[u8]) -> (FrameHeader, Vec<u8>) {
  let Decoded::Complete(dec) = FrameHeader::decode(wire).unwrap() else {
    panic!("expected complete frame header");
  };
  let header = dec.header();
  let start = dec.consumed();
  let end = start + header.payload_len() as usize;
  assert_eq!(end, wire.len(), "frame length must match slice length");
  let mut payload = wire[start..end].to_vec();
  if let Some(key) = header.mask() {
    mask(&mut payload, key, 0);
  }
  (header, payload)
}

fn drain_transmit<Ro: role::Role>(conn: &mut Connection<TestInstant, Ro>) -> Vec<Vec<u8>> {
  let mut frames = Vec::new();
  let mut out = vec![0u8; 512];
  while let Some(n) = conn.poll_transmit(TestInstant(0), &mut out).unwrap() {
    frames.push(out[..n].to_vec());
  }
  frames
}

fn valid_h1_response(client_options: ClientOptions<'_>) -> (PendingClientHandshake, String) {
  let hs = ClientHandshake::new(client_options, &mut TestRng(0x1234_5678)).unwrap();
  let mut req_buf = [0u8; 2048];
  let (req_len, pending) = hs.encode_request(&mut req_buf).unwrap();
  let mut srv = ServerHandshake::new();
  match srv.handle(&req_buf[..req_len]).unwrap() {
    ServerProgress::Upgrade(mut offer) => {
      offer.validate_accept(&Accept::new()).unwrap();
    }
    other => panic!("expected Upgrade, got {other:?}"),
  }
  let mut resp_buf = [0u8; 2048];
  let (resp_len, _) = srv
    .encode_response(&ExtraHeaders::new(), &mut resp_buf)
    .unwrap();
  let resp = String::from_utf8(resp_buf[..resp_len].to_vec()).unwrap();
  (pending, resp)
}

// =========================================================================
// RFC 6455 §5.1 & §5.3: Client masked inbound & outbound masking discipline
// =========================================================================

#[test]
fn rfc6455_s5_1_client_rejects_masked_server_frames() {
  let cases: &[(Opcode, &[u8])] = &[
    (Opcode::Text, b"hello"),
    (Opcode::Binary, &[1, 2, 3]),
    (Opcode::Ping, b"ping"),
    (Opcode::Close, &[0x03, 0xE8]),
  ];
  for &(opcode, payload) in cases {
    let mut conn = client_conn(&Negotiated::none(), 0x101);
    let wire = encode_wire_frame(
      opcode,
      true,
      false,
      false,
      false,
      Some([0x11, 0x22, 0x33, 0x44]),
      payload,
    );
    assert_eq!(
      drain(&mut conn, &wire),
      vec![Ev::Closed(CloseCode::ProtocolError.as_u16(), false)],
      "masked server frame ({opcode:?}) must fail with 1002"
    );
    assert!(conn.is_terminal());

    let tx = drain_transmit(&mut conn);
    assert_eq!(tx.len(), 1, "must queue one masked Close 1002");
    let (hdr, close_body) = decode_single_frame(&tx[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert!(hdr.mask().is_some(), "client failure Close must be masked");
    assert_eq!(close_body, 1002u16.to_be_bytes());
  }
}

#[test]
fn rfc6455_s5_1_client_masks_all_outbound_frames_with_fresh_keys_and_server_never_masks() {
  let mut client = client_conn(&Negotiated::none(), 0xDEAD_BEEF_CAFE_BABEu64);
  let mut out = [0u8; 256];
  let mut keys = BTreeSet::new();
  let mut record_client = |wire: &[u8], expected_opcode: Opcode, expected_payload: &[u8]| {
    let (hdr, payload) = decode_single_frame(wire);
    assert_eq!(hdr.opcode(), expected_opcode);
    let key = hdr.mask().expect("every client frame must carry MASK=1");
    assert!(
      keys.insert(key),
      "client must draw a fresh masking key per frame (duplicate {key:?})"
    );
    assert_eq!(payload, expected_payload);
  };

  let n = client.encode_binary(b"bin", &mut out).unwrap();
  record_client(&out[..n], Opcode::Binary, b"bin");

  let n = client
    .encode_fragment(FragmentKind::TextStart, false, b"pa", &mut out)
    .unwrap();
  record_client(&out[..n], Opcode::Text, b"pa");

  let n = client
    .encode_fragment(FragmentKind::Continue, true, b"rt", &mut out)
    .unwrap();
  record_client(&out[..n], Opcode::Continuation, b"rt");

  let n = client.encode_ping(b"p1", &mut out).unwrap();
  record_client(&out[..n], Opcode::Ping, b"p1");

  let n = client.encode_pong(b"p2", &mut out).unwrap();
  record_client(&out[..n], Opcode::Pong, b"p2");

  // Unmasked Ping from server queues a masked auto-Pong in poll_transmit.
  let srv_ping = encode_wire_frame(Opcode::Ping, true, false, false, false, None, b"echo-me");
  assert_eq!(
    drain(&mut client, &srv_ping),
    vec![Ev::Ping(b"echo-me".to_vec())]
  );
  let tx = drain_transmit(&mut client);
  assert_eq!(tx.len(), 1);
  record_client(&tx[0], Opcode::Pong, b"echo-me");

  // Outbound Close from poll_transmit is also masked with a fresh key.
  client.close(CloseCode::Normal, "bye").unwrap();
  let tx = drain_transmit(&mut client);
  assert_eq!(tx.len(), 1);
  record_client(&tx[0], Opcode::Close, b"\x03\xE8bye");
  assert_eq!(keys.len(), 7);

  // Server never masks any outbound frame.
  let mut server = server_conn(&Negotiated::none());
  let check_unmasked = |wire: &[u8], expected_opcode: Opcode, expected_payload: &[u8]| {
    let (hdr, payload) = decode_single_frame(wire);
    assert_eq!(hdr.opcode(), expected_opcode);
    assert!(hdr.mask().is_none(), "server frame must have MASK=0");
    assert_eq!(payload, expected_payload);
  };

  let n = server.encode_binary(b"bin", &mut out).unwrap();
  check_unmasked(&out[..n], Opcode::Binary, b"bin");
  let n = server
    .encode_fragment(FragmentKind::BinaryStart, false, b"a", &mut out)
    .unwrap();
  check_unmasked(&out[..n], Opcode::Binary, b"a");
  let n = server
    .encode_fragment(FragmentKind::Continue, true, b"b", &mut out)
    .unwrap();
  check_unmasked(&out[..n], Opcode::Continuation, b"b");
  let n = server.encode_ping(b"p", &mut out).unwrap();
  check_unmasked(&out[..n], Opcode::Ping, b"p");
  let n = server.encode_pong(b"q", &mut out).unwrap();
  check_unmasked(&out[..n], Opcode::Pong, b"q");

  let cli_ping = encode_wire_frame(
    Opcode::Ping,
    true,
    false,
    false,
    false,
    Some([1, 2, 3, 4]),
    b"hi",
  );
  assert_eq!(
    drain(&mut server, &cli_ping),
    vec![Ev::Ping(b"hi".to_vec())]
  );
  let tx = drain_transmit(&mut server);
  assert_eq!(tx.len(), 1);
  check_unmasked(&tx[0], Opcode::Pong, b"hi");

  server.close(CloseCode::Normal, "end").unwrap();
  let tx = drain_transmit(&mut server);
  assert_eq!(tx.len(), 1);
  check_unmasked(&tx[0], Opcode::Close, b"\x03\xE8end");
}

// =========================================================================
// RFC 6455 §5.2 & RFC 7692 §6.1: Non-zero RSV2/RSV3 and control/cont RSV1
// =========================================================================

#[test]
fn rfc6455_s5_2_nonzero_rsv2_and_rsv3_fail_1002() {
  let opcodes: &[(Opcode, &[u8])] = &[
    (Opcode::Text, b"hi"),
    (Opcode::Binary, b"hi"),
    (Opcode::Ping, b"p"),
    (Opcode::Pong, b"q"),
    (Opcode::Close, &[0x03, 0xE8]),
  ];
  let rsv_combos = [(true, false), (false, true), (true, true)];

  let mut negotiated_modes = vec![Negotiated::none()];
  #[cfg(feature = "deflate")]
  negotiated_modes.push(
    Negotiated::none().with_deflate(Some(websocket_proto::negotiation::DeflateParams::default())),
  );

  for neg in &negotiated_modes {
    for &(opcode, payload) in opcodes {
      for &(rsv2, rsv3) in &rsv_combos {
        // Server receiving masked frame with RSV2/RSV3 set.
        let mut srv = server_conn(neg);
        let wire = encode_wire_frame(
          opcode,
          true,
          false,
          rsv2,
          rsv3,
          Some([7, 8, 9, 10]),
          payload,
        );
        assert_eq!(
          drain(&mut srv, &wire),
          vec![Ev::Closed(1002, false)],
          "server must fail 1002 on {opcode:?} rsv2={rsv2} rsv3={rsv3}"
        );
        assert!(srv.is_terminal());

        // Client receiving unmasked frame with RSV2/RSV3 set.
        let mut cli = client_conn(neg, 42);
        let wire = encode_wire_frame(opcode, true, false, rsv2, rsv3, None, payload);
        assert_eq!(
          drain(&mut cli, &wire),
          vec![Ev::Closed(1002, false)],
          "client must fail 1002 on {opcode:?} rsv2={rsv2} rsv3={rsv3}"
        );
        assert!(cli.is_terminal());
      }
    }
  }
}

#[cfg(feature = "deflate")]
#[test]
fn rfc7692_s6_1_rsv1_forbidden_on_control_and_continuation_frames() {
  use websocket_proto::negotiation::DeflateParams;

  let neg = Negotiated::none().with_deflate(Some(DeflateParams::default()));

  // Control frames with RSV1=1 must fail 1002 even when permessage-deflate is negotiated.
  let controls: &[(Opcode, &[u8])] = &[
    (Opcode::Ping, b"p"),
    (Opcode::Pong, b"q"),
    (Opcode::Close, &[0x03, 0xE8]),
  ];
  for &(opcode, payload) in controls {
    let mut srv = server_conn(&neg);
    let wire = encode_wire_frame(
      opcode,
      true,
      true,
      false,
      false,
      Some([1, 2, 3, 4]),
      payload,
    );
    assert_eq!(
      drain(&mut srv, &wire),
      vec![Ev::Closed(1002, false)],
      "server must reject RSV1=1 on {opcode:?}"
    );
    assert!(srv.is_terminal());

    let mut cli = client_conn(&neg, 7);
    let wire = encode_wire_frame(opcode, true, true, false, false, None, payload);
    assert_eq!(
      drain(&mut cli, &wire),
      vec![Ev::Closed(1002, false)],
      "client must reject RSV1=1 on {opcode:?}"
    );
    assert!(cli.is_terminal());
  }

  // Continuation frames with RSV1=1 must fail 1002 after both uncompressed and compressed starts.
  for start_rsv1 in [false, true] {
    let mut srv = server_conn(&neg);
    let mut wire = encode_wire_frame(
      Opcode::Binary,
      false,
      start_rsv1,
      false,
      false,
      Some([1, 2, 3, 4]),
      &[0x00],
    );
    wire.extend(encode_wire_frame(
      Opcode::Continuation,
      true,
      true,
      false,
      false,
      Some([5, 6, 7, 8]),
      &[0x00],
    ));
    let evs = drain(&mut srv, &wire);
    assert_eq!(
      evs.last(),
      Some(&Ev::Closed(1002, false)),
      "server must reject RSV1=1 on Continuation (start_rsv1={start_rsv1})"
    );
    assert!(srv.is_terminal());

    let mut cli = client_conn(&neg, 9);
    let mut wire = encode_wire_frame(
      Opcode::Binary,
      false,
      start_rsv1,
      false,
      false,
      None,
      &[0x00],
    );
    wire.extend(encode_wire_frame(
      Opcode::Continuation,
      true,
      true,
      false,
      false,
      None,
      &[0x00],
    ));
    let evs = drain(&mut cli, &wire);
    assert_eq!(
      evs.last(),
      Some(&Ev::Closed(1002, false)),
      "client must reject RSV1=1 on Continuation (start_rsv1={start_rsv1})"
    );
    assert!(cli.is_terminal());
  }

  // Outbound plain/control/continuation frames with permessage-deflate negotiated clear RSV1-3.
  let mut srv = server_conn(&neg);
  let mut out = [0u8; 256];
  let n = srv.encode_text("plain", &mut out).unwrap();
  let (h, _) = decode_single_frame(&out[..n]);
  assert!(!h.rsv1() && !h.rsv2() && !h.rsv3());
  let n = srv.encode_ping(b"p", &mut out).unwrap();
  let (h, _) = decode_single_frame(&out[..n]);
  assert!(!h.rsv1() && !h.rsv2() && !h.rsv3());
  let n = srv.encode_pong(b"q", &mut out).unwrap();
  let (h, _) = decode_single_frame(&out[..n]);
  assert!(!h.rsv1() && !h.rsv2() && !h.rsv3());
  let n = srv
    .encode_fragment(FragmentKind::BinaryStart, false, b"a", &mut out)
    .unwrap();
  let (h, _) = decode_single_frame(&out[..n]);
  assert!(!h.rsv1() && !h.rsv2() && !h.rsv3());
  let n = srv
    .encode_fragment(FragmentKind::Continue, true, b"b", &mut out)
    .unwrap();
  let (h, _) = decode_single_frame(&out[..n]);
  assert!(!h.rsv1() && !h.rsv2() && !h.rsv3());
  srv.close(CloseCode::Normal, "").unwrap();
  let tx = drain_transmit(&mut srv);
  let (h, _) = decode_single_frame(&tx[0]);
  assert!(!h.rsv1() && !h.rsv2() && !h.rsv3());
}

// =========================================================================
// RFC 6455 §5.2: Non-canonical extended lengths and MSB=1 through Connection
// =========================================================================

#[test]
fn rfc6455_s5_2_non_canonical_lengths_and_msb_set_fail_1002_through_connection() {
  // Server-bound (masked) illegal frame headers.
  let masked_bad: &[(&str, Vec<u8>)] = &[
    (
      "non-canonical 16-bit len=125",
      vec![0x82, 0x80 | 126, 0x00, 125, 1, 2, 3, 4],
    ),
    (
      "non-canonical 64-bit len=65535",
      vec![0x82, 0x80 | 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 1, 2, 3, 4],
    ),
    (
      "64-bit MSB=1",
      vec![0x82, 0x80 | 127, 0x80, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4],
    ),
  ];

  for (label, wire) in masked_bad {
    // Whole buffer.
    let mut srv = server_conn(&Negotiated::none());
    assert_eq!(
      drain(&mut srv, wire),
      vec![Ev::Closed(1002, false)],
      "{label} (whole)"
    );
    assert!(srv.is_terminal());
    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1);
    let (hdr, body) = decode_single_frame(&tx[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert_eq!(body, 1002u16.to_be_bytes());

    // Byte-by-byte streaming.
    let mut srv = server_conn(&Negotiated::none());
    let mut got = Vec::new();
    for &b in wire {
      if srv.is_terminal() {
        break;
      }
      got.extend(drain(&mut srv, &[b]));
    }
    assert_eq!(
      got,
      vec![Ev::Closed(1002, false)],
      "{label} (1-byte chunks)"
    );
    assert!(srv.is_terminal());
  }

  // Client-bound (unmasked) illegal frame headers.
  let unmasked_bad: &[(&str, Vec<u8>)] = &[
    ("unmasked non-canonical 16-bit", vec![0x82, 126, 0x00, 125]),
    (
      "unmasked non-canonical 64-bit",
      vec![0x82, 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF],
    ),
    (
      "unmasked 64-bit MSB=1",
      vec![0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1],
    ),
  ];

  for (label, wire) in unmasked_bad {
    let mut cli = client_conn(&Negotiated::none(), 11);
    assert_eq!(
      drain(&mut cli, wire),
      vec![Ev::Closed(1002, false)],
      "{label}"
    );
    assert!(cli.is_terminal());
  }
}

// =========================================================================
// RFC 6455 §7.1.7: Stop processing remaining bytes in same buffer on failure
// =========================================================================

#[test]
fn rfc6455_s7_1_7_stops_processing_same_buffer_after_protocol_failure() {
  let trailing = {
    let mut tail = encode_wire_frame(
      Opcode::Text,
      true,
      false,
      false,
      false,
      Some([1, 2, 3, 4]),
      b"must-not-deliver",
    );
    tail.extend(encode_wire_frame(
      Opcode::Ping,
      true,
      false,
      false,
      false,
      Some([5, 6, 7, 8]),
      b"must-not-pong",
    ));
    tail.extend(encode_wire_frame(
      Opcode::Close,
      true,
      false,
      false,
      false,
      Some([9, 10, 11, 12]),
      &[0x03, 0xE8],
    ));
    tail
  };

  let cases: &[(&str, Vec<u8>, u16, u64)] = &[
    (
      "reserved opcode 0x3",
      encode_wire_frame(
        Opcode::Reserved(0x3),
        true,
        false,
        false,
        false,
        Some([2, 3, 4, 5]),
        b"",
      ),
      1002,
      1024,
    ),
    (
      "unmasked client frame",
      encode_wire_frame(Opcode::Text, true, false, false, false, None, b"hi"),
      1002,
      1024,
    ),
    (
      "invalid UTF-8 text",
      encode_wire_frame(
        Opcode::Text,
        true,
        false,
        false,
        false,
        Some([3, 4, 5, 6]),
        &[0xFF, 0xFE],
      ),
      1007,
      1024,
    ),
    (
      "oversized frame payload",
      encode_wire_frame(
        Opcode::Binary,
        true,
        false,
        false,
        false,
        Some([4, 5, 6, 7]),
        &[0xAA; 16],
      ),
      1009,
      8,
    ),
  ];

  for (label, failing, expected_code, max_frame) in cases {
    let mut conn = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::new().with_max_frame_payload(*max_frame),
      role::Server::new(),
      TestInstant(0),
    );
    let mut combined = failing.clone();
    combined.extend_from_slice(&trailing);
    let evs = drain(&mut conn, &combined);
    assert_eq!(
      evs.last(),
      Some(&Ev::Closed(*expected_code, false)),
      "{label}: must terminate with {expected_code}"
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Ev::Ping(_) | Ev::CloseRecv(_, _) | Ev::Text(_))),
      "{label}: trailing frames in same buffer must not be processed, got {evs:?}"
    );
    assert!(conn.is_terminal());

    let tx = drain_transmit(&mut conn);
    assert_eq!(
      tx.len(),
      1,
      "{label}: only the single failure Close may be queued"
    );
    let (hdr, body) = decode_single_frame(&tx[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert_eq!(body, expected_code.to_be_bytes());

    let mut extra = [0u8; 4];
    assert!(matches!(
      conn.handle(TestInstant(0), &mut extra),
      Err(HandleError::Terminal)
    ));
  }
}

// =========================================================================
// RFC 6455 §7.4.1 & §5.5.1: Full close-code matrix, reason cap, empty echo
// =========================================================================

#[test]
fn rfc6455_s7_4_1_forbidden_and_valid_close_codes_and_reason_length() {
  let forbidden_codes = [
    CloseCode::NoStatusReceived,
    CloseCode::AbnormalClosure,
    CloseCode::TlsHandshake,
    CloseCode::Other(1004),
    CloseCode::Other(0),
    CloseCode::Other(999),
    CloseCode::Other(1016),
    CloseCode::Other(2999),
    CloseCode::Other(5000),
    CloseCode::Other(65535),
  ];

  // Outbound Connection::close rejects every forbidden code and 124-byte reason.
  let mut conn = server_conn(&Negotiated::none());
  for code in forbidden_codes {
    assert!(
      matches!(conn.close(code, ""), Err(EncodeError::InvalidCloseCode)),
      "outbound close must reject {code:?}"
    );
  }
  let reason_124 = "r".repeat(124);
  assert!(matches!(
    conn.close(CloseCode::Normal, &reason_124),
    Err(EncodeError::ReasonTooLong)
  ));

  // Valid outbound codes and 123-byte reason succeed.
  let reason_123 = "r".repeat(123);
  for code in [
    CloseCode::Normal,
    CloseCode::GoingAway,
    CloseCode::Other(3000),
    CloseCode::Other(4999),
  ] {
    let mut c = server_conn(&Negotiated::none());
    c.close(code, &reason_123).unwrap();
    let tx = drain_transmit(&mut c);
    assert_eq!(tx.len(), 1);
    let (hdr, body) = decode_single_frame(&tx[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert_eq!(&body[..2], &code.as_u16().to_be_bytes());
    assert_eq!(&body[2..], reason_123.as_bytes());
  }

  // Inbound wire Close with forbidden codes fails with 1002.
  for code in forbidden_codes {
    let mut srv = server_conn(&Negotiated::none());
    let wire = encode_wire_frame(
      Opcode::Close,
      true,
      false,
      false,
      false,
      Some([1, 2, 3, 4]),
      &code.as_u16().to_be_bytes(),
    );
    assert_eq!(
      drain(&mut srv, &wire),
      vec![Ev::Closed(1002, false)],
      "inbound close code {} must fail 1002",
      code.as_u16()
    );
    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1);
    let (_, body) = decode_single_frame(&tx[0]);
    assert_eq!(body, 1002u16.to_be_bytes());
  }

  // Valid inbound Close codes echo back the exact received code.
  for code in [1001u16, 3000, 4999] {
    let mut srv = server_conn(&Negotiated::none());
    let wire = encode_wire_frame(
      Opcode::Close,
      true,
      false,
      false,
      false,
      Some([5, 6, 7, 8]),
      &code.to_be_bytes(),
    );
    assert_eq!(
      drain(&mut srv, &wire),
      vec![Ev::CloseRecv(code, String::new()), Ev::Closed(code, true)]
    );
    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1);
    let (hdr, body) = decode_single_frame(&tx[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert_eq!(body, code.to_be_bytes());
  }

  // Empty inbound Close yields NoStatusReceived (1005) locally but echoes 1000 on the wire.
  let mut srv = server_conn(&Negotiated::none());
  let empty_close = encode_wire_frame(
    Opcode::Close,
    true,
    false,
    false,
    false,
    Some([9, 10, 11, 12]),
    b"",
  );
  assert_eq!(
    drain(&mut srv, &empty_close),
    vec![Ev::CloseRecv(1005, String::new()), Ev::Closed(1005, true)]
  );
  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (hdr, body) = decode_single_frame(&tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Close);
  assert_eq!(
    body,
    1000u16.to_be_bytes(),
    "empty peer Close must be echoed with 1000, never 1005"
  );
}

// =========================================================================
// RFC 7692 §7.2 & §6.1: Client deflate context takeover, reset, UTF-8, empty
// =========================================================================

#[cfg(feature = "deflate")]
#[test]
fn rfc7692_s7_2_client_outbound_no_context_takeover_and_inbound_takeover_vs_reset() {
  use websocket_proto::negotiation::{DeflateOffer, parse_deflate_response};

  let phrase = "the quick brown fox jumps over the lazy dog 0123456789 ";
  let msg1 = phrase.repeat(4);
  let msg2 = format!("{}{}", phrase.repeat(4), "tail");

  // 1. Outbound client_no_context_takeover = true: message 2 inflates on a fresh server alone.
  let offer_reset = DeflateOffer::new().with_client_no_context_takeover(true);
  let params_reset = parse_deflate_response(
    [b"permessage-deflate; client_no_context_takeover".as_slice()],
    &offer_reset,
  )
  .unwrap();
  assert!(params_reset.client_no_context_takeover());
  let neg_reset = Negotiated::none().with_deflate(Some(params_reset));

  let mut cli_reset = client_conn(&neg_reset, 0xA1);
  let mut w1 = vec![0u8; 4096];
  let n1 = cli_reset.encode_text_compressed(&msg1, &mut w1).unwrap();
  w1.truncate(n1);
  let (hdr1, _) = decode_single_frame(&w1);
  assert!(hdr1.rsv1() && hdr1.mask().is_some());

  let mut w2 = vec![0u8; 4096];
  let n2 = cli_reset.encode_text_compressed(&msg2, &mut w2).unwrap();
  w2.truncate(n2);
  let (hdr2, _) = decode_single_frame(&w2);
  assert!(hdr2.rsv1() && hdr2.mask().is_some());
  assert_ne!(hdr1.mask(), hdr2.mask());

  // Fresh server that never saw message 1 decodes message 2 cleanly.
  let mut fresh_srv = server_conn(&neg_reset);
  let evs = drain(&mut fresh_srv, &w2);
  let text: String = evs
    .iter()
    .filter_map(|e| match e {
      Ev::Text(s) => Some(s.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(text, msg2);

  // Control: with client_no_context_takeover = false, message 2 back-references message 1
  // and fails 1007 on a fresh server that never saw message 1.
  let params_takeover =
    parse_deflate_response([b"permessage-deflate".as_slice()], &DeflateOffer::new()).unwrap();
  assert!(!params_takeover.client_no_context_takeover());
  let neg_takeover = Negotiated::none().with_deflate(Some(params_takeover));
  let mut cli_takeover = client_conn(&neg_takeover, 0xA2);
  let mut tw1 = vec![0u8; 4096];
  let _ = cli_takeover
    .encode_text_compressed(&msg1, &mut tw1)
    .unwrap();
  let mut tw2 = vec![0u8; 4096];
  let tn2 = cli_takeover
    .encode_text_compressed(&msg2, &mut tw2)
    .unwrap();
  tw2.truncate(tn2);
  let mut fresh_srv_ctrl = server_conn(&neg_takeover);
  assert_eq!(
    drain(&mut fresh_srv_ctrl, &tw2).last(),
    Some(&Ev::Closed(1007, false)),
    "control: context-takeover message 2 must require message 1's window"
  );

  // 2. Client-role inbound: server compresses two messages with context takeover.
  let mut srv_takeover = server_conn(&neg_takeover);
  let mut sw1 = vec![0u8; 4096];
  let sn1 = srv_takeover
    .encode_text_compressed(&msg1, &mut sw1)
    .unwrap();
  sw1.truncate(sn1);
  let mut sw2 = vec![0u8; 4096];
  let sn2 = srv_takeover
    .encode_text_compressed(&msg2, &mut sw2)
    .unwrap();
  sw2.truncate(sn2);

  // Client with server_no_context_takeover = false retains window and inflates both.
  let mut cli_keep = client_conn(&neg_takeover, 0xB1);
  let _ = drain(&mut cli_keep, &sw1);
  let evs2 = drain(&mut cli_keep, &sw2);
  let got2: String = evs2
    .iter()
    .filter_map(|e| match e {
      Ev::Text(s) => Some(s.as_str()),
      _ => None,
    })
    .collect();
  assert_eq!(got2, msg2);

  // Client with server_no_context_takeover = true resets after message 1 and fails 1007 on msg2.
  let params_srv_reset = parse_deflate_response(
    [b"permessage-deflate; server_no_context_takeover".as_slice()],
    &DeflateOffer::new().with_server_no_context_takeover(true),
  )
  .unwrap();
  assert!(params_srv_reset.server_no_context_takeover());
  let mut cli_srv_reset = client_conn(
    &Negotiated::none().with_deflate(Some(params_srv_reset)),
    0xB2,
  );
  let evs1 = drain(&mut cli_srv_reset, &sw1);
  assert!(evs1.contains(&Ev::End));
  assert_eq!(
    drain(&mut cli_srv_reset, &sw2).last(),
    Some(&Ev::Closed(1007, false)),
    "client with server_no_context_takeover=true must reset inflater between messages"
  );
}

#[cfg(feature = "deflate")]
#[test]
fn rfc7692_s6_1_decompressed_invalid_utf8_fails_1007_and_empty_compressed_strips_tail() {
  use websocket_proto::negotiation::DeflateParams;

  let neg = Negotiated::none().with_deflate(Some(DeflateParams::default()));

  // Valid DEFLATE payload whose decompressed bytes are invalid UTF-8: succeeds as Binary, fails 1007 as Text.
  let mut sender = server_conn(&neg);
  let mut bin_wire = vec![0u8; 256];
  let n = sender
    .encode_binary_compressed(&[0xFF, 0xFE, 0x80], &mut bin_wire)
    .unwrap();
  bin_wire.truncate(n);
  assert_eq!(bin_wire[0], 0xC2, "FIN=1, RSV1=1, Binary");

  let mut cli_bin = client_conn(&neg, 0xC1);
  assert_eq!(
    drain(&mut cli_bin, &bin_wire),
    vec![
      Ev::Start(MessageKind::Binary, true),
      Ev::Bin(vec![0xFF, 0xFE, 0x80]),
      Ev::End,
    ]
  );

  // Flip opcode nibble from Binary (0x2) to Text (0x1) while keeping valid DEFLATE bytes.
  let mut text_wire = bin_wire.clone();
  text_wire[0] = 0xC1;
  let mut cli_text = client_conn(&neg, 0xC2);
  assert_eq!(
    drain(&mut cli_text, &text_wire).last(),
    Some(&Ev::Closed(1007, false)),
    "compressed Text inflating to invalid UTF-8 must fail 1007"
  );

  // Empty compressed sends strip trailing 00 00 FF FF (emitting [0x00]) and round-trip cleanly.
  let mut srv = server_conn(&neg);
  let mut cli = client_conn(&neg, 0xC3);
  let mut out = vec![0u8; 256];

  let n = srv.encode_text_compressed("", &mut out).unwrap();
  let (hdr, body) = decode_single_frame(&out[..n]);
  assert!(hdr.rsv1() && hdr.opcode() == Opcode::Text);
  assert_eq!(
    body,
    &[0x00],
    "empty compressed message must strip 00 00 FF FF tail"
  );
  assert_eq!(
    drain(&mut cli, &out[..n]),
    vec![Ev::Start(MessageKind::Text, true), Ev::End]
  );

  let n = cli.encode_binary_compressed(&[], &mut out).unwrap();
  let (hdr, body) = decode_single_frame(&out[..n]);
  assert!(hdr.rsv1() && hdr.opcode() == Opcode::Binary && hdr.mask().is_some());
  assert_eq!(
    body,
    &[0x00],
    "client empty compressed binary must strip tail"
  );
  assert_eq!(
    drain(&mut srv, &out[..n]),
    vec![Ev::Start(MessageKind::Binary, true), Ev::End]
  );
}

// =========================================================================
// RFC 7692 §7: Server offer-decline matrix & client handshake response failures
// =========================================================================

#[cfg(feature = "deflate")]
#[test]
fn rfc7692_s7_server_offer_decline_matrix_and_client_max_window_bits_omission() {
  use websocket_proto::negotiation::{
    MAX_EXTENSION_VALUE_BYTES, ServerDeflateConfig, accept_deflate_offer,
  };

  let cfg = ServerDeflateConfig::new();
  let declined_offers: &[&[u8]] = &[
    b"permessage-deflate; server_no_context_takeover; server_no_context_takeover",
    b"permessage-deflate; client_no_context_takeover; client_no_context_takeover",
    b"permessage-deflate; client_max_window_bits; client_max_window_bits=10",
    b"permessage-deflate; server_max_window_bits=15; server_max_window_bits=15",
    b"permessage-deflate; server_no_context_takeover=1",
    b"permessage-deflate; client_no_context_takeover=1",
    b"permessage-deflate; server_max_window_bits",
    b"permessage-deflate; server_max_window_bits=08",
    b"permessage-deflate; server_max_window_bits=7",
    b"permessage-deflate; server_max_window_bits=16",
    b"permessage-deflate; server_max_window_bits=10",
    b"permessage-deflate; client_max_window_bits=08",
    b"permessage-deflate; client_max_window_bits=7",
    b"permessage-deflate; client_max_window_bits=16",
    b"permessage-deflate; client_max_window_bits=abc",
  ];

  for &offer in declined_offers {
    assert!(
      accept_deflate_offer([offer], &cfg).is_none(),
      "server must decline {}",
      core::str::from_utf8(offer).unwrap()
    );
    // Followed by a valid fallback offer, the server picks the fallback.
    let mut with_fallback = offer.to_vec();
    with_fallback.extend_from_slice(b", permessage-deflate");
    assert!(
      accept_deflate_offer([with_fallback.as_slice()], &cfg).is_some(),
      "server must fall back past declined offer {}",
      core::str::from_utf8(offer).unwrap()
    );
  }

  // ServerHandshake declines unsupported-but-well-formed offer without failing 400 and omits header.
  let raw_req = b"GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=10\r\n\r\n";
  let mut srv = ServerHandshake::new();
  match srv.handle(raw_req).unwrap() {
    ServerProgress::Upgrade(mut offer) => {
      assert!(accept_deflate_offer(offer.request().extensions(), &cfg).is_none());
      offer.validate_accept(&Accept::new()).unwrap();
    }
    other => panic!("expected Upgrade on declined deflate offer, got {other:?}"),
  }
  let mut resp_buf = [0u8; 1024];
  let (n, negotiated) = srv
    .encode_response(&ExtraHeaders::new(), &mut resp_buf)
    .unwrap();
  assert!(negotiated.deflate().is_none());
  let resp_text = core::str::from_utf8(&resp_buf[..n]).unwrap();
  assert!(
    !resp_text.contains("Sec-WebSocket-Extensions"),
    "{resp_text}"
  );

  // RFC 7692 §7.1.2.2 omission rule: bare permessage-deflate omits client_max_window_bits;
  // offering client_max_window_bits=10 echoes it.
  let mut ext_buf = [0u8; MAX_EXTENSION_VALUE_BYTES];
  let (_, resp_bare) = accept_deflate_offer([b"permessage-deflate".as_slice()], &cfg).unwrap();
  let n = resp_bare.write(&mut ext_buf).unwrap();
  let s_bare = core::str::from_utf8(&ext_buf[..n]).unwrap();
  assert!(
    !s_bare.contains("client_max_window_bits"),
    "server must not emit client_max_window_bits when absent from offer: {s_bare}"
  );

  let (_, resp_capped) = accept_deflate_offer(
    [b"permessage-deflate; client_max_window_bits=10".as_slice()],
    &cfg,
  )
  .unwrap();
  let n = resp_capped.write(&mut ext_buf).unwrap();
  let s_capped = core::str::from_utf8(&ext_buf[..n]).unwrap();
  assert!(
    s_capped.contains("client_max_window_bits=10"),
    "expected echoed client_max_window_bits=10, got {s_capped}"
  );
}

#[cfg(feature = "deflate")]
#[test]
fn rfc7692_s7_client_handshakes_reject_all_invalid_deflate_responses() {
  use websocket_proto::{
    handshake::connect::{ConnectRequest, ConnectResponseError, Scheme, validate_connect_response},
    negotiation::DeflateOffer,
  };

  let cases: &[(&str, DeflateOffer, &str)] = &[
    (
      "valueless client_max_window_bits in response",
      DeflateOffer::new(),
      "permessage-deflate; client_max_window_bits",
    ),
    (
      "unoffered client_max_window_bits in response",
      DeflateOffer::new().without_client_max_window_bits(),
      "permessage-deflate; client_max_window_bits=12",
    ),
    (
      "exceeded server_max_window_bits in response",
      DeflateOffer::new().with_server_max_window_bits(Some(10)),
      "permessage-deflate; server_max_window_bits=12",
    ),
    (
      "omitted requested server_no_context_takeover",
      DeflateOffer::new().with_server_no_context_takeover(true),
      "permessage-deflate",
    ),
    (
      "duplicate parameter in response",
      DeflateOffer::new(),
      "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
    ),
    (
      "leading zero window bits in response",
      DeflateOffer::new(),
      "permessage-deflate; client_max_window_bits=08",
    ),
    (
      "below-range window bits 7 in response",
      DeflateOffer::new(),
      "permessage-deflate; server_max_window_bits=7",
    ),
    (
      "above-range window bits 16 in response",
      DeflateOffer::new(),
      "permessage-deflate; server_max_window_bits=16",
    ),
  ];

  for &(label, offer, ext_header) in cases {
    // H1 client handshake fails on invalid deflate response.
    let (mut pending, base_resp) =
      valid_h1_response(ClientOptions::new("h", "/").with_deflate(offer));
    let injected = base_resp.replacen(
      "\r\n\r\n",
      &format!("\r\nSec-WebSocket-Extensions: {ext_header}\r\n\r\n"),
      1,
    );
    assert!(
      matches!(
        pending.handle(injected.as_bytes()),
        Err(ClientHandshakeError::Negotiation(_))
      ),
      "H1 client must reject {label}"
    );

    // Extended CONNECT response validation fails on the same response.
    let req = ConnectRequest::new(Scheme::Https, "h", "/").with_deflate(offer);
    let resp_headers = [("sec-websocket-extensions", ext_header)];
    assert!(
      matches!(
        validate_connect_response(&resp_headers, &req),
        Err(ConnectResponseError::Negotiation(_))
      ),
      "Extended CONNECT client must reject {label}"
    );
  }
}

// =========================================================================
// RFC 6455 §4.1 & §4.2.1: H1 101 Connection/Upgrade/OWS and distinct nonces
// =========================================================================

#[test]
fn rfc6455_s4_h1_client_101_connection_upgrade_ows_and_distinct_nonces() {
  // Missing Connection, wrong Connection, and missing Upgrade on 101 must fail.
  for (label, from, to) in [
    ("missing Connection", "Connection: Upgrade\r\n", ""),
    (
      "Connection without Upgrade",
      "Connection: Upgrade\r\n",
      "Connection: keep-alive\r\n",
    ),
    ("missing Upgrade", "Upgrade: websocket\r\n", ""),
  ] {
    let (mut pending, resp) = valid_h1_response(ClientOptions::new("h", "/"));
    let mutated = resp.replace(from, to);
    assert!(
      pending.handle(mutated.as_bytes()).is_err(),
      "101 with {label} must fail"
    );
  }

  // Case-insensitive Upgrade / Connection and OWS around Sec-WebSocket-Accept must succeed.
  let (mut pending, resp) = valid_h1_response(ClientOptions::new("h", "/"));
  let mutated = resp
    .replace("Upgrade: websocket\r\n", "Upgrade: WEBSOCKET\r\n")
    .replace(
      "Connection: Upgrade\r\n",
      "Connection: keep-alive, UPGRADE\r\n",
    )
    .replace("Sec-WebSocket-Accept: ", "Sec-WebSocket-Accept:   ")
    .replace("=\r\n", "= \t\r\n");
  assert!(
    matches!(
      pending.handle(mutated.as_bytes()),
      Ok(ClientProgress::Complete { .. })
    ),
    "case-insensitive Upgrade/Connection and OWS on Accept must succeed: {mutated:?}"
  );

  // Server side: case-insensitive Upgrade/Connection accepted; websocket/13 rejected.
  let good_req = b"GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: WEBSOCKET\r\n\
    Connection: keep-alive, UPGRADE\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";
  let mut srv = ServerHandshake::new();
  assert!(matches!(
    srv.handle(good_req),
    Ok(ServerProgress::Upgrade(_))
  ));

  let bad_upgrade_req = b"GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket/13\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";
  let mut srv = ServerHandshake::new();
  assert!(matches!(
    srv.handle(bad_upgrade_req),
    Err(ServerHandshakeError::NotAnUpgrade)
  ));

  // Two successive ClientHandshake::new calls draw distinct 16-byte base64 nonces.
  let mut rng = TestRng(0xFEED_FACE_1234_5678);
  let hs1 = ClientHandshake::new(ClientOptions::new("h", "/"), &mut rng).unwrap();
  let hs2 = ClientHandshake::new(ClientOptions::new("h", "/"), &mut rng).unwrap();
  assert_ne!(
    hs1.key(),
    hs2.key(),
    "distinct handshakes must select fresh Sec-WebSocket-Key nonces"
  );
}

// =========================================================================
// RFC 6455 §5.4–§5.5 & §6.1: Control violations, reserved opcodes, send block
// =========================================================================

#[test]
fn rfc6455_s5_control_violations_reserved_opcodes_unsolicited_pong_and_send_blocking() {
  // Fragmented and oversized Pong and Close fail with 1002.
  for opcode in [Opcode::Pong, Opcode::Close] {
    let mut srv = server_conn(&Negotiated::none());
    let frag = encode_wire_frame(opcode, false, false, false, false, Some([1, 2, 3, 4]), b"");
    assert_eq!(
      drain(&mut srv, &frag),
      vec![Ev::Closed(1002, false)],
      "fragmented {opcode:?} must fail 1002"
    );

    let mut srv = server_conn(&Negotiated::none());
    let oversized = encode_wire_frame(
      opcode,
      true,
      false,
      false,
      false,
      Some([1, 2, 3, 4]),
      &[b'x'; 126],
    );
    assert_eq!(
      drain(&mut srv, &oversized),
      vec![Ev::Closed(1002, false)],
      "126-byte {opcode:?} must fail 1002"
    );
  }

  // All 10 reserved opcodes (0x3..=0x7, 0xB..=0xF) fail with 1002.
  for raw in [0x3u8, 0x4, 0x5, 0x6, 0x7, 0xB, 0xC, 0xD, 0xE, 0xF] {
    let mut srv = server_conn(&Negotiated::none());
    let wire = encode_wire_frame(
      Opcode::Reserved(raw),
      true,
      false,
      false,
      false,
      Some([2, 3, 4, 5]),
      b"",
    );
    assert_eq!(
      drain(&mut srv, &wire),
      vec![Ev::Closed(1002, false)],
      "reserved opcode {raw:#x} must fail 1002"
    );
  }

  // Unsolicited Pong yields Event::Pong and queues zero reply; 125-byte Ping echoes verbatim.
  let mut srv = server_conn(&Negotiated::none());
  let unsolicited = encode_wire_frame(
    Opcode::Pong,
    true,
    false,
    false,
    false,
    Some([3, 4, 5, 6]),
    b"unsolicited",
  );
  assert_eq!(
    drain(&mut srv, &unsolicited),
    vec![Ev::Pong(b"unsolicited".to_vec())]
  );
  assert!(
    drain_transmit(&mut srv).is_empty(),
    "unsolicited Pong must trigger no reply"
  );

  let max_ping_payload = vec![0x5Au8; 125];
  let ping_125 = encode_wire_frame(
    Opcode::Ping,
    true,
    false,
    false,
    false,
    Some([4, 5, 6, 7]),
    &max_ping_payload,
  );
  assert_eq!(
    drain(&mut srv, &ping_125),
    vec![Ev::Ping(max_ping_payload.clone())]
  );
  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (hdr, body) = decode_single_frame(&tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Pong);
  assert_eq!(body, max_ping_payload);

  // Binary fragmentation with interleaved Ping + unsolicited Pong delivers fragments in order.
  let mut wire = encode_wire_frame(
    Opcode::Binary,
    false,
    false,
    false,
    false,
    Some([1, 2, 3, 4]),
    &[1, 2],
  );
  wire.extend(encode_wire_frame(
    Opcode::Ping,
    true,
    false,
    false,
    false,
    Some([5, 6, 7, 8]),
    b"mid",
  ));
  wire.extend(encode_wire_frame(
    Opcode::Pong,
    true,
    false,
    false,
    false,
    Some([9, 10, 11, 12]),
    b"u",
  ));
  wire.extend(encode_wire_frame(
    Opcode::Continuation,
    true,
    false,
    false,
    false,
    Some([13, 14, 15, 16]),
    &[3, 4],
  ));
  assert_eq!(
    drain(&mut srv, &wire),
    vec![
      Ev::Start(MessageKind::Binary, false),
      Ev::Bin(vec![1, 2]),
      Ev::Ping(b"mid".to_vec()),
      Ev::Pong(b"u".to_vec()),
      Ev::Bin(vec![3, 4]),
      Ev::End,
    ]
  );

  // Interleaved Text or Binary frame mid-Binary message fails 1002.
  for interleaved in [Opcode::Text, Opcode::Binary] {
    let mut s = server_conn(&Negotiated::none());
    let mut bad = encode_wire_frame(
      Opcode::Binary,
      false,
      false,
      false,
      false,
      Some([1, 2, 3, 4]),
      &[1],
    );
    bad.extend(encode_wire_frame(
      interleaved,
      true,
      false,
      false,
      false,
      Some([5, 6, 7, 8]),
      b"x",
    ));
    assert_eq!(
      drain(&mut s, &bad).last(),
      Some(&Ev::Closed(1002, false)),
      "interleaved {interleaved:?} mid-Binary must fail 1002"
    );
  }

  // encode_pong rejects >125-byte payload with ControlTooLong.
  let mut out = [0u8; 256];
  assert!(matches!(
    srv.encode_pong(&[0u8; 126], &mut out),
    Err(EncodeError::ControlTooLong)
  ));

  // All data send APIs return EncodeError::Closing in CloseSent and Terminal;
  // control send APIs also return EncodeError::Closing in Terminal.
  let check_data_blocked = |c: &mut Connection<TestInstant, role::Server>| {
    let mut out = [0u8; 256];
    let mut scratch = *b"hi";
    let mut ip_buf = [0u8; 64];
    ip_buf[14..16].copy_from_slice(b"hi");

    assert!(matches!(
      c.encode_text("hi", &mut out),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.encode_binary(b"hi", &mut out),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.encode_fragment(FragmentKind::TextStart, true, b"hi", &mut out),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.prepare_text(&mut scratch),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.prepare_binary(&mut scratch),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.prepare_fragment(FragmentKind::BinaryStart, true, &mut scratch),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.encode_text_in_place(&mut ip_buf, 14..16),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.encode_binary_in_place(&mut ip_buf, 14..16),
      Err(EncodeError::Closing)
    ));
    assert!(matches!(
      c.encode_fragment_in_place(FragmentKind::TextStart, true, &mut ip_buf, 14..16),
      Err(EncodeError::Closing)
    ));
    #[cfg(feature = "deflate")]
    {
      assert!(matches!(
        c.encode_text_compressed("hi", &mut out),
        Err(EncodeError::Closing)
      ));
      assert!(matches!(
        c.encode_binary_compressed(b"hi", &mut out),
        Err(EncodeError::Closing)
      ));
    }
  };

  #[cfg(feature = "deflate")]
  let neg =
    Negotiated::none().with_deflate(Some(websocket_proto::negotiation::DeflateParams::default()));
  #[cfg(not(feature = "deflate"))]
  let neg = Negotiated::none();

  let mut close_sent = server_conn(&neg);
  close_sent.close(CloseCode::Normal, "bye").unwrap();
  check_data_blocked(&mut close_sent);

  let mut terminal = server_conn(&neg);
  let bad = encode_wire_frame(Opcode::Text, true, false, false, false, None, b"unmasked");
  assert_eq!(drain(&mut terminal, &bad), vec![Ev::Closed(1002, false)]);
  assert!(terminal.is_terminal());
  check_data_blocked(&mut terminal);

  let mut ip_ctrl = [0u8; 64];
  ip_ctrl[14..16].copy_from_slice(b"ok");
  assert!(matches!(
    terminal.encode_ping(b"p", &mut out),
    Err(EncodeError::Closing)
  ));
  assert!(matches!(
    terminal.encode_pong(b"q", &mut out),
    Err(EncodeError::Closing)
  ));
  assert!(matches!(
    terminal.encode_ping_in_place(&mut ip_ctrl, 14..16),
    Err(EncodeError::Closing)
  ));
  assert!(matches!(
    terminal.encode_pong_in_place(&mut ip_ctrl, 14..16),
    Err(EncodeError::Closing)
  ));
}
