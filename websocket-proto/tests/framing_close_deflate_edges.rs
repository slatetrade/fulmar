//! Framing, fragmentation, control, close, deflate, and limit edge-case tests for `websocket-proto`.

#![cfg(feature = "std")]

use core::time::Duration;
use websocket_proto::{
  Instant, Message, MessageAssembler, Negotiated,
  connection::{
    Connection, ConnectionConfig, EncodeError, Event, FragmentKind, HandleError, MessageKind, role,
  },
  frame::{CloseCode, Decoded, FrameHeader, Opcode, mask},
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

struct DeterministicRng(u64);

impl rand_core::TryRng for DeterministicRng {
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

fn server_conn(
  negotiated: &Negotiated,
  config: ConnectionConfig,
) -> Connection<TestInstant, role::Server> {
  Connection::new(negotiated, config, role::Server::new(), TestInstant(0))
}

fn client_conn(
  negotiated: &Negotiated,
  config: ConnectionConfig,
  seed: u64,
) -> Connection<TestInstant, role::Client<DeterministicRng>> {
  Connection::new(
    negotiated,
    config,
    role::Client::new(DeterministicRng(seed)),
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

fn fold(events: Vec<Ev>) -> Vec<Ev> {
  let mut out: Vec<Ev> = Vec::new();
  for ev in events {
    match (out.last_mut(), ev) {
      (Some(Ev::Text(prev)), Ev::Text(next)) => prev.push_str(&next),
      (Some(Ev::Bin(prev)), Ev::Bin(next)) => prev.extend_from_slice(&next),
      (_, ev) => out.push(ev),
    }
  }
  out
}

fn encode_wire_frame(
  opcode: Opcode,
  fin: bool,
  rsv1: bool,
  mask_key: Option<[u8; 4]>,
  payload: &[u8],
) -> Vec<u8> {
  let header = FrameHeader::new(opcode, payload.len() as u64)
    .with_fin(fin)
    .with_rsv1(rsv1)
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
  assert_eq!(end, wire.len(), "frame length must match slice");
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

#[test]
fn single_chunk_ten_thousand_frames_decodes_iteratively() {
  #[cfg(not(miri))]
  const COUNT: usize = 10_000;
  #[cfg(miri)]
  const COUNT: usize = 400;

  let mut wire = Vec::with_capacity(COUNT * 6 + 16);
  let empty_masked_bin = [0x82u8, 0x80, 0x11, 0x22, 0x33, 0x44];
  for _ in 0..COUNT {
    wire.extend_from_slice(&empty_masked_bin);
  }
  wire.extend_from_slice(&encode_wire_frame(
    Opcode::Text,
    true,
    false,
    Some([0x55, 0x66, 0x77, 0x88]),
    b"done",
  ));

  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut evs = srv.handle(TestInstant(0), &mut wire).unwrap();
  let mut binary_starts = 0usize;
  let mut text_starts = 0usize;
  let mut message_ends = 0usize;
  let mut final_text = String::new();
  while let Some(ev) = evs.next() {
    match ev {
      Event::MessageStart(s) if s.kind() == MessageKind::Binary => binary_starts += 1,
      Event::MessageStart(s) if s.kind() == MessageKind::Text => text_starts += 1,
      Event::MessageEnd => message_ends += 1,
      Event::TextChunk(t) => {
        final_text.push_str(t.prefix());
        final_text.push_str(t.body());
      }
      other => panic!("unexpected event: {other:?}"),
    }
  }
  assert_eq!(binary_starts, COUNT);
  assert_eq!(text_starts, 1);
  assert_eq!(message_ends, COUNT + 1);
  assert_eq!(final_text, "done");
}

#[test]
fn byte_by_byte_streaming_matches_whole_buffer_decoding() {
  let medium_bin: Vec<u8> = (0..300u16).map(|i| (i & 0xFF) as u8).collect();

  // Masked (client -> server) multi-frame stream.
  let mut masked_stream = Vec::new();
  masked_stream.extend(encode_wire_frame(
    Opcode::Text,
    true,
    false,
    Some([1, 2, 3, 4]),
    "héllo".as_bytes(),
  ));
  masked_stream.extend(encode_wire_frame(
    Opcode::Binary,
    true,
    false,
    Some([5, 6, 7, 8]),
    &medium_bin,
  ));
  masked_stream.extend(encode_wire_frame(
    Opcode::Text,
    false,
    false,
    Some([9, 10, 11, 12]),
    &[0xF0, 0x9F],
  ));
  masked_stream.extend(encode_wire_frame(
    Opcode::Ping,
    true,
    false,
    Some([13, 14, 15, 16]),
    b"mid-ping",
  ));
  masked_stream.extend(encode_wire_frame(
    Opcode::Pong,
    true,
    false,
    Some([17, 18, 19, 20]),
    b"unsolicited",
  ));
  masked_stream.extend(encode_wire_frame(
    Opcode::Continuation,
    true,
    false,
    Some([21, 22, 23, 24]),
    &[0x98, 0x80],
  ));

  let mut ref_srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let expected = fold(drain(&mut ref_srv, &masked_stream));

  let mut byte_srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut got = Vec::new();
  for &b in &masked_stream {
    got.extend(drain(&mut byte_srv, &[b]));
  }
  assert_eq!(fold(got), expected);

  // Unmasked (server -> client) multi-frame stream.
  let mut unmasked_stream = Vec::new();
  unmasked_stream.extend(encode_wire_frame(
    Opcode::Binary,
    true,
    false,
    None,
    &medium_bin,
  ));
  unmasked_stream.extend(encode_wire_frame(
    Opcode::Text,
    false,
    false,
    None,
    b"part-1-",
  ));
  unmasked_stream.extend(encode_wire_frame(Opcode::Ping, true, false, None, b"check"));
  unmasked_stream.extend(encode_wire_frame(
    Opcode::Continuation,
    true,
    false,
    None,
    b"part-2",
  ));

  let mut ref_cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 1);
  let expected_cli = fold(drain(&mut ref_cli, &unmasked_stream));

  let mut byte_cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 2);
  let mut got_cli = Vec::new();
  for &b in &unmasked_stream {
    got_cli.extend(drain(&mut byte_cli, &[b]));
  }
  assert_eq!(fold(got_cli), expected_cli);
}

#[test]
fn valid_message_ahead_of_protocol_error_is_delivered_before_failure() {
  let valid_first = encode_wire_frame(
    Opcode::Text,
    true,
    false,
    Some([1, 2, 3, 4]),
    b"deliver-before-error",
  );
  let trailing = {
    let mut tail = encode_wire_frame(
      Opcode::Text,
      true,
      false,
      Some([9, 8, 7, 6]),
      b"must-be-ignored",
    );
    tail.extend(encode_wire_frame(
      Opcode::Ping,
      true,
      false,
      Some([5, 4, 3, 2]),
      b"no-pong",
    ));
    tail
  };

  let cases: &[(&str, Vec<u8>, u16, u64, bool)] = &[
    (
      "reserved opcode",
      encode_wire_frame(Opcode::Reserved(0x4), true, false, Some([2, 2, 2, 2]), b""),
      1002,
      1024,
      false,
    ),
    (
      "invalid utf8",
      encode_wire_frame(
        Opcode::Text,
        true,
        false,
        Some([3, 3, 3, 3]),
        &[0xED, 0xA0, 0x80],
      ),
      1007,
      1024,
      true,
    ),
    (
      "oversized frame",
      encode_wire_frame(Opcode::Binary, true, false, Some([4, 4, 4, 4]), &[0xAA; 64]),
      1009,
      32,
      false,
    ),
  ];

  for (label, bad_frame, expected_code, cap, starts_bad_text) in cases {
    let mut combined = valid_first.clone();
    combined.extend_from_slice(bad_frame);
    combined.extend_from_slice(&trailing);

    let mut srv = server_conn(
      &Negotiated::none(),
      ConnectionConfig::new().with_max_frame_payload(*cap),
    );
    let evs = fold(drain(&mut srv, &combined));
    let mut expected = vec![
      Ev::Start(MessageKind::Text, false),
      Ev::Text("deliver-before-error".to_owned()),
      Ev::End,
    ];
    if *starts_bad_text {
      expected.push(Ev::Start(MessageKind::Text, false));
    }
    expected.push(Ev::Closed(*expected_code, false));
    assert_eq!(
      evs, expected,
      "{label}: earlier message must arrive intact before failure"
    );
    assert!(srv.is_terminal());

    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1, "{label}: exactly one failure Close frame");
    let (hdr, body) = decode_single_frame(&tx[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert_eq!(body, expected_code.to_be_bytes());
  }
}

#[test]
fn interleaved_ping_mid_fragment_queues_pong_across_split_reads() {
  // Multi-byte UTF-8 "héllo" split across fragments, with interleaved Ping and unsolicited Pong.
  let e_bytes = "é".as_bytes();
  let mut wire = encode_wire_frame(
    Opcode::Text,
    false,
    false,
    Some([1, 3, 5, 7]),
    &[b'h', e_bytes[0]],
  );
  wire.extend(encode_wire_frame(
    Opcode::Ping,
    true,
    false,
    Some([2, 4, 6, 8]),
    b"keepalive-42",
  ));
  wire.extend(encode_wire_frame(
    Opcode::Pong,
    true,
    false,
    Some([3, 6, 9, 12]),
    b"unsolicited",
  ));
  wire.extend(encode_wire_frame(
    Opcode::Continuation,
    true,
    false,
    Some([4, 8, 12, 16]),
    &[e_bytes[1], b'l', b'l', b'o'],
  ));

  // Whole-buffer pass: verify reassembly AND poll_transmit Pong.
  let mut srv_whole = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let evs_whole = fold(drain(&mut srv_whole, &wire));
  assert_eq!(
    evs_whole,
    vec![
      Ev::Start(MessageKind::Text, false),
      Ev::Text("h".to_owned()),
      Ev::Ping(b"keepalive-42".to_vec()),
      Ev::Pong(b"unsolicited".to_vec()),
      Ev::Text("éllo".to_owned()),
      Ev::End,
    ]
  );
  let tx_whole = drain_transmit(&mut srv_whole);
  assert_eq!(tx_whole.len(), 1);
  let (hdr, body) = decode_single_frame(&tx_whole[0]);
  assert_eq!(hdr.opcode(), Opcode::Pong);
  assert_eq!(body, b"keepalive-42");

  // 1-byte-at-a-time streaming pass: verify identical events AND poll_transmit Pong.
  let mut srv_split = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut evs_split = Vec::new();
  for &b in &wire {
    evs_split.extend(drain(&mut srv_split, &[b]));
  }
  assert_eq!(fold(evs_split), evs_whole);
  let tx_split = drain_transmit(&mut srv_split);
  assert_eq!(tx_split.len(), 1);
  let (hdr, body) = decode_single_frame(&tx_split[0]);
  assert_eq!(hdr.opcode(), Opcode::Pong);
  assert_eq!(body, b"keepalive-42");
}

#[test]
fn binary_fragmentation_wire_bits_unmasked_and_extended_lengths() {
  let frag_7bit: Vec<u8> = (0..10u8).collect();
  let frag_16bit: Vec<u8> = (0..300usize).map(|i| (i * 7 % 251) as u8).collect();
  #[cfg(not(miri))]
  let frag_64bit: Vec<u8> = (0..66_000usize).map(|i| (i * 13 % 253) as u8).collect();
  #[cfg(miri)]
  let frag_64bit: Vec<u8> = vec![0x5Au8; 66_000];

  let mut expected = Vec::with_capacity(frag_7bit.len() + frag_16bit.len() + frag_64bit.len());
  expected.extend_from_slice(&frag_7bit);
  expected.extend_from_slice(&frag_16bit);
  expected.extend_from_slice(&frag_64bit);

  // Direction 1: server emits unmasked BinaryStart(FIN=0) + Continue(FIN=0) + Continue(FIN=1),
  // client reassembles all three (7-bit, 16-bit, 64-bit extended lengths).
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut wire_s2c = Vec::new();
  let mut scratch = vec![0u8; 70_000];

  let n1 = srv
    .encode_fragment(FragmentKind::BinaryStart, false, &frag_7bit, &mut scratch)
    .unwrap();
  let (h1, _) = decode_single_frame(&scratch[..n1]);
  assert_eq!(h1.opcode(), Opcode::Binary);
  assert!(!h1.fin());
  assert!(h1.mask().is_none());
  wire_s2c.extend_from_slice(&scratch[..n1]);

  let n2 = srv
    .encode_fragment(FragmentKind::Continue, false, &frag_16bit, &mut scratch)
    .unwrap();
  let (h2, _) = decode_single_frame(&scratch[..n2]);
  assert_eq!(h2.opcode(), Opcode::Continuation);
  assert!(!h2.fin());
  assert_eq!(h2.payload_len(), 300);
  wire_s2c.extend_from_slice(&scratch[..n2]);

  let n3 = srv
    .encode_fragment(FragmentKind::Continue, true, &frag_64bit, &mut scratch)
    .unwrap();
  let (h3, _) = decode_single_frame(&scratch[..n3]);
  assert_eq!(h3.opcode(), Opcode::Continuation);
  assert!(h3.fin());
  assert_eq!(h3.payload_len(), 66_000);
  wire_s2c.extend_from_slice(&scratch[..n3]);

  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 11);
  let mut assembler = MessageAssembler::new(128 * 1024);
  let mut delivered = Vec::new();
  {
    let mut evs = cli.handle(TestInstant(0), &mut wire_s2c).unwrap();
    while let Some(ev) = evs.next() {
      if let Some(msg) = assembler.push(&ev).unwrap() {
        delivered.push(msg);
      }
    }
  }
  assert_eq!(delivered.len(), 1);
  assert_eq!(delivered[0], Message::binary(&expected));

  // Direction 2: client emits masked extended-length fragments, server reassembles.
  let mut wire_c2s = Vec::new();
  let n1 = cli
    .encode_fragment(FragmentKind::BinaryStart, false, &frag_16bit, &mut scratch)
    .unwrap();
  let (h1, _) = decode_single_frame(&scratch[..n1]);
  assert_eq!(h1.opcode(), Opcode::Binary);
  assert!(!h1.fin());
  assert!(h1.mask().is_some());
  wire_c2s.extend_from_slice(&scratch[..n1]);

  let n2 = cli
    .encode_fragment(FragmentKind::Continue, true, &frag_64bit, &mut scratch)
    .unwrap();
  let (h2, _) = decode_single_frame(&scratch[..n2]);
  assert_eq!(h2.opcode(), Opcode::Continuation);
  assert!(h2.fin());
  assert!(h2.mask().is_some());
  wire_c2s.extend_from_slice(&scratch[..n2]);

  let mut expected_c2s = Vec::with_capacity(frag_16bit.len() + frag_64bit.len());
  expected_c2s.extend_from_slice(&frag_16bit);
  expected_c2s.extend_from_slice(&frag_64bit);

  let mut srv_asm = MessageAssembler::new(128 * 1024);
  let mut srv_delivered = Vec::new();
  {
    let mut evs = srv.handle(TestInstant(0), &mut wire_c2s).unwrap();
    while let Some(ev) = evs.next() {
      if let Some(msg) = srv_asm.push(&ev).unwrap() {
        srv_delivered.push(msg);
      }
    }
  }
  assert_eq!(srv_delivered.len(), 1);
  assert_eq!(srv_delivered[0], Message::binary(&expected_c2s));
}

#[test]
fn empty_ping_and_empty_pong_round_trip_both_roles() {
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 21);
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut out = [0u8; 32];

  // Client sends 0-byte masked Ping -> server receives empty Ping and queues unmasked 0-byte Pong.
  let n = cli.encode_ping(b"", &mut out).unwrap();
  assert_eq!(drain(&mut srv, &out[..n]), vec![Ev::Ping(Vec::new())]);
  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (hdr, body) = decode_single_frame(&tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Pong);
  assert!(hdr.mask().is_none());
  assert!(body.is_empty());

  // Server sends 0-byte unmasked Ping -> client receives empty Ping and queues masked 0-byte Pong.
  let n = srv.encode_ping(b"", &mut out).unwrap();
  assert_eq!(drain(&mut cli, &out[..n]), vec![Ev::Ping(Vec::new())]);
  let tx = drain_transmit(&mut cli);
  assert_eq!(tx.len(), 1);
  let (hdr, body) = decode_single_frame(&tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Pong);
  assert!(hdr.mask().is_some());
  assert!(body.is_empty());

  // Client sends 0-byte unsolicited Pong -> server receives empty Pong and queues nothing.
  let n = cli.encode_pong(b"", &mut out).unwrap();
  assert_eq!(drain(&mut srv, &out[..n]), vec![Ev::Pong(Vec::new())]);
  assert!(drain_transmit(&mut srv).is_empty());

  // Server sends 0-byte unsolicited Pong -> client receives empty Pong and queues nothing.
  let n = srv.encode_pong(b"", &mut out).unwrap();
  assert_eq!(drain(&mut cli, &out[..n]), vec![Ev::Pong(Vec::new())]);
  assert!(drain_transmit(&mut cli).is_empty());
}

#[cfg(feature = "deflate")]
#[test]
fn control_frames_interleaved_with_compressed_sends_preserve_rsv1_and_takeover() {
  use websocket_proto::negotiation::DeflateParams;

  let neg = Negotiated::none().with_deflate(Some(DeflateParams::default()));
  let mut cli = client_conn(&neg, ConnectionConfig::new(), 31);
  let mut srv = server_conn(&neg, ConnectionConfig::new());

  let m1 = "shared compression context prefix alpha beta gamma ".repeat(4);
  let m2 = format!("{m1}tail-message");

  let mut buf = vec![0u8; 4096];
  let mut wire = Vec::new();

  let n = cli.encode_text_compressed(&m1, &mut buf).unwrap();
  let (h, _) = decode_single_frame(&buf[..n]);
  assert!(h.rsv1());
  wire.extend_from_slice(&buf[..n]);

  let n = cli.encode_ping(b"mid-ping", &mut buf).unwrap();
  let (h, body) = decode_single_frame(&buf[..n]);
  assert!(!h.rsv1());
  assert_eq!(h.opcode(), Opcode::Ping);
  assert_eq!(body, b"mid-ping");
  wire.extend_from_slice(&buf[..n]);

  let n = cli.encode_pong(b"mid-pong", &mut buf).unwrap();
  let (h, body) = decode_single_frame(&buf[..n]);
  assert!(!h.rsv1());
  assert_eq!(h.opcode(), Opcode::Pong);
  assert_eq!(body, b"mid-pong");
  wire.extend_from_slice(&buf[..n]);

  let n = cli.encode_text_compressed(&m2, &mut buf).unwrap();
  let (h, _) = decode_single_frame(&buf[..n]);
  assert!(h.rsv1());
  wire.extend_from_slice(&buf[..n]);

  let evs = fold(drain(&mut srv, &wire));
  assert_eq!(
    evs,
    vec![
      Ev::Start(MessageKind::Text, true),
      Ev::Text(m1),
      Ev::End,
      Ev::Ping(b"mid-ping".to_vec()),
      Ev::Pong(b"mid-pong".to_vec()),
      Ev::Start(MessageKind::Text, true),
      Ev::Text(m2),
      Ev::End,
    ]
  );

  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (h, body) = decode_single_frame(&tx[0]);
  assert_eq!(h.opcode(), Opcode::Pong);
  assert!(!h.rsv1());
  assert_eq!(body, b"mid-ping");
}

#[test]
fn iana_close_codes_1012_1013_1014_round_trip_through_connection() {
  let codes = [
    (CloseCode::ServiceRestart, 1012u16, "restarting"),
    (CloseCode::TryAgainLater, 1013u16, "overloaded"),
    (CloseCode::BadGateway, 1014u16, "upstream bad"),
  ];

  for (code, raw, reason) in codes {
    // Client -> Server -> echo -> Client.
    let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), u64::from(raw));
    let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());

    cli.close(code, reason).unwrap();
    let tx_cli = drain_transmit(&mut cli);
    assert_eq!(tx_cli.len(), 1);
    assert_eq!(
      drain(&mut srv, &tx_cli[0]),
      vec![Ev::CloseRecv(raw, reason.to_owned()), Ev::Closed(raw, true),]
    );
    let tx_srv = drain_transmit(&mut srv);
    assert_eq!(tx_srv.len(), 1);
    let (hdr, body) = decode_single_frame(&tx_srv[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert_eq!(body, raw.to_be_bytes());
    assert_eq!(
      drain(&mut cli, &tx_srv[0]),
      vec![Ev::CloseRecv(raw, String::new()), Ev::Closed(raw, true)]
    );

    // Server -> Client -> echo -> Server.
    let mut cli = client_conn(
      &Negotiated::none(),
      ConnectionConfig::new(),
      u64::from(raw) + 100,
    );
    let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
    srv.close(code, reason).unwrap();
    let tx_srv = drain_transmit(&mut srv);
    assert_eq!(tx_srv.len(), 1);
    assert_eq!(
      drain(&mut cli, &tx_srv[0]),
      vec![Ev::CloseRecv(raw, reason.to_owned()), Ev::Closed(raw, true),]
    );
    let tx_cli = drain_transmit(&mut cli);
    assert_eq!(tx_cli.len(), 1);
    let (hdr, body) = decode_single_frame(&tx_cli[0]);
    assert_eq!(hdr.opcode(), Opcode::Close);
    assert!(hdr.mask().is_some());
    assert_eq!(body, raw.to_be_bytes());
  }
}

#[test]
fn rejected_close_arguments_leave_connection_open_and_usable() {
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 41);

  assert!(matches!(
    srv.close(CloseCode::AbnormalClosure, ""),
    Err(EncodeError::InvalidCloseCode)
  ));
  assert!(matches!(
    srv.close(CloseCode::Other(1004), "reserved"),
    Err(EncodeError::InvalidCloseCode)
  ));
  let too_long = "r".repeat(124);
  assert!(matches!(
    srv.close(CloseCode::Normal, &too_long),
    Err(EncodeError::ReasonTooLong)
  ));

  // Connection must remain Open with nothing queued.
  assert!(!srv.is_terminal());
  assert!(drain_transmit(&mut srv).is_empty());

  // Outbound data still encodes and decodes cleanly on the peer.
  let mut out = [0u8; 64];
  let n = srv.encode_text("still-open", &mut out).unwrap();
  assert_eq!(
    fold(drain(&mut cli, &out[..n])),
    vec![
      Ev::Start(MessageKind::Text, false),
      Ev::Text("still-open".to_owned()),
      Ev::End,
    ]
  );

  // Subsequent valid close succeeds cleanly.
  srv.close(CloseCode::Normal, "ok").unwrap();
  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (hdr, body) = decode_single_frame(&tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Close);
  assert_eq!(body, b"\x03\xE8ok");
}

#[test]
fn close_sent_continues_delivering_in_flight_peer_data_until_peer_close() {
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 51);

  // Server initiates close and drains its Close frame.
  srv.close(CloseCode::Normal, "bye").unwrap();
  let srv_close = drain_transmit(&mut srv);
  assert_eq!(srv_close.len(), 1);
  assert!(!srv.is_terminal());

  // Before client processes server's Close, client already sent data + ping + close.
  let mut buf = [0u8; 128];
  let mut in_flight = Vec::new();
  let n = cli.encode_text("in-flight-text", &mut buf).unwrap();
  in_flight.extend_from_slice(&buf[..n]);
  let n = cli
    .encode_fragment(FragmentKind::BinaryStart, false, &[1, 2], &mut buf)
    .unwrap();
  in_flight.extend_from_slice(&buf[..n]);
  let n = cli.encode_ping(b"ping-in-close-sent", &mut buf).unwrap();
  in_flight.extend_from_slice(&buf[..n]);
  let n = cli
    .encode_fragment(FragmentKind::Continue, true, &[3, 4], &mut buf)
    .unwrap();
  in_flight.extend_from_slice(&buf[..n]);

  // Feed in-flight data + ping while server is in CloseSent.
  let evs = fold(drain(&mut srv, &in_flight));
  assert_eq!(
    evs,
    vec![
      Ev::Start(MessageKind::Text, false),
      Ev::Text("in-flight-text".to_owned()),
      Ev::End,
      Ev::Start(MessageKind::Binary, false),
      Ev::Bin(vec![1, 2]),
      Ev::Ping(b"ping-in-close-sent".to_vec()),
      Ev::Bin(vec![3, 4]),
      Ev::End,
    ]
  );
  assert!(!srv.is_terminal());

  // Pong owed in CloseSent drains ahead of peer's Close.
  let pong_tx = drain_transmit(&mut srv);
  assert_eq!(pong_tx.len(), 1);
  let (hdr, body) = decode_single_frame(&pong_tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Pong);
  assert_eq!(body, b"ping-in-close-sent");

  // Now client receives server's Close and replies with its echo.
  let _ = drain(&mut cli, &srv_close[0]);
  let cli_echo = drain_transmit(&mut cli);
  assert_eq!(cli_echo.len(), 1);

  assert_eq!(
    drain(&mut srv, &cli_echo[0]),
    vec![Ev::CloseRecv(1000, String::new()), Ev::Closed(1000, true)]
  );
  assert!(srv.is_terminal());
  assert!(
    drain_transmit(&mut srv).is_empty(),
    "must not emit a second Close after peer echo"
  );
  let mut more = [0u8; 2];
  assert!(matches!(
    srv.handle(TestInstant(0), &mut more),
    Err(HandleError::Terminal)
  ));
}

#[test]
fn valid_and_malformed_close_mid_fragment_aborts_reassembly() {
  // 1. Valid Close mid-uncompressed-fragment: aborts reassembly, echoes Close, drops partial.
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut wire = encode_wire_frame(Opcode::Text, false, false, Some([1, 2, 3, 4]), b"partial");
  wire.extend(encode_wire_frame(
    Opcode::Close,
    true,
    false,
    Some([5, 6, 7, 8]),
    b"\x03\xE8abort",
  ));
  let mut asm = MessageAssembler::new(1024);
  let mut saw_partial = false;
  let mut got = Vec::new();
  {
    let mut evs = srv.handle(TestInstant(0), &mut wire).unwrap();
    while let Some(ev) = evs.next() {
      assert!(asm.push(&ev).unwrap().is_none());
      match ev {
        Event::TextChunk(_) => saw_partial = asm.buffered() == b"partial".len(),
        Event::CloseReceived(c) => {
          got.push(Ev::CloseRecv(c.code().as_u16(), c.reason().to_owned()))
        }
        Event::Closed(c) => got.push(Ev::Closed(c.code().as_u16(), c.clean())),
        _ => {}
      }
    }
  }
  assert!(
    saw_partial,
    "partial text must be buffered before Close arrives"
  );
  assert_eq!(
    got,
    vec![
      Ev::CloseRecv(1000, "abort".to_owned()),
      Ev::Closed(1000, true)
    ]
  );
  assert_eq!(
    asm.buffered(),
    0,
    "partial fragment must be dropped on Close"
  );
  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (hdr, body) = decode_single_frame(&tx[0]);
  assert_eq!(hdr.opcode(), Opcode::Close);
  assert_eq!(body, 1000u16.to_be_bytes());

  // 2. Malformed Close mid-uncompressed-fragment (1-byte, forbidden 1005, invalid UTF-8).
  let bad_closes: &[(&str, &[u8], u16)] = &[
    ("1-byte close", &[0x03], 1002),
    ("forbidden 1005", &[0x03, 0xED], 1002),
    ("invalid utf8 reason", &[0x03, 0xE8, 0xFF], 1007),
  ];
  for &(label, close_payload, expected_code) in bad_closes {
    let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
    let mut wire = encode_wire_frame(Opcode::Text, false, false, Some([1, 2, 3, 4]), b"partial");
    wire.extend(encode_wire_frame(
      Opcode::Close,
      true,
      false,
      Some([5, 6, 7, 8]),
      close_payload,
    ));
    let mut asm = MessageAssembler::new(1024);
    let mut closed = None;
    {
      let mut evs = srv.handle(TestInstant(0), &mut wire).unwrap();
      while let Some(ev) = evs.next() {
        assert!(asm.push(&ev).unwrap().is_none());
        if let Event::Closed(c) = ev {
          closed = Some((c.code().as_u16(), c.clean()));
        }
      }
    }
    assert_eq!(closed, Some((expected_code, false)), "{label}");
    assert_eq!(asm.buffered(), 0, "{label}: partial dropped on failure");
    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1, "{label}: failure Close queued");
    let (_, body) = decode_single_frame(&tx[0]);
    assert_eq!(body, expected_code.to_be_bytes(), "{label}");
  }

  // 3. Valid and malformed Close mid-compressed-fragment.
  #[cfg(feature = "deflate")]
  {
    use websocket_proto::negotiation::DeflateParams;

    let neg = Negotiated::none().with_deflate(Some(DeflateParams::default()));
    let mut sender = client_conn(&neg, ConnectionConfig::new(), 61);
    let mut full = vec![0u8; 4096];
    let n = sender
      .encode_text_compressed("compressed message interrupted mid-fragment", &mut full)
      .unwrap();
    let (_, compressed_payload) = decode_single_frame(&full[..n]);
    let half = &compressed_payload[..compressed_payload.len() / 2];

    // Valid Close between compressed fragments.
    let mut srv = server_conn(&neg, ConnectionConfig::new());
    let mut wire = encode_wire_frame(Opcode::Text, false, true, Some([1, 2, 3, 4]), half);
    wire.extend(encode_wire_frame(
      Opcode::Close,
      true,
      false,
      Some([5, 6, 7, 8]),
      b"\x03\xE8bye",
    ));
    let evs = drain(&mut srv, &wire);
    assert_eq!(
      evs.last(),
      Some(&Ev::Closed(1000, true)),
      "valid Close mid-compressed-fragment must close cleanly"
    );
    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1);
    let (_, body) = decode_single_frame(&tx[0]);
    assert_eq!(body, 1000u16.to_be_bytes());

    // Malformed 1-byte Close between compressed fragments -> 1002.
    let mut srv = server_conn(&neg, ConnectionConfig::new());
    let mut wire = encode_wire_frame(Opcode::Text, false, true, Some([1, 2, 3, 4]), half);
    wire.extend(encode_wire_frame(
      Opcode::Close,
      true,
      false,
      Some([5, 6, 7, 8]),
      &[0x03],
    ));
    let evs = drain(&mut srv, &wire);
    assert_eq!(evs.last(), Some(&Ev::Closed(1002, false)));
    let tx = drain_transmit(&mut srv);
    assert_eq!(tx.len(), 1);
    let (_, body) = decode_single_frame(&tx[0]);
    assert_eq!(body, 1002u16.to_be_bytes());
  }
}

#[test]
fn simultaneous_close_and_simultaneous_protocol_errors_converge_cleanly() {
  // 1. Both endpoints initiate Close simultaneously before receiving peer's Close.
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 71);
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());

  cli.close(CloseCode::Normal, "cli-bye").unwrap();
  srv.close(CloseCode::GoingAway, "srv-bye").unwrap();
  let cli_close = drain_transmit(&mut cli);
  let srv_close = drain_transmit(&mut srv);
  assert_eq!(cli_close.len(), 1);
  assert_eq!(srv_close.len(), 1);

  assert_eq!(
    drain(&mut srv, &cli_close[0]),
    vec![
      Ev::CloseRecv(1000, "cli-bye".to_owned()),
      Ev::Closed(1000, true),
    ]
  );
  assert_eq!(
    drain(&mut cli, &srv_close[0]),
    vec![
      Ev::CloseRecv(1001, "srv-bye".to_owned()),
      Ev::Closed(1001, true),
    ]
  );
  assert!(srv.is_terminal());
  assert!(cli.is_terminal());
  assert!(
    drain_transmit(&mut srv).is_empty(),
    "simultaneous close must not emit duplicate server Close"
  );
  assert!(
    drain_transmit(&mut cli).is_empty(),
    "simultaneous close must not emit duplicate client Close"
  );

  // 2. Simultaneous protocol errors while Open -> both emit single 1002 Close and go Terminal.
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 72);
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let bad_s2c = encode_wire_frame(Opcode::Reserved(0x3), true, false, None, b"");
  let bad_c2s = encode_wire_frame(Opcode::Reserved(0x3), true, false, Some([1, 2, 3, 4]), b"");

  assert_eq!(drain(&mut cli, &bad_s2c), vec![Ev::Closed(1002, false)]);
  assert_eq!(drain(&mut srv, &bad_c2s), vec![Ev::Closed(1002, false)]);
  assert!(cli.is_terminal() && srv.is_terminal());
  assert_eq!(drain_transmit(&mut cli).len(), 1);
  assert_eq!(drain_transmit(&mut srv).len(), 1);

  // 3. Simultaneous protocol errors while already in CloseSent -> no second Close emitted.
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 73);
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  cli.close(CloseCode::Normal, "").unwrap();
  srv.close(CloseCode::Normal, "").unwrap();
  assert_eq!(drain_transmit(&mut cli).len(), 1);
  assert_eq!(drain_transmit(&mut srv).len(), 1);

  assert_eq!(drain(&mut cli, &bad_s2c), vec![Ev::Closed(1002, false)]);
  assert_eq!(drain(&mut srv, &bad_c2s), vec![Ev::Closed(1002, false)]);
  assert!(drain_transmit(&mut cli).is_empty());
  assert!(drain_transmit(&mut srv).is_empty());
}

#[test]
fn close_frame_split_across_reads_decodes_intact() {
  let mut payload = vec![0x03, 0xE9]; // 1001
  payload.extend_from_slice("going héme".as_bytes());

  let masked = encode_wire_frame(Opcode::Close, true, false, Some([9, 8, 7, 6]), &payload);
  let unmasked = encode_wire_frame(Opcode::Close, true, false, None, &payload);

  // 1-byte chunks for masked (client -> server).
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  let mut got = Vec::new();
  for &b in &masked {
    got.extend(drain(&mut srv, &[b]));
  }
  assert_eq!(
    got,
    vec![
      Ev::CloseRecv(1001, "going héme".to_owned()),
      Ev::Closed(1001, true),
    ]
  );
  let tx = drain_transmit(&mut srv);
  assert_eq!(tx.len(), 1);
  let (_, body) = decode_single_frame(&tx[0]);
  assert_eq!(body, 1001u16.to_be_bytes());

  // Every 2-way split for unmasked (server -> client).
  for cut in 0..=unmasked.len() {
    let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 81);
    let mut evs = drain(&mut cli, &unmasked[..cut]);
    if !cli.is_terminal() {
      evs.extend(drain(&mut cli, &unmasked[cut..]));
    }
    assert_eq!(
      evs,
      vec![
        Ev::CloseRecv(1001, "going héme".to_owned()),
        Ev::Closed(1001, true),
      ],
      "cut at {cut}"
    );
  }
}

#[test]
fn exact_message_size_cap_fragmented_text_and_bounded_bomb_stop() {
  let cfg = ConnectionConfig::new()
    .with_max_frame_payload(64)
    .with_max_message_size(10);

  // 1. Uncompressed exact-fit single-frame + fragmented with interleaved Ping + counter reset.
  let mut srv = server_conn(&Negotiated::none(), cfg);
  let mut stream = encode_wire_frame(Opcode::Text, true, false, Some([1, 2, 3, 4]), b"0123456789");
  stream.extend(encode_wire_frame(
    Opcode::Text,
    false,
    false,
    Some([5, 6, 7, 8]),
    b"abcde",
  ));
  stream.extend(encode_wire_frame(
    Opcode::Ping,
    true,
    false,
    Some([9, 10, 11, 12]),
    b"interleaved-ping-does-not-count",
  ));
  stream.extend(encode_wire_frame(
    Opcode::Continuation,
    true,
    false,
    Some([13, 14, 15, 16]),
    b"fghij",
  ));
  stream.extend(encode_wire_frame(
    Opcode::Binary,
    true,
    false,
    Some([17, 18, 19, 20]),
    &[7u8; 10],
  ));

  let evs = fold(drain(&mut srv, &stream));
  assert_eq!(
    evs,
    vec![
      Ev::Start(MessageKind::Text, false),
      Ev::Text("0123456789".to_owned()),
      Ev::End,
      Ev::Start(MessageKind::Text, false),
      Ev::Text("abcde".to_owned()),
      Ev::Ping(b"interleaved-ping-does-not-count".to_vec()),
      Ev::Text("fghij".to_owned()),
      Ev::End,
      Ev::Start(MessageKind::Binary, false),
      Ev::Bin(vec![7u8; 10]),
      Ev::End,
    ]
  );
  assert!(!srv.is_terminal());

  // 2. Fragmented Text exceeding max_message_size by 1 byte -> 1009.
  let mut srv = server_conn(&Negotiated::none(), cfg);
  let mut over_text = encode_wire_frame(Opcode::Text, false, false, Some([1, 2, 3, 4]), b"123456");
  over_text.extend(encode_wire_frame(
    Opcode::Continuation,
    true,
    false,
    Some([5, 6, 7, 8]),
    b"78901",
  ));
  assert_eq!(
    fold(drain(&mut srv, &over_text)),
    vec![
      Ev::Start(MessageKind::Text, false),
      Ev::Text("123456".to_owned()),
      Ev::Closed(1009, false),
    ]
  );

  // 3. Compressed exact-fit, fragmented compressed > cap -> 1009, and incremental bomb stop.
  #[cfg(feature = "deflate")]
  {
    use websocket_proto::negotiation::DeflateParams;

    let neg = Negotiated::none().with_deflate(Some(DeflateParams::default()));
    let cap_cfg = ConnectionConfig::new()
      .with_max_frame_payload(1 << 20)
      .with_max_message_size(1024);

    // Exact-fit compressed payload (1024 bytes) twice in a row succeeds and resets counter.
    let exact_data = vec![b'A'; 1024];
    let mut sender = client_conn(&neg, ConnectionConfig::new(), 91);
    let mut w1 = vec![0u8; 4096];
    let n1 = sender
      .encode_binary_compressed(&exact_data, &mut w1)
      .unwrap();
    let mut w2 = vec![0u8; 4096];
    let n2 = sender
      .encode_binary_compressed(&exact_data, &mut w2)
      .unwrap();

    let mut srv = server_conn(&neg, cap_cfg);
    assert_eq!(
      fold(drain(&mut srv, &w1[..n1])),
      vec![
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(exact_data.clone()),
        Ev::End,
      ]
    );
    assert_eq!(
      fold(drain(&mut srv, &w2[..n2])),
      vec![
        Ev::Start(MessageKind::Binary, true),
        Ev::Bin(exact_data),
        Ev::End,
      ]
    );
    assert!(!srv.is_terminal());

    // Fragmented compressed message overflowing max_message_size across fragments -> 1009.
    let mut sender_over = client_conn(&neg, ConnectionConfig::new(), 92);
    let over_data = vec![b'B'; 1025];
    let mut w_over = vec![0u8; 4096];
    let n_over = sender_over
      .encode_binary_compressed(&over_data, &mut w_over)
      .unwrap();
    let (_, comp_over) = decode_single_frame(&w_over[..n_over]);
    let split = comp_over.len() / 2;
    let mut frag_over = encode_wire_frame(
      Opcode::Binary,
      false,
      true,
      Some([1, 2, 3, 4]),
      &comp_over[..split],
    );
    frag_over.extend(encode_wire_frame(
      Opcode::Continuation,
      true,
      false,
      Some([5, 6, 7, 8]),
      &comp_over[split..],
    ));
    let mut srv = server_conn(&neg, cap_cfg);
    assert_eq!(
      drain(&mut srv, &frag_over).last(),
      Some(&Ev::Closed(1009, false))
    );

    // Highly compressible decompression bomb stops incrementally with bounded yielded output.
    #[cfg(not(miri))]
    let bomb_len = 512 * 1024;
    #[cfg(miri)]
    let bomb_len = 32 * 1024;

    let mut sender_bomb = client_conn(&neg, ConnectionConfig::new(), 93);
    let mut w_bomb = vec![0u8; bomb_len + 1024];
    let n_bomb = sender_bomb
      .encode_binary_compressed(&vec![0u8; bomb_len], &mut w_bomb)
      .unwrap();
    assert!(n_bomb < 2048, "bomb must compress tightly");

    let mut srv = server_conn(&neg, cap_cfg);
    let mut yielded_bytes = 0usize;
    let mut closed = None;
    {
      let mut evs = srv.handle(TestInstant(0), &mut w_bomb[..n_bomb]).unwrap();
      while let Some(ev) = evs.next() {
        match ev {
          Event::BinaryChunk(c) => yielded_bytes += c.len(),
          Event::Closed(c) => closed = Some((c.code().as_u16(), c.clean())),
          _ => {}
        }
      }
    }
    assert_eq!(closed, Some((1009, false)));
    assert!(
      yielded_bytes <= 1024,
      "bomb must abort incrementally without yielding past cap, yielded {yielded_bytes}"
    );
  }
}

#[test]
fn huge_64bit_payload_lengths_fail_immediately_without_payload() {
  // All-ones 64-bit length (MSB=1) on valid Binary opcode -> 1002 with zero payload bytes.
  let masked_all_ones = [
    0x82u8,
    0x80 | 127,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    1,
    2,
    3,
    4,
  ];
  let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
  assert_eq!(
    drain(&mut srv, &masked_all_ones),
    vec![Ev::Closed(1002, false)]
  );
  assert!(srv.is_terminal());

  let unmasked_all_ones = [0x82u8, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
  let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 101);
  assert_eq!(
    drain(&mut cli, &unmasked_all_ones),
    vec![Ev::Closed(1002, false)]
  );

  // Valid 63-bit lengths exceeding 32-bit usize::MAX, 2^53 - 1, and max_frame_payload -> 1009
  // immediately on header alone without allocating or waiting for payload bytes.
  let huge_lengths = [u64::from(u32::MAX) + 1, 1u64 << 53, i64::MAX as u64];
  for len in huge_lengths {
    let mut masked_hdr = [0u8; 14];
    let n = FrameHeader::new(Opcode::Binary, len)
      .with_mask(Some([1, 2, 3, 4]))
      .encode(&mut masked_hdr)
      .unwrap();
    let mut srv = server_conn(&Negotiated::none(), ConnectionConfig::new());
    assert_eq!(
      drain(&mut srv, &masked_hdr[..n]),
      vec![Ev::Closed(1009, false)],
      "masked len {len:#x} must fail 1009 immediately"
    );
    assert!(srv.is_terminal());

    let mut unmasked_hdr = [0u8; 10];
    let n = FrameHeader::new(Opcode::Binary, len)
      .encode(&mut unmasked_hdr)
      .unwrap();
    let mut cli = client_conn(&Negotiated::none(), ConnectionConfig::new(), 102);
    assert_eq!(
      drain(&mut cli, &unmasked_hdr[..n]),
      vec![Ev::Closed(1009, false)],
      "unmasked len {len:#x} must fail 1009 immediately"
    );
    assert!(cli.is_terminal());
  }
}

#[cfg(feature = "deflate")]
#[test]
fn sync_flush_compressed_fragments_with_empty_first_and_last_frames() {
  use websocket_proto::negotiation::DeflateParams;

  let neg = Negotiated::none().with_deflate(Some(DeflateParams::default()));
  let text_body = "sync-flush fragmented compressed text payload with multi-byte héllo";
  let bin_body: Vec<u8> = (0..180u8).collect();

  let mut enc = client_conn(&neg, ConnectionConfig::new(), 111);
  let mut tmp = vec![0u8; 4096];
  let nt = enc.encode_text_compressed(text_body, &mut tmp).unwrap();
  let (_, comp_text) = decode_single_frame(&tmp[..nt]);

  let mut enc_bin = client_conn(&neg, ConnectionConfig::new(), 112);
  let nb = enc_bin
    .encode_binary_compressed(&bin_body, &mut tmp)
    .unwrap();
  let (_, comp_bin) = decode_single_frame(&tmp[..nb]);

  let check_shapes = |opcode: Opcode, comp: &[u8], expected: &[Ev]| {
    let mid = comp.len() / 2;
    type FragmentShape<'a> = (&'a str, Vec<(&'a [u8], bool)>);
    let shapes: [FragmentShape<'_>; 3] = [
      // Empty first fragment (RSV1=1, FIN=0, len=0), full payload in final continuation.
      ("empty first", vec![(&[][..], false), (comp, true)]),
      // Full payload in first fragment (RSV1=1, FIN=0), empty final continuation (FIN=1, len=0).
      ("empty last", vec![(comp, false), (&[][..], true)]),
      // Empty first, two data continuations, empty final continuation.
      (
        "empty first and last",
        vec![
          (&[][..], false),
          (&comp[..mid], false),
          (&comp[mid..], false),
          (&[][..], true),
        ],
      ),
    ];

    for (label, frags) in shapes {
      let mut wire = Vec::new();
      for (idx, (chunk, fin)) in frags.into_iter().enumerate() {
        let op = if idx == 0 {
          opcode
        } else {
          Opcode::Continuation
        };
        let rsv1 = idx == 0;
        wire.extend(encode_wire_frame(op, fin, rsv1, Some([1, 2, 3, 4]), chunk));
      }
      let mut srv = server_conn(&neg, ConnectionConfig::new());
      assert_eq!(fold(drain(&mut srv, &wire)), expected, "{opcode:?} {label}");
      assert!(!srv.is_terminal());
    }
  };

  check_shapes(
    Opcode::Text,
    &comp_text,
    &[
      Ev::Start(MessageKind::Text, true),
      Ev::Text(text_body.to_owned()),
      Ev::End,
    ],
  );
  check_shapes(
    Opcode::Binary,
    &comp_bin,
    &[
      Ev::Start(MessageKind::Binary, true),
      Ev::Bin(bin_body),
      Ev::End,
    ],
  );
}

#[cfg(feature = "deflate")]
#[test]
fn buffered_compressed_messages_deliver_before_close_in_same_chunk() {
  use websocket_proto::negotiation::{DeflateOffer, parse_deflate_response};

  let configs = [
    (
      "context takeover",
      parse_deflate_response([b"permessage-deflate".as_slice()], &DeflateOffer::new()).unwrap(),
    ),
    (
      "no context takeover",
      parse_deflate_response(
        [b"permessage-deflate; client_no_context_takeover".as_slice()],
        &DeflateOffer::new().with_client_no_context_takeover(true),
      )
      .unwrap(),
    ),
  ];

  for (label, params) in configs {
    let neg = Negotiated::none().with_deflate(Some(params));
    let mut cli = client_conn(&neg, ConnectionConfig::new(), 121);
    let mut buf = vec![0u8; 4096];
    let mut chunk = Vec::new();

    for msg in ["compressed-one", "compressed-two", "compressed-three"] {
      let n = cli.encode_text_compressed(msg, &mut buf).unwrap();
      chunk.extend_from_slice(&buf[..n]);
    }
    cli.close(CloseCode::Normal, "all-sent").unwrap();
    let close_frames = drain_transmit(&mut cli);
    assert_eq!(close_frames.len(), 1);
    chunk.extend_from_slice(&close_frames[0]);
    // Trailing frame behind Close must be ignored.
    chunk.extend_from_slice(&encode_wire_frame(
      Opcode::Text,
      true,
      false,
      Some([7, 7, 7, 7]),
      b"after-close-ignored",
    ));

    // Deliver into Open server AND into CloseSent server.
    for close_sent_first in [false, true] {
      let mut srv = server_conn(&neg, ConnectionConfig::new());
      if close_sent_first {
        srv.close(CloseCode::Normal, "srv-closing").unwrap();
        assert_eq!(drain_transmit(&mut srv).len(), 1);
      }

      let evs = fold(drain(&mut srv, &chunk));
      assert_eq!(
        evs,
        vec![
          Ev::Start(MessageKind::Text, true),
          Ev::Text("compressed-one".to_owned()),
          Ev::End,
          Ev::Start(MessageKind::Text, true),
          Ev::Text("compressed-two".to_owned()),
          Ev::End,
          Ev::Start(MessageKind::Text, true),
          Ev::Text("compressed-three".to_owned()),
          Ev::End,
          Ev::CloseRecv(1000, "all-sent".to_owned()),
          Ev::Closed(1000, true),
        ],
        "{label} (close_sent_first={close_sent_first})"
      );
      assert!(srv.is_terminal());
      if close_sent_first {
        assert!(drain_transmit(&mut srv).is_empty());
      } else {
        assert_eq!(drain_transmit(&mut srv).len(), 1);
      }
    }
  }
}
