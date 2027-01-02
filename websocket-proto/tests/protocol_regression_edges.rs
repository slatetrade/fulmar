//! Protocol regression edge tests for `websocket-proto`.

use core::time::Duration;
#[cfg(not(miri))]
use std::time::Instant as StdInstant;

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
use websocket_proto::MessageAssembler;
use websocket_proto::{
  Connection, ConnectionConfig, Instant, Negotiated, SliceAssembler,
  connection::{
    Event, HandleError, MessageKind,
    role::{Client, Server},
  },
  frame::{CloseCode, Decoded, FrameHeader, Opcode, decode_close_payload, mask},
  handshake::{
    ExtraHeaders,
    h1::{
      Accept, ClientHandshake, ClientHandshakeError, ClientOptions, ClientProgress,
      ServerHandshake, ServerHandshakeError, ServerProgress,
    },
  },
};

const MASK_KEY: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Tick(u64);

impl Instant for Tick {
  fn checked_add_duration(self, duration: Duration) -> Option<Self> {
    u64::try_from(duration.as_micros())
      .ok()
      .and_then(|micros| self.0.checked_add(micros))
      .map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
    self.0.checked_sub(earlier.0).map(Duration::from_micros)
  }
}

/// Deterministic RNG yielding the RFC 6455 §1.2 sample nonce (`"the sample nonce"`),
/// whose `Sec-WebSocket-Accept` is `"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="`.
struct SampleNonceRng;

impl rand_core::TryRng for SampleNonceRng {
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
    for (slot, byte) in dest.iter_mut().zip(b"the sample nonce".iter().cycle()) {
      *slot = *byte;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
  Start {
    kind: MessageKind,
    compressed: bool,
    skipped: bool,
  },
  Text(String),
  Binary(Vec<u8>),
  End,
  Abandoned,
  Ping(Vec<u8>),
  Pong(Vec<u8>),
  CloseReceived(CloseCode, String),
  Closed(CloseCode, bool),
}

fn drain_events<Ro: websocket_proto::connection::role::Role>(
  conn: &mut Connection<Tick, Ro>,
  now: Tick,
  wire: &[u8],
) -> Vec<Ev> {
  let mut buf = wire.to_vec();
  let mut events = conn.handle(now, &mut buf).expect("connection not terminal");
  let mut out = Vec::new();
  while let Some(ev) = events.next() {
    out.push(match ev {
      Event::MessageStart(s) => Ev::Start {
        kind: s.kind(),
        compressed: s.compressed(),
        skipped: s.skipped(),
      },
      Event::TextChunk(t) => Ev::Text(format!("{}{}", t.prefix(), t.body())),
      Event::BinaryChunk(b) => Ev::Binary(b.to_vec()),
      Event::MessageEnd => Ev::End,
      Event::MessageAbandoned => Ev::Abandoned,
      Event::Ping(p) => Ev::Ping(p.as_slice().to_vec()),
      Event::Pong(p) => Ev::Pong(p.as_slice().to_vec()),
      Event::CloseReceived(c) => Ev::CloseReceived(c.code(), c.reason().to_string()),
      Event::Closed(c) => Ev::Closed(c.code(), c.clean()),
      other => panic!("unexpected event variant: {other:?}"),
    });
  }
  out
}

fn drain_transmitted_frames<Ro: websocket_proto::connection::role::Role>(
  conn: &mut Connection<Tick, Ro>,
  now: Tick,
) -> Vec<(FrameHeader, Vec<u8>)> {
  let mut frames = Vec::new();
  let mut scratch = [0u8; 256];
  while let Some(n) = conn
    .poll_transmit(now, &mut scratch)
    .expect("poll_transmit")
  {
    let raw = &scratch[..n];
    let Decoded::Complete(decoded) = FrameHeader::decode(raw).expect("valid emitted header") else {
      panic!("incomplete emitted frame header");
    };
    let hdr = decoded.header();
    let mut payload = raw[decoded.consumed()..].to_vec();
    if let Some(key) = hdr.mask() {
      mask(&mut payload, key, 0);
    }
    frames.push((hdr, payload));
  }
  frames
}

fn encode_frame(header: FrameHeader, payload: &[u8]) -> Vec<u8> {
  let mut out = vec![0u8; header.header_len() + payload.len()];
  let n = header.encode(&mut out).expect("header encodes");
  out[n..].copy_from_slice(payload);
  if let Some(key) = header.mask() {
    mask(&mut out[n..], key, 0);
  }
  out
}

fn encode_header_only(header: FrameHeader) -> Vec<u8> {
  let mut out = vec![0u8; header.header_len()];
  let n = header.encode(&mut out).expect("header encodes");
  out.truncate(n);
  out
}

fn masked_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
  let hdr = FrameHeader::new(opcode, payload.len() as u64)
    .with_fin(fin)
    .with_mask(Some(MASK_KEY));
  encode_frame(hdr, payload)
}

fn run_with_bounded_stack<F: FnOnce() + Send + 'static>(f: F) {
  #[cfg(miri)]
  {
    f();
  }
  #[cfg(not(miri))]
  {
    std::thread::Builder::new()
      .name("bounded-stack-ws".into())
      .stack_size(512 * 1024)
      .spawn(f)
      .expect("spawn bounded-stack thread")
      .join()
      .expect("bounded-stack thread panicked");
  }
}

// ---------------------------------------------------------------------------
// 64-bit cumulative message-size overflow protection
// ---------------------------------------------------------------------------

#[test]
fn continuation_near_i64_max_cannot_wrap_cumulative_message_size() {
  // Non-final 8-byte fragment followed by a continuation declaring a length near 2^63.
  let near_limits = [
    i64::MAX as u64,
    (i64::MAX as u64) - 7, // 8 + (2^63 - 8) == 2^63 (wraps signed i64)
    (1u64 << 62) + 1,
  ];

  for declared in near_limits {
    let config = ConnectionConfig::new()
      .with_max_frame_payload(1024)
      .with_max_message_size(1024);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));

    let mut wire = masked_frame(Opcode::Binary, false, b"12345678");
    let cont_hdr = FrameHeader::new(Opcode::Continuation, declared)
      .with_fin(true)
      .with_mask(Some(MASK_KEY));
    wire.extend_from_slice(&encode_header_only(cont_hdr));

    let events = drain_events(&mut conn, Tick(0), &wire);
    assert_eq!(
      events,
      [
        Ev::Start {
          kind: MessageKind::Binary,
          compressed: false,
          skipped: false,
        },
        Ev::Binary(b"12345678".to_vec()),
        Ev::Closed(CloseCode::MessageTooBig, false),
      ],
      "declared continuation length {declared:#x} must trigger 1009 without wrapping"
    );
    assert!(conn.is_terminal());
    let mut extra = [0u8; 4];
    assert_eq!(
      conn.handle(Tick(1), &mut extra).unwrap_err(),
      HandleError::Terminal
    );

    let sent = drain_transmitted_frames(&mut conn, Tick(1));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0.opcode(), Opcode::Close);
    let close = decode_close_payload(&sent[0].1).expect("valid close payload");
    assert_eq!(close.code(), CloseCode::MessageTooBig);
  }

  // Even if max_frame_payload allows i64::MAX, incremental chunk accumulation must
  // still enforce max_message_size via saturating addition rather than wrapping.
  {
    let config = ConnectionConfig::new()
      .with_max_frame_payload(i64::MAX as u64)
      .with_max_message_size(16);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));

    let mut wire = masked_frame(Opcode::Binary, false, b"12345678");
    let cont_hdr = FrameHeader::new(Opcode::Continuation, i64::MAX as u64)
      .with_fin(true)
      .with_mask(Some(MASK_KEY));
    wire.extend_from_slice(&encode_header_only(cont_hdr));
    let mut chunk = [0xAAu8; 16];
    mask(&mut chunk, MASK_KEY, 0);
    wire.extend_from_slice(&chunk);

    let events = drain_events(&mut conn, Tick(0), &wire);
    assert_eq!(
      events,
      [
        Ev::Start {
          kind: MessageKind::Binary,
          compressed: false,
          skipped: false,
        },
        Ev::Binary(b"12345678".to_vec()),
        Ev::Closed(CloseCode::MessageTooBig, false),
      ]
    );
    assert!(conn.is_terminal());
  }

  // Raw wire continuation with MSB-set 64-bit length (0xFFFF_FFFF_FFFF_FFF8, where
  // 8 + len would wrap u64 to 0) is rejected at header decode with 1002 ProtocolError.
  {
    let config = ConnectionConfig::new()
      .with_max_frame_payload(1024)
      .with_max_message_size(1024);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));

    let mut wire = masked_frame(Opcode::Binary, false, b"12345678");
    // FIN=1, Continuation (0x80), MASK=1 + len7=127 (0xFF), 8-byte len = 2^64 - 8, 4-byte mask.
    wire.extend_from_slice(&[0x80, 0xFF]);
    wire.extend_from_slice(&(u64::MAX - 7).to_be_bytes());
    wire.extend_from_slice(&MASK_KEY);

    let events = drain_events(&mut conn, Tick(0), &wire);
    assert_eq!(
      events,
      [
        Ev::Start {
          kind: MessageKind::Binary,
          compressed: false,
          skipped: false,
        },
        Ev::Binary(b"12345678".to_vec()),
        Ev::Closed(CloseCode::ProtocolError, false),
      ]
    );
    assert!(conn.is_terminal());
  }
}

// ---------------------------------------------------------------------------
// Zero pre-allocation from untrusted header-declared payload lengths
// ---------------------------------------------------------------------------

#[test]
fn header_only_large_declared_length_does_not_preallocate_on_slice_assembler() {
  // Valid 60 MiB header with 0 payload bytes must emit MessageStart cleanly without
  // reserving or rejecting in SliceAssembler (which has only a 64-byte stack buffer).
  let config = ConnectionConfig::new()
    .with_max_frame_payload(64 << 20)
    .with_max_message_size(64 << 20);
  let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));
  let mut asm = SliceAssembler::new([0u8; 64]);

  let hdr = FrameHeader::new(Opcode::Binary, 60 * 1024 * 1024)
    .with_fin(true)
    .with_mask(Some(MASK_KEY));
  let mut wire = encode_header_only(hdr);

  let mut saw_start = false;
  let mut events = conn.handle(Tick(0), &mut wire).expect("handle header");
  while let Some(ev) = events.next() {
    if let Event::MessageStart(s) = ev {
      assert_eq!(s.kind(), MessageKind::Binary);
      assert!(!s.compressed());
      assert!(!s.skipped());
      saw_start = true;
    }
    assert!(
      asm.push(&ev).expect("header-only must not fail").is_none(),
      "incomplete payload must not yield a finished message"
    );
  }
  drop(events);
  assert!(saw_start);
  assert!(!conn.is_terminal());

  // Header exceeding default 16 MiB max_frame_payload with 0 payload bytes fails immediately
  // at header decode with 1009 without waiting for payload bytes.
  let mut default_conn = Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new(),
    Server::new(),
    Tick(0),
  );
  let events = drain_events(&mut default_conn, Tick(0), &encode_header_only(hdr));
  assert_eq!(events, [Ev::Closed(CloseCode::MessageTooBig, false)]);
  assert!(default_conn.is_terminal());
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[test]
fn header_only_large_declared_length_does_not_preallocate_message_assembler() {
  // 1. Single connection declaring a 60 MiB payload (<= 64 MiB default max_message_size)
  //    with zero payload bytes transmitted: buffered stays 0 until real bytes arrive.
  {
    let config = ConnectionConfig::new()
      .with_max_frame_payload(64 << 20)
      .with_max_message_size(64 << 20);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));
    let mut asm = MessageAssembler::new(64 << 20);

    let hdr = FrameHeader::new(Opcode::Binary, 60 * 1024 * 1024)
      .with_fin(true)
      .with_mask(Some(MASK_KEY));
    let mut wire = encode_header_only(hdr);

    let mut saw_start = false;
    let mut events = conn.handle(Tick(0), &mut wire).expect("handle header");
    while let Some(ev) = events.next() {
      if matches!(ev, Event::MessageStart(_)) {
        saw_start = true;
      }
      assert!(asm.push(&ev).expect("no allocation error").is_none());
    }
    drop(events);
    assert!(saw_start);
    assert_eq!(asm.buffered(), 0);
    assert!(!conn.is_terminal());

    // Delivering 16 real payload bytes buffers only those 16 bytes.
    let mut chunk = [0x55u8; 16];
    mask(&mut chunk, MASK_KEY, 0);
    let mut events = conn.handle(Tick(1), &mut chunk).expect("handle chunk");
    while let Some(ev) = events.next() {
      assert!(asm.push(&ev).expect("small chunk fits").is_none());
    }
    drop(events);
    assert_eq!(asm.buffered(), 16);
  }

  // 2. Unallocatable 1 PiB declared length with 0 payload bytes: any pre-allocation
  //    from header.payload_len() would fail with OutOfMemory or abort the process.
  {
    let declared: u64 = 1u64 << 50;
    let config = ConnectionConfig::new()
      .with_max_frame_payload(declared)
      .with_max_message_size(declared);
    let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));
    let mut asm = MessageAssembler::new(usize::MAX);

    let hdr = FrameHeader::new(Opcode::Binary, declared)
      .with_fin(true)
      .with_mask(Some(MASK_KEY));
    let mut wire = encode_header_only(hdr);
    let mut events = conn
      .handle(Tick(0), &mut wire)
      .expect("handle 1 PiB header");
    while let Some(ev) = events.next() {
      assert!(
        asm
          .push(&ev)
          .expect("must not pre-allocate 1 PiB")
          .is_none(),
        "0 payload bytes cannot finish message"
      );
    }
    drop(events);
    assert_eq!(asm.buffered(), 0);
    assert!(!conn.is_terminal());
  }

  // 3. Many simultaneous live connections each holding a 60 MiB header-only frame
  //    (15 GiB total declared on native hosts) stay lightweight with 0 buffered bytes.
  {
    let live_count = if cfg!(miri) { 8 } else { 256 };
    let config = ConnectionConfig::new()
      .with_max_frame_payload(64 << 20)
      .with_max_message_size(64 << 20);
    let hdr = FrameHeader::new(Opcode::Binary, 60 * 1024 * 1024)
      .with_fin(true)
      .with_mask(Some(MASK_KEY));
    let hdr_bytes = encode_header_only(hdr);

    let mut sessions = Vec::with_capacity(live_count);
    for _ in 0..live_count {
      let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));
      let mut asm = MessageAssembler::new(64 << 20);
      let mut wire = hdr_bytes.clone();
      let mut events = conn.handle(Tick(0), &mut wire).expect("handle header");
      while let Some(ev) = events.next() {
        assert!(asm.push(&ev).expect("push start").is_none());
      }
      drop(events);
      assert_eq!(asm.buffered(), 0);
      sessions.push((conn, asm));
    }
    assert_eq!(sessions.len(), live_count);
  }
}

// ---------------------------------------------------------------------------
// O(1) cursor advance over many tiny chunks and frames
// ---------------------------------------------------------------------------

#[test]
fn single_byte_chunks_and_many_tiny_frames_advance_linearly() {
  // 1. Feed a stream of many frames 1 byte at a time and verify exact delivery.
  let frame_count: usize = if cfg!(miri) { 64 } else { 512 };
  let mut wire = Vec::new();
  for i in 0..frame_count {
    let payload = format!("m{i:04}");
    wire.extend_from_slice(&masked_frame(Opcode::Text, true, payload.as_bytes()));
  }

  let mut conn = Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new(),
    Server::new(),
    Tick(0),
  );
  let mut decoded_messages = Vec::with_capacity(frame_count);
  let mut current = String::new();
  for (step, &byte) in wire.iter().enumerate() {
    let mut single = [byte];
    let mut events = conn
      .handle(Tick(step as u64), &mut single)
      .expect("single-byte chunk");
    while let Some(ev) = events.next() {
      match ev {
        Event::MessageStart(s) => {
          assert_eq!(s.kind(), MessageKind::Text);
          current.clear();
        }
        Event::TextChunk(t) => {
          current.push_str(t.prefix());
          current.push_str(t.body());
        }
        Event::MessageEnd => {
          decoded_messages.push(core::mem::take(&mut current));
        }
        other => panic!("unexpected event in single-byte feed: {other:?}"),
      }
    }
  }
  assert_eq!(decoded_messages.len(), frame_count);
  for (i, msg) in decoded_messages.iter().enumerate() {
    assert_eq!(msg, &format!("m{i:04}"));
  }
  assert!(!conn.is_terminal());

  // 2. Feed tens of thousands of tiny 1-byte-payload frames in ONE contiguous buffer
  //    to exercise O(1) slice::split_at_mut advancement in Events::take_front.
  let burst_count: usize = if cfg!(miri) { 128 } else { 32_000 };
  let mut burst = Vec::with_capacity(burst_count * 7);
  for i in 0..burst_count {
    let b = (i & 0xFF) as u8;
    burst.extend_from_slice(&masked_frame(Opcode::Binary, true, &[b]));
  }

  let mut conn = Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new(),
    Server::new(),
    Tick(0),
  );
  #[cfg(not(miri))]
  let start = StdInstant::now();
  let mut count = 0usize;
  let mut events = conn.handle(Tick(0), &mut burst).expect("handle burst");
  while let Some(ev) = events.next() {
    if let Event::BinaryChunk(chunk) = ev {
      assert_eq!(chunk, &[(count & 0xFF) as u8]);
      count += 1;
    }
  }
  drop(events);
  assert_eq!(count, burst_count);
  assert!(!conn.is_terminal());
  #[cfg(not(miri))]
  {
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(5),
      "32,000 tiny frames took {elapsed:?}; cursor advance must stay O(1) per step"
    );
  }
}

// ---------------------------------------------------------------------------
// Iterative processing of long control-only and zero-byte streams (O(1) stack)
// ---------------------------------------------------------------------------

#[test]
fn thousands_of_empty_control_and_data_frames_process_iteratively_without_stack_overflow() {
  run_with_bounded_stack(|| {
    let n: usize = if cfg!(miri) { 256 } else { 10_000 };

    // 1. 10,000 consecutive empty masked Pings in one buffer.
    let ping = masked_frame(Opcode::Ping, true, &[]);
    let mut wire = Vec::with_capacity(n * ping.len() + 32);
    for _ in 0..n {
      wire.extend_from_slice(&ping);
    }
    wire.extend_from_slice(&masked_frame(Opcode::Text, true, b"after-pings"));

    let mut conn = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::new(),
      Server::new(),
      Tick(0),
    );
    let mut pings = 0usize;
    let mut text = String::new();
    let mut events = conn.handle(Tick(0), &mut wire).expect("handle ping stream");
    while let Some(ev) = events.next() {
      match ev {
        Event::Ping(p) => {
          assert!(p.as_slice().is_empty());
          pings += 1;
        }
        Event::TextChunk(t) => {
          text.push_str(t.prefix());
          text.push_str(t.body());
        }
        Event::MessageStart(_) | Event::MessageEnd => {}
        other => panic!("unexpected event: {other:?}"),
      }
    }
    drop(events);
    assert_eq!(pings, n);
    assert_eq!(text, "after-pings");
    assert!(!conn.is_terminal());

    // Pong queue remains bounded even after 10,000 consecutive Pings.
    let pongs = drain_transmitted_frames(&mut conn, Tick(0));
    assert!(!pongs.is_empty());
    assert!(pongs.len() <= 17);

    // 2. 10,000 consecutive empty masked Pongs followed by a sentinel message.
    let pong = masked_frame(Opcode::Pong, true, &[]);
    let mut pong_wire = Vec::with_capacity(n * pong.len() + 32);
    for _ in 0..n {
      pong_wire.extend_from_slice(&pong);
    }
    pong_wire.extend_from_slice(&masked_frame(Opcode::Text, true, b"after-pongs"));
    let mut pong_count = 0usize;
    let mut after_pongs = String::new();
    let mut events = conn
      .handle(Tick(1), &mut pong_wire)
      .expect("handle pong stream");
    while let Some(ev) = events.next() {
      match ev {
        Event::Pong(p) => {
          assert!(p.as_slice().is_empty());
          pong_count += 1;
        }
        Event::TextChunk(t) => {
          after_pongs.push_str(t.prefix());
          after_pongs.push_str(t.body());
        }
        Event::MessageStart(_) | Event::MessageEnd => {}
        other => panic!("unexpected event: {other:?}"),
      }
    }
    drop(events);
    assert_eq!(pong_count, n);
    assert_eq!(after_pongs, "after-pongs");

    // 3. 10,000 consecutive zero-byte Text frames followed by a sentinel message.
    let empty_text = masked_frame(Opcode::Text, true, &[]);
    let mut empty_wire = Vec::with_capacity(n * empty_text.len() + 32);
    for _ in 0..n {
      empty_wire.extend_from_slice(&empty_text);
    }
    empty_wire.extend_from_slice(&masked_frame(Opcode::Text, true, b"after-empty"));
    let mut ends = 0usize;
    let mut tail = String::new();
    let mut events = conn
      .handle(Tick(2), &mut empty_wire)
      .expect("handle empty data frames");
    while let Some(ev) = events.next() {
      match ev {
        Event::MessageEnd => ends += 1,
        Event::TextChunk(t) => {
          tail.push_str(t.prefix());
          tail.push_str(t.body());
        }
        Event::MessageStart(_) => {}
        other => panic!("unexpected event: {other:?}"),
      }
    }
    drop(events);
    assert_eq!(ends, n + 1);
    assert_eq!(tail, "after-empty");
    assert!(!conn.is_terminal());
  });
}

// ---------------------------------------------------------------------------
// Reserved RSV bits rejection (RFC 6455 §5.2 / RFC 7692 §6.1)
// ---------------------------------------------------------------------------

#[test]
fn non_zero_rsv2_rsv3_and_control_or_continuation_rsv1_fail_with_1002() {
  // Server direction (masked inbound frames).
  let cases: &[(&str, bool, FrameHeader, &[u8])] = &[
    (
      "text rsv2",
      false,
      FrameHeader::new(Opcode::Text, 2)
        .with_rsv2(true)
        .with_mask(Some(MASK_KEY)),
      b"hi",
    ),
    (
      "binary rsv2",
      false,
      FrameHeader::new(Opcode::Binary, 2)
        .with_rsv2(true)
        .with_mask(Some(MASK_KEY)),
      b"hi",
    ),
    (
      "ping rsv2",
      false,
      FrameHeader::new(Opcode::Ping, 0)
        .with_rsv2(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "pong rsv2",
      false,
      FrameHeader::new(Opcode::Pong, 0)
        .with_rsv2(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "close rsv2",
      false,
      FrameHeader::new(Opcode::Close, 0)
        .with_rsv2(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "continuation rsv2",
      true,
      FrameHeader::new(Opcode::Continuation, 1)
        .with_rsv2(true)
        .with_mask(Some(MASK_KEY)),
      b"b",
    ),
    (
      "text rsv3",
      false,
      FrameHeader::new(Opcode::Text, 2)
        .with_rsv3(true)
        .with_mask(Some(MASK_KEY)),
      b"hi",
    ),
    (
      "binary rsv3",
      false,
      FrameHeader::new(Opcode::Binary, 2)
        .with_rsv3(true)
        .with_mask(Some(MASK_KEY)),
      b"hi",
    ),
    (
      "ping rsv3",
      false,
      FrameHeader::new(Opcode::Ping, 0)
        .with_rsv3(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "pong rsv3",
      false,
      FrameHeader::new(Opcode::Pong, 0)
        .with_rsv3(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "close rsv3",
      false,
      FrameHeader::new(Opcode::Close, 0)
        .with_rsv3(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "continuation rsv3",
      true,
      FrameHeader::new(Opcode::Continuation, 1)
        .with_rsv3(true)
        .with_mask(Some(MASK_KEY)),
      b"b",
    ),
    (
      "ping rsv1",
      false,
      FrameHeader::new(Opcode::Ping, 0)
        .with_rsv1(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "pong rsv1",
      false,
      FrameHeader::new(Opcode::Pong, 0)
        .with_rsv1(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "close rsv1",
      false,
      FrameHeader::new(Opcode::Close, 0)
        .with_rsv1(true)
        .with_mask(Some(MASK_KEY)),
      b"",
    ),
    (
      "continuation rsv1",
      true,
      FrameHeader::new(Opcode::Continuation, 1)
        .with_rsv1(true)
        .with_mask(Some(MASK_KEY)),
      b"b",
    ),
  ];

  for &(label, needs_open_message, header, payload) in cases {
    let mut conn = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::new(),
      Server::new(),
      Tick(0),
    );
    let mut wire = Vec::new();
    if needs_open_message {
      wire.extend_from_slice(&masked_frame(Opcode::Text, false, b"a"));
    }
    wire.extend_from_slice(&encode_frame(header, payload));

    let events = drain_events(&mut conn, Tick(0), &wire);
    assert_eq!(
      events.last(),
      Some(&Ev::Closed(CloseCode::ProtocolError, false)),
      "server must reject {label} with 1002"
    );
    assert!(conn.is_terminal(), "{label}: must be terminal");

    let sent = drain_transmitted_frames(&mut conn, Tick(1));
    assert_eq!(sent.len(), 1, "{label}: one 1002 close frame");
    assert_eq!(sent[0].0.opcode(), Opcode::Close);
    let close = decode_close_payload(&sent[0].1).expect("valid close payload");
    assert_eq!(close.code(), CloseCode::ProtocolError, "{label}");
  }

  // Client direction (unmasked inbound frames).
  for &(label, needs_open_message, header, payload) in cases {
    let mut conn = Connection::new(
      &Negotiated::none(),
      ConnectionConfig::new(),
      Client::new(SampleNonceRng),
      Tick(0),
    );
    let mut wire = Vec::new();
    if needs_open_message {
      wire.extend_from_slice(&encode_frame(
        FrameHeader::new(Opcode::Text, 1).with_fin(false),
        b"a",
      ));
    }
    wire.extend_from_slice(&encode_frame(header.with_mask(None), payload));

    let events = drain_events(&mut conn, Tick(0), &wire);
    assert_eq!(
      events.last(),
      Some(&Ev::Closed(CloseCode::ProtocolError, false)),
      "client must reject {label} with 1002"
    );
    assert!(conn.is_terminal(), "client {label}: must be terminal");
  }
}

// ---------------------------------------------------------------------------
// 64-bit payload length comparison against max_frame_payload before narrowing
// ---------------------------------------------------------------------------

#[test]
fn payload_lengths_above_u32_max_are_compared_in_u64_without_truncation() {
  // Lengths whose low 32 bits are tiny (0, 1, 5) so naive `as usize` truncation
  // on 32-bit targets would falsely fall within max_frame_payload and control_cap.
  let over_u32_lengths: &[u64] = &[
    0x0000_0001_0000_0000, // truncates to 0 on 32-bit
    0x0000_0001_0000_0001, // truncates to 1 on 32-bit
    0x0000_0002_0000_0005, // truncates to 5 on 32-bit
    0x7FFF_FFFF_FFFF_FFFF, // max RFC 6455 §5.2 63-bit length
  ];

  // 1. Data frames under both default (16 MiB) and small (64 B) max_frame_payload.
  for config in [
    ConnectionConfig::new(),
    ConnectionConfig::new()
      .with_max_frame_payload(64)
      .with_max_message_size(64),
  ] {
    for &declared in over_u32_lengths {
      for opcode in [Opcode::Binary, Opcode::Text] {
        let mut conn = Connection::new(&Negotiated::none(), config, Server::new(), Tick(0));
        let hdr = FrameHeader::new(opcode, declared)
          .with_fin(true)
          .with_mask(Some(MASK_KEY));
        let mut wire = encode_header_only(hdr);
        // Append 5 trailing bytes so a truncated 32-bit length of 0/1/5 would appear complete.
        wire.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55]);

        let events = drain_events(&mut conn, Tick(0), &wire);
        assert_eq!(
          events,
          [Ev::Closed(CloseCode::MessageTooBig, false)],
          "opcode={opcode:?}, declared={declared:#x} must fail immediately with 1009"
        );
        assert!(conn.is_terminal());

        let sent = drain_transmitted_frames(&mut conn, Tick(1));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0.opcode(), Opcode::Close);
        let close = decode_close_payload(&sent[0].1).expect("valid close");
        assert_eq!(close.code(), CloseCode::MessageTooBig);
      }
    }
  }

  // 2. Control frame with length > u32::MAX when max_frame_payload is u64::MAX must
  //    still fail control_cap (125 B) with 1002 ProtocolError rather than truncating.
  let wide_cfg = ConnectionConfig::new()
    .with_max_frame_payload(u64::MAX)
    .with_max_message_size(u64::MAX);
  for &declared in &[0x0000_0001_0000_0000u64, 0x0000_0001_0000_0001u64] {
    let mut conn = Connection::new(&Negotiated::none(), wide_cfg, Server::new(), Tick(0));
    let hdr = FrameHeader::new(Opcode::Ping, declared)
      .with_fin(true)
      .with_mask(Some(MASK_KEY));
    let mut wire = encode_header_only(hdr);
    wire.push(0x00);

    let events = drain_events(&mut conn, Tick(0), &wire);
    assert_eq!(
      events,
      [Ev::Closed(CloseCode::ProtocolError, false)],
      "control frame with declared={declared:#x} must fail with 1002"
    );
    assert!(conn.is_terminal());
  }
}

// ---------------------------------------------------------------------------
// Multi-line and ASCII case-insensitive Upgrade headers on HTTP/1.1 handshakes
// ---------------------------------------------------------------------------

#[test]
fn h1_server_and_client_inspect_repeated_and_mixed_case_upgrade_headers() {
  // Server accepts repeated Upgrade lines and comma-separated tokens case-insensitively.
  let valid_requests: &[(&str, &[u8])] = &[
    (
      "multi-line Upgrade with websocket on second line",
      b"GET /chat HTTP/1.1\r\n\
        Host: example.com\r\n\
        Upgrade: foo\r\n\
        Upgrade: websocket\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    ),
    (
      "multi-line Upgrade with comma lists and mixed case",
      b"GET /chat HTTP/1.1\r\n\
        Host: example.com\r\n\
        Upgrade: h2c, bar\r\n\
        Upgrade: baz, WebSocket\r\n\
        Connection: keep-alive\r\n\
        Connection: UpGrAdE\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    ),
    (
      "single-line mixed-case Upgrade",
      b"GET /chat HTTP/1.1\r\n\
        Host: example.com\r\n\
        Upgrade: WeBsOcKeT\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    ),
    (
      "comma-separated Upgrade list with versioned protocol and mixed case",
      b"GET /chat HTTP/1.1\r\n\
        Host: example.com\r\n\
        Upgrade: proto/1, WEBSOCKET, other\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    ),
  ];

  for &(label, req) in valid_requests {
    let mut hs = ServerHandshake::new();
    {
      let ServerProgress::Upgrade(mut pending) = hs.handle(req).expect(label) else {
        panic!("{label}: expected Upgrade");
      };
      assert_eq!(pending.request().path(), "/chat", "{label}");
      pending.validate_accept(&Accept::new()).expect(label);
    }
    let mut out = [0u8; 512];
    let (n, _negotiated) = hs
      .encode_response(&ExtraHeaders::new(), &mut out)
      .expect(label);
    assert!(
      out[..n].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"),
      "{label}: expected 101 response"
    );
  }

  // Server rejects repeated Upgrade lines when none contains the exact `websocket` token.
  let invalid_requests: &[(&str, &[u8])] = &[
    (
      "multi-line Upgrade without websocket",
      b"GET /chat HTTP/1.1\r\n\
        Host: example.com\r\n\
        Upgrade: foo\r\n\
        Upgrade: bar\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    ),
    (
      "prefix token websocket2 is not websocket",
      b"GET /chat HTTP/1.1\r\n\
        Host: example.com\r\n\
        Upgrade: websocket2\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    ),
  ];

  for &(label, req) in invalid_requests {
    let mut hs = ServerHandshake::new();
    let err = hs.handle(req).expect_err(label);
    assert_eq!(err, ServerHandshakeError::NotAnUpgrade, "{label}");
  }

  // Client accepts mixed-case and repeated all-websocket Upgrade lines in 101 responses.
  let valid_responses: &[(&str, &[u8])] = &[
    (
      "mixed-case Upgrade: WebSocket",
      b"HTTP/1.1 101 Switching Protocols\r\n\
        Upgrade: WebSocket\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    ),
    (
      "repeated Upgrade lines all case-insensitively matching websocket",
      b"HTTP/1.1 101 Switching Protocols\r\n\
        Upgrade: WebSocket\r\n\
        Upgrade: WEBSOCKET\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    ),
  ];

  for &(label, resp) in valid_responses {
    let hs = ClientHandshake::new(
      ClientOptions::new("example.com", "/chat"),
      &mut SampleNonceRng,
    )
    .expect("client handshake");
    let mut req_buf = [0u8; 512];
    let (_written, mut pending) = hs.encode_request(&mut req_buf).expect("encode request");
    match pending.handle(resp).expect(label) {
      ClientProgress::Complete { complete, .. } => {
        assert_eq!(complete.consumed(), resp.len(), "{label}");
      }
      other => panic!("{label}: expected Complete, got {other:?}"),
    }
  }

  // Client rejects a 101 response whose repeated Upgrade lines include any non-websocket member.
  {
    let hs = ClientHandshake::new(
      ClientOptions::new("example.com", "/chat"),
      &mut SampleNonceRng,
    )
    .expect("client handshake");
    let mut req_buf = [0u8; 512];
    let (_written, mut pending) = hs.encode_request(&mut req_buf).expect("encode request");
    let resp = b"HTTP/1.1 101 Switching Protocols\r\n\
      Upgrade: foo\r\n\
      Upgrade: WebSocket\r\n\
      Connection: Upgrade\r\n\
      Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    let err = pending
      .handle(resp)
      .expect_err("non-websocket member in 101 Upgrade must fail");
    assert_eq!(err, ClientHandshakeError::NotAnUpgrade);
  }
}

// ---------------------------------------------------------------------------
// permessage-deflate edge tests (RFC 7692)
// ---------------------------------------------------------------------------

#[cfg(feature = "deflate")]
mod deflate_edges {
  use super::*;
  use websocket_proto::negotiation::DeflateParams;

  fn deflate_negotiated() -> Negotiated {
    Negotiated::none().with_deflate(Some(DeflateParams::default()))
  }

  fn deflate_server(config: ConnectionConfig) -> Connection<Tick, Server> {
    Connection::new(&deflate_negotiated(), config, Server::new(), Tick(0))
  }

  fn deflate_client() -> Connection<Tick, Client<SampleNonceRng>> {
    Connection::new(
      &deflate_negotiated(),
      ConnectionConfig::new(),
      Client::new(SampleNonceRng),
      Tick(0),
    )
  }

  fn masked_rsv1_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
    let hdr = FrameHeader::new(opcode, payload.len() as u64)
      .with_fin(fin)
      .with_rsv1(true)
      .with_mask(Some(MASK_KEY));
    encode_frame(hdr, payload)
  }

  /// Builds an RFC 7692 raw-DEFLATE fixed-Huffman payload expanding to
  /// `1 + repeats * 258` copies of `b'A'` with the trailing `00 00 FF FF` stripped.
  fn fixed_block_repeat_a(repeats: usize) -> Vec<u8> {
    struct BitWriter {
      out: Vec<u8>,
      acc: u32,
      bits: u8,
    }

    impl BitWriter {
      fn push_bits(&mut self, value: u32, count: u8) {
        let mask = (1u32 << count) - 1;
        self.acc |= (value & mask) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
          self.out.push((self.acc & 0xFF) as u8);
          self.acc >>= 8;
          self.bits -= 8;
        }
      }

      fn push_huff(&mut self, code: u32, count: u8) {
        for shift in (0..count).rev() {
          self.push_bits((code >> shift) & 1, 1);
        }
      }

      fn push_litlen(&mut self, symbol: u16) {
        match symbol {
          0..=143 => self.push_huff(0x30 + u32::from(symbol), 8),
          144..=255 => self.push_huff(0x190 + u32::from(symbol - 144), 9),
          256..=279 => self.push_huff(u32::from(symbol - 256), 7),
          280..=287 => self.push_huff(0xC0 + u32::from(symbol - 280), 8),
          _ => panic!("invalid fixed-Huffman symbol {symbol}"),
        }
      }

      fn align(&mut self) {
        if self.bits > 0 {
          self.out.push((self.acc & 0xFF) as u8);
          self.acc = 0;
          self.bits = 0;
        }
      }
    }

    let mut w = BitWriter {
      out: Vec::with_capacity((repeats * 13) / 8 + 8),
      acc: 0,
      bits: 0,
    };
    w.push_bits(0, 1); // BFINAL = 0
    w.push_bits(1, 2); // BTYPE = 01 (fixed Huffman)
    w.push_litlen(u16::from(b'A'));
    for _ in 0..repeats {
      w.push_litlen(285); // length 258
      w.push_huff(0, 5); // distance 1
    }
    w.push_litlen(256); // end of block
    w.push_bits(0, 3); // empty non-final stored-block header (00 00 FF FF stripped)
    w.align();
    w.out
  }

  #[test]
  fn deflate_bomb_aborts_synchronously_on_first_window_past_cap() {
    // Exact boundary check with a 214-byte payload inflating to 33,541 bytes (> 32 KiB window).
    let small_bomb = fixed_block_repeat_a(130);
    assert_eq!(small_bomb.len(), 214);
    let expected_len = 1 + 130 * 258;

    // Positive control: cap == exact inflated length succeeds.
    {
      let config = ConnectionConfig::new().with_max_message_size(expected_len as u64);
      let mut conn = deflate_server(config);
      let wire = masked_rsv1_frame(Opcode::Binary, true, &small_bomb);
      let events = drain_events(&mut conn, Tick(0), &wire);
      assert_eq!(
        events,
        [
          Ev::Start {
            kind: MessageKind::Binary,
            compressed: true,
            skipped: false,
          },
          Ev::Binary(vec![b'A'; expected_len]),
          Ev::End,
        ]
      );
      assert!(!conn.is_terminal());
    }

    // One byte below and tiny cap: fails synchronously with 1009 and zero chunks yielded.
    for cap in [1024u64, (expected_len - 1) as u64] {
      let config = ConnectionConfig::new().with_max_message_size(cap);
      let mut conn = deflate_server(config);
      let wire = masked_rsv1_frame(Opcode::Binary, true, &small_bomb);
      let events = drain_events(&mut conn, Tick(0), &wire);
      assert_eq!(
        events,
        [
          Ev::Start {
            kind: MessageKind::Binary,
            compressed: true,
            skipped: false,
          },
          Ev::Closed(CloseCode::MessageTooBig, false),
        ],
        "cap={cap}: must yield zero payload chunks and abort with 1009"
      );
      assert!(conn.is_terminal());
    }

    // Huge bomb (~64 MiB inflated from ~412 KiB wire) fragmented across two frames plus
    // a trailing frame in the same buffer: aborts synchronously on the first frame pass
    // past 32 KiB without decompressing the remaining ~64 MiB or parsing later frames.
    #[cfg(not(miri))]
    {
      let huge_bomb = fixed_block_repeat_a(260_000);
      assert!(huge_bomb.len() < 512 * 1024);

      let (first_frag, rest_frag) = huge_bomb.split_at(4096);
      let mut wire = masked_rsv1_frame(Opcode::Binary, false, first_frag);
      wire.extend_from_slice(&masked_frame(Opcode::Continuation, true, rest_frag));
      wire.extend_from_slice(&masked_frame(Opcode::Text, true, b"must-not-parse"));

      let config = ConnectionConfig::new()
        .with_max_frame_payload(1 << 20)
        .with_max_message_size(1024);
      let mut conn = deflate_server(config);

      let start = StdInstant::now();
      let events = drain_events(&mut conn, Tick(0), &wire);
      let elapsed = start.elapsed();

      assert_eq!(
        events,
        [
          Ev::Start {
            kind: MessageKind::Binary,
            compressed: true,
            skipped: false,
          },
          Ev::Closed(CloseCode::MessageTooBig, false),
        ]
      );
      assert!(conn.is_terminal());
      assert!(
        elapsed < Duration::from_secs(2),
        "64 MiB bomb must abort on first 32 KiB pass, took {elapsed:?}"
      );

      let sent = drain_transmitted_frames(&mut conn, Tick(1));
      assert_eq!(sent.len(), 1);
      assert_eq!(sent[0].0.opcode(), Opcode::Close);
      let close = decode_close_payload(&sent[0].1).expect("close payload");
      assert_eq!(close.code(), CloseCode::MessageTooBig);

      let mut extra = [0u8; 4];
      assert_eq!(
        conn.handle(Tick(1), &mut extra).unwrap_err(),
        HandleError::Terminal
      );
    }
  }

  #[test]
  fn error_after_compressed_frame_halts_parsing_same_buffer_without_panicking() {
    let mut client = deflate_client();
    let mut compressed_ok = vec![0u8; 128];
    let n = client
      .encode_text_compressed("hello compressed", &mut compressed_ok)
      .expect("encode compressed");
    compressed_ok.truncate(n);

    // Invalid-UTF-8 payloads in both uncompressed and compressed (raw stored DEFLATE block) forms.
    let uncompressed_bad_utf8 = masked_frame(Opcode::Text, true, &[0xFF, 0xFE, 0x80]);
    let stored_bad_utf8 = [0x00u8, 0x03, 0x00, 0xFC, 0xFF, 0xFF, 0xFE, 0x80, 0x00];
    let compressed_bad_utf8 = masked_rsv1_frame(Opcode::Text, true, &stored_bad_utf8);

    for (label, bad_frame, bad_compressed) in [
      ("uncompressed invalid utf-8", uncompressed_bad_utf8, false),
      ("compressed invalid utf-8", compressed_bad_utf8, true),
    ] {
      let mut wire = compressed_ok.clone();
      wire.extend_from_slice(&bad_frame);
      // Trailing bytes in the SAME buffer behind the failing frame: a Ping (must not
      // queue a Pong), a valid Text frame (must not deliver), and malformed garbage.
      wire.extend_from_slice(&masked_frame(Opcode::Ping, true, b"ignored"));
      wire.extend_from_slice(&masked_frame(Opcode::Text, true, b"unreachable"));
      wire.extend_from_slice(&[0xFF, 0xFF, 0x88, 0x01, 0xDE, 0xAD]);

      let mut server = deflate_server(ConnectionConfig::new());
      let events = drain_events(&mut server, Tick(0), &wire);
      assert_eq!(
        events,
        [
          Ev::Start {
            kind: MessageKind::Text,
            compressed: true,
            skipped: false,
          },
          Ev::Text("hello compressed".to_string()),
          Ev::End,
          Ev::Start {
            kind: MessageKind::Text,
            compressed: bad_compressed,
            skipped: false,
          },
          Ev::Closed(CloseCode::InvalidFramePayload, false),
        ],
        "{label}: parsing must halt immediately after 1007"
      );
      assert!(server.is_terminal(), "{label}");

      // Only the 1007 Close frame is queued; trailing Ping in the same buffer produces no Pong.
      let sent = drain_transmitted_frames(&mut server, Tick(0));
      assert_eq!(sent.len(), 1, "{label}: only 1007 close frame");
      assert_eq!(sent[0].0.opcode(), Opcode::Close);
      let close = decode_close_payload(&sent[0].1).expect("close payload");
      assert_eq!(close.code(), CloseCode::InvalidFramePayload, "{label}");

      let mut more = masked_frame(Opcode::Ping, true, b"late");
      assert_eq!(
        server.handle(Tick(1), &mut more).unwrap_err(),
        HandleError::Terminal
      );
    }
  }

  #[test]
  fn concatenated_deflate_streams_and_empty_members_inflate_linearly() {
    let empty_members_each: usize = if cfg!(miri) { 64 } else { 4_000 };

    // Final stored block "head" + thousands of concatenated empty DEFLATE streams/blocks
    // + final stored block "tail".
    let head_stream: &[u8] = &[0x01, 0x04, 0x00, 0xFB, 0xFF, b'h', b'e', b'a', b'd'];
    let tail_stream: &[u8] = &[0x01, 0x04, 0x00, 0xFB, 0xFF, b't', b'a', b'i', b'l'];
    let empty_fixed_final: &[u8] = &[0x03, 0x00];
    let empty_stored_final: &[u8] = &[0x01, 0x00, 0x00, 0xFF, 0xFF];
    let empty_stored_non_final: &[u8] = &[0x00, 0x00, 0x00, 0xFF, 0xFF];

    let mut payload =
      Vec::with_capacity(head_stream.len() + tail_stream.len() + empty_members_each * (2 + 5 + 5));
    payload.extend_from_slice(head_stream);
    for _ in 0..empty_members_each {
      payload.extend_from_slice(empty_fixed_final);
      payload.extend_from_slice(empty_stored_final);
      payload.extend_from_slice(empty_stored_non_final);
    }
    payload.extend_from_slice(tail_stream);

    let mut server = deflate_server(ConnectionConfig::new());
    let wire = masked_rsv1_frame(Opcode::Binary, true, &payload);
    #[cfg(not(miri))]
    let start = StdInstant::now();
    let events = drain_events(&mut server, Tick(0), &wire);

    assert_eq!(
      events,
      [
        Ev::Start {
          kind: MessageKind::Binary,
          compressed: true,
          skipped: false,
        },
        Ev::Binary(b"headtail".to_vec()),
        Ev::End,
      ]
    );
    assert!(!server.is_terminal());
    #[cfg(not(miri))]
    {
      let elapsed = start.elapsed();
      assert!(
        elapsed < Duration::from_secs(5),
        "concatenated empty DEFLATE members took {elapsed:?}; expected linear single pass"
      );
    }

    // Pure stream of many empty final DEFLATE members delivers an empty message cleanly.
    let mut empty_only = Vec::with_capacity(empty_members_each * 2);
    for _ in 0..empty_members_each {
      empty_only.extend_from_slice(empty_fixed_final);
    }
    let wire_empty = masked_rsv1_frame(Opcode::Binary, true, &empty_only);
    let events = drain_events(&mut server, Tick(1), &wire_empty);
    assert_eq!(
      events,
      [
        Ev::Start {
          kind: MessageKind::Binary,
          compressed: true,
          skipped: false,
        },
        Ev::End,
      ]
    );
    assert!(!server.is_terminal());
  }

  #[test]
  fn rsv2_rsv3_and_control_or_continuation_rsv1_still_fail_with_deflate_negotiated() {
    let cases: &[(&str, bool, FrameHeader, &[u8])] = &[
      (
        "ping rsv1 under deflate",
        false,
        FrameHeader::new(Opcode::Ping, 0)
          .with_rsv1(true)
          .with_mask(Some(MASK_KEY)),
        b"",
      ),
      (
        "pong rsv1 under deflate",
        false,
        FrameHeader::new(Opcode::Pong, 0)
          .with_rsv1(true)
          .with_mask(Some(MASK_KEY)),
        b"",
      ),
      (
        "close rsv1 under deflate",
        false,
        FrameHeader::new(Opcode::Close, 0)
          .with_rsv1(true)
          .with_mask(Some(MASK_KEY)),
        b"",
      ),
      (
        "continuation rsv1 after compressed start",
        true,
        FrameHeader::new(Opcode::Continuation, 1)
          .with_rsv1(true)
          .with_mask(Some(MASK_KEY)),
        &[0x00],
      ),
      (
        "compressed data with rsv2",
        false,
        FrameHeader::new(Opcode::Binary, 2)
          .with_rsv1(true)
          .with_rsv2(true)
          .with_mask(Some(MASK_KEY)),
        &[0x03, 0x00],
      ),
      (
        "compressed data with rsv3",
        false,
        FrameHeader::new(Opcode::Binary, 2)
          .with_rsv1(true)
          .with_rsv3(true)
          .with_mask(Some(MASK_KEY)),
        &[0x03, 0x00],
      ),
    ];

    for &(label, needs_open_compressed, header, payload) in cases {
      let mut server = deflate_server(ConnectionConfig::new());
      let mut wire = Vec::new();
      if needs_open_compressed {
        // Non-final compressed Text start frame carrying empty stored block prefix.
        wire.extend_from_slice(&masked_rsv1_frame(
          Opcode::Text,
          false,
          &[0x00, 0x00, 0x00, 0xFF, 0xFF],
        ));
      }
      wire.extend_from_slice(&encode_frame(header, payload));

      let events = drain_events(&mut server, Tick(0), &wire);
      assert_eq!(
        events.last(),
        Some(&Ev::Closed(CloseCode::ProtocolError, false)),
        "{label}: must fail with 1002"
      );
      assert!(server.is_terminal(), "{label}");
    }

    // Positive control: RSV1=1 on initial frame followed by RSV1=0 on continuation succeeds.
    let mut server = deflate_server(ConnectionConfig::new());
    let mut wire = masked_rsv1_frame(Opcode::Binary, false, &[0x01, 0x02, 0x00, 0xFD, 0xFF]);
    wire.extend_from_slice(&masked_frame(Opcode::Continuation, true, b"ok"));
    let events = drain_events(&mut server, Tick(0), &wire);
    assert_eq!(
      events,
      [
        Ev::Start {
          kind: MessageKind::Binary,
          compressed: true,
          skipped: false,
        },
        Ev::Binary(b"ok".to_vec()),
        Ev::End,
      ]
    );
    assert!(!server.is_terminal());
  }
}
