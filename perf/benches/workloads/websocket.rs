//! W6 and W7: websocket-proto's frames, read and written, and permessage-deflate.
//!
//! # W6
//!
//! A row's name ends in the payload size of its frames, 16 B, 125 B, 1 KiB or 64 KiB, and its `n`
//! is how many frames one region handles; each frame is a whole message.
//!
//! - `ws_recv_*` is a server reading masked client frames: it unmasks each payload in place and,
//!   for text, validates it as UTF-8. The frames are written once, before the region, by a client
//!   connection. Because the server unmasks the input in place, each iteration first copies the
//!   masked bytes back over it, a plain copy that is the same on both sides.
//! - `ws_recv_text_*` carries ASCII text (the JSON corpus of W7, tiled), `ws_recv_utf8_*` text
//!   in a dozen scripts and emoji (cut at a character boundary, so at most 3 bytes short of its
//!   size), and `ws_recv_binary_*` the binary block, tiled.
//! - `ws_assemble_*` runs the same server decode as `ws_recv_*` and folds every event through
//!   `MessageAssembler` into owned `Message` values.
//! - `ws_send_*` is a client writing frames: it copies each payload behind the header and masks
//!   it with a fresh key.
//! - `ws_send_in_place_binary_*` is a client framing binary payloads in place with leading
//!   headroom (zero payload copy, fresh mask key per frame).
//! - `ws_send_in_place_text_*` is a server framing ASCII text payloads in place with leading
//!   headroom (zero payload copy, UTF-8 validated, unmasked so the staged text stays valid across
//!   iterations).
//!
//! The client draws its keys from a fixed xorshift stream: every frame gets its own key, as a
//! client must give it, and both sides of a comparison draw the same ones.
//!
//! # W7
//!
//! `ws_inflate` and `ws_deflate` run permessage-deflate over `n` messages of the JSON-like corpus
//! in `perf/fixtures/websocket/messages.jsonl`, 34 bytes to 1.1 KiB each. The extension is
//! negotiated with no context takeover in either direction, so every message is its own DEFLATE
//! stream and an iteration costs the same whatever came before it. Under context takeover a
//! message's cost depends on the 32 KiB that preceded it, and a corpus cycled through that window
//! would compress each message against its own previous copy.
//!
//! - `ws_deflate` is a server compressing each message into a frame.
//! - `ws_inflate` is a client reading the frames such a server wrote, which a server sends
//!   unmasked, so only the inflate and the UTF-8 check remain. The input is copied back each
//!   iteration as for W6, which here only keeps the input fixed whatever the reader does with it.
//!
//! Every connection here is built once and reused across iterations, and runs once before its
//! region, so the inflater and the compressor it creates on first use are not charged to a region.
//! Its clock is a single instant, so no deadline ever fires.

use std::hint::black_box;

use websocket_proto::{
  ConnectionConfig, Negotiated,
  connection::{
    Connection, Event,
    role::{Client, Role, Server},
  },
  negotiation::{ServerDeflateConfig, accept_deflate_offer},
  time::Instant,
};

use super::{BINARY, Region, lines, tile};

const MESSAGES: &str = include_str!("../../fixtures/websocket/messages.jsonl");
const UTF8_TEXT: &str = include_str!("../../fixtures/websocket/utf8_text.txt");

/// Where the client's key stream starts. Any non-zero value would do.
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// The one instant every connection here is given.
const NOW: Tick = Tick(0);

/// The longest frame header: 2 bytes, an 8-byte length and a 4-byte key.
const HEADER: usize = 14;

pub(super) fn recv_text<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  recv(Payload::Ascii, SIZE, n, region);
}

pub(super) fn recv_utf8<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  recv(Payload::Multibyte, SIZE, n, region);
}

pub(super) fn recv_binary<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  recv(Payload::Binary, SIZE, n, region);
}

pub(super) fn assemble_text<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  assemble(Payload::Ascii, SIZE, n, region);
}

pub(super) fn assemble_utf8<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  assemble(Payload::Multibyte, SIZE, n, region);
}

pub(super) fn assemble_binary<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  assemble(Payload::Binary, SIZE, n, region);
}

pub(super) fn send_text<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  send(Payload::Ascii, SIZE, n, region);
}

pub(super) fn send_binary<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  send(Payload::Binary, SIZE, n, region);
}

pub(super) fn send_in_place_text<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  send_in_place_server_text(SIZE, n, region);
}

pub(super) fn send_in_place_binary<const SIZE: usize>(n: usize, region: &mut Region<'_>) {
  send_in_place_client_binary(SIZE, n, region);
}

pub(super) fn inflate(n: usize, region: &mut Region<'_>) {
  let negotiated = negotiated_deflate();
  let messages = corpus(n);
  let mut writer = server(&negotiated);
  let mut out = vec![0u8; 2 * longest(&messages) + 1024];
  let mut wire = Vec::new();
  for &message in &messages {
    let written = writer
      .encode_text_compressed(message, &mut out)
      .expect("a perf message compresses into its buffer");
    wire.extend_from_slice(&out[..written]);
  }
  let expected: usize = messages.iter().map(|message| message.len()).sum();
  let mut reader = client(&negotiated);
  let mut input = wire.clone();
  assert_eq!(read_frames(&mut reader, &mut input), expected);
  region(&mut || {
    input.copy_from_slice(&wire);
    let delivered = read_frames(&mut reader, black_box(&mut input));
    assert_eq!(delivered, expected);
    black_box(delivered);
  });
}

pub(super) fn deflate(n: usize, region: &mut Region<'_>) {
  let negotiated = negotiated_deflate();
  let messages = corpus(n);
  let mut writer = server(&negotiated);
  let mut out = vec![0u8; 2 * longest(&messages) + 1024];
  assert!(write_compressed(&mut writer, &messages, &mut out) > 0);
  region(&mut || {
    black_box(write_compressed(
      &mut writer,
      black_box(&messages),
      &mut out,
    ));
  });
}

fn recv(kind: Payload, size: usize, n: usize, region: &mut Region<'_>) {
  let payload = payload(kind, size);
  let message = Message::of(kind, &payload);
  let mut sender = client(&Negotiated::none());
  let mut out = vec![0u8; payload.len() + HEADER];
  let mut wire = Vec::with_capacity(n * out.len());
  for _ in 0..n {
    let written = write_message(&mut sender, message, &mut out);
    wire.extend_from_slice(&out[..written]);
  }
  let expected = n * payload.len();
  let mut receiver = server(&Negotiated::none());
  let mut input = wire.clone();
  assert_eq!(read_frames(&mut receiver, &mut input), expected);
  region(&mut || {
    input.copy_from_slice(&wire);
    let delivered = read_frames(&mut receiver, black_box(&mut input));
    assert_eq!(delivered, expected);
    black_box(delivered);
  });
}

fn assemble(kind: Payload, size: usize, n: usize, region: &mut Region<'_>) {
  let payload = payload(kind, size);
  let message = Message::of(kind, &payload);
  let mut sender = client(&Negotiated::none());
  let mut out = vec![0u8; payload.len() + HEADER];
  let mut wire = Vec::with_capacity(n * out.len());
  for _ in 0..n {
    let written = write_message(&mut sender, message, &mut out);
    wire.extend_from_slice(&out[..written]);
  }
  let expected = n * payload.len();
  let mut receiver = server(&Negotiated::none());
  let mut assembler = websocket_proto::MessageAssembler::new(size.max(1024));
  let mut input = wire.clone();
  assert_eq!(
    assemble_frames(&mut receiver, &mut assembler, &mut input),
    expected
  );
  region(&mut || {
    input.copy_from_slice(&wire);
    let delivered = assemble_frames(&mut receiver, &mut assembler, black_box(&mut input));
    assert_eq!(delivered, expected);
    black_box(delivered);
  });
}

fn send(kind: Payload, size: usize, n: usize, region: &mut Region<'_>) {
  let payload = payload(kind, size);
  let message = Message::of(kind, &payload);
  let mut sender = client(&Negotiated::none());
  let mut out = vec![0u8; payload.len() + HEADER];
  assert!(
    write_message(&mut sender, message, &mut out) > payload.len(),
    "a frame is its header and its payload"
  );
  region(&mut || {
    let mut written = 0;
    for _ in 0..n {
      written += write_message(&mut sender, black_box(message), &mut out);
    }
    black_box(written);
  });
}

/// Fallback for `ci/perf` A/B builds against a merge-base that predates
/// `Connection::encode_{binary,text}_in_place`. On HEAD, Rust inherent method
/// resolution selects `Connection`'s real in-place encoders; on the merge-base,
/// this trait emulates them via `prepare_{binary,text}` + header copy so both
/// sides compile and every W6 row is measured.
trait InPlaceCompat {
  fn encode_binary_in_place(
    &mut self,
    buf: &mut [u8],
    payload: std::ops::Range<usize>,
  ) -> Result<std::ops::Range<usize>, websocket_proto::connection::EncodeError>;

  fn encode_text_in_place(
    &mut self,
    buf: &mut [u8],
    payload: std::ops::Range<usize>,
  ) -> Result<std::ops::Range<usize>, websocket_proto::connection::EncodeError>;
}

impl<Ro: Role> InPlaceCompat for Connection<Tick, Ro> {
  fn encode_binary_in_place(
    &mut self,
    buf: &mut [u8],
    payload: std::ops::Range<usize>,
  ) -> Result<std::ops::Range<usize>, websocket_proto::connection::EncodeError> {
    let payload_offset = payload.start;
    let payload_end = payload.end;
    let header = self.prepare_binary(&mut buf[payload])?;
    let h = header.as_slice();
    let start = payload_offset - h.len();
    buf[start..payload_offset].copy_from_slice(h);
    Ok(start..payload_end)
  }

  fn encode_text_in_place(
    &mut self,
    buf: &mut [u8],
    payload: std::ops::Range<usize>,
  ) -> Result<std::ops::Range<usize>, websocket_proto::connection::EncodeError> {
    let payload_offset = payload.start;
    let payload_end = payload.end;
    let header = self.prepare_text(&mut buf[payload])?;
    let h = header.as_slice();
    let start = payload_offset - h.len();
    buf[start..payload_offset].copy_from_slice(h);
    Ok(start..payload_end)
  }
}

fn send_in_place_client_binary(size: usize, n: usize, region: &mut Region<'_>) {
  let payload = payload(Payload::Binary, size);
  let end = HEADER + payload.len();
  let mut buf = vec![0u8; end];
  buf[HEADER..end].copy_from_slice(&payload);
  let mut sender = client(&Negotiated::none());
  let warm = sender
    .encode_binary_in_place(&mut buf, HEADER..end)
    .expect("a perf frame fits its headroom");
  assert_eq!(warm.end, end);
  assert!(
    warm.len() > payload.len(),
    "a frame is its header and its payload"
  );
  region(&mut || {
    let mut written = 0;
    for _ in 0..n {
      let range = sender
        .encode_binary_in_place(black_box(&mut buf), HEADER..end)
        .expect("a perf frame fits its headroom");
      written += range.len();
    }
    black_box(written);
  });
}

fn send_in_place_server_text(size: usize, n: usize, region: &mut Region<'_>) {
  let payload = payload(Payload::Ascii, size);
  let end = HEADER + payload.len();
  let mut buf = vec![0u8; end];
  buf[HEADER..end].copy_from_slice(&payload);
  let mut sender = server(&Negotiated::none());
  let warm = sender
    .encode_text_in_place(&mut buf, HEADER..end)
    .expect("a perf frame fits its headroom");
  assert_eq!(warm.end, end);
  assert!(
    warm.len() > payload.len(),
    "a frame is its header and its payload"
  );
  region(&mut || {
    let mut written = 0;
    for _ in 0..n {
      let range = sender
        .encode_text_in_place(black_box(&mut buf), HEADER..end)
        .expect("a perf frame fits its headroom");
      written += range.len();
    }
    black_box(written);
  });
}

/// The kind of payload a W6 row's frames carry.
#[derive(Clone, Copy)]
enum Payload {
  Ascii,
  Multibyte,
  Binary,
}

/// `size` bytes of `kind`, or for text in many scripts the longest run of whole characters that
/// fits in `size` bytes.
fn payload(kind: Payload, size: usize) -> Vec<u8> {
  match kind {
    Payload::Ascii => tile(MESSAGES.as_bytes(), size),
    Payload::Binary => tile(BINARY, size),
    Payload::Multibyte => {
      let text = UTF8_TEXT.trim_end();
      let tiled = text.repeat(size / text.len() + 1);
      let mut end = size;
      while !tiled.is_char_boundary(end) {
        end -= 1;
      }
      tiled.as_bytes()[..end].to_vec()
    }
  }
}

/// One whole message, as the encoder takes it.
#[derive(Clone, Copy)]
enum Message<'a> {
  Text(&'a str),
  Binary(&'a [u8]),
}

impl<'a> Message<'a> {
  fn of(kind: Payload, payload: &'a [u8]) -> Self {
    match kind {
      Payload::Binary => Self::Binary(payload),
      Payload::Ascii | Payload::Multibyte => {
        Self::Text(std::str::from_utf8(payload).expect("the perf text payloads are UTF-8"))
      }
    }
  }
}

/// `message` written as one frame into `out`: the bytes written.
fn write_message<Ro: Role>(
  conn: &mut Connection<Tick, Ro>,
  message: Message<'_>,
  out: &mut [u8],
) -> usize {
  match message {
    Message::Text(text) => conn.encode_text(text, out),
    Message::Binary(bytes) => conn.encode_binary(bytes, out),
  }
  .expect("a perf frame fits its buffer")
}

/// The payload bytes `conn` delivers out of `input`, which holds whole frames.
fn read_frames<Ro: Role>(conn: &mut Connection<Tick, Ro>, input: &mut [u8]) -> usize {
  let mut events = conn
    .handle(NOW, input)
    .expect("the perf connection is open");
  let mut delivered = 0;
  while let Some(event) = events.next() {
    match event {
      Event::TextChunk(chunk) => delivered += chunk.prefix().len() + chunk.body().len(),
      Event::BinaryChunk(bytes) => delivered += bytes.len(),
      Event::Closed(closed) => panic!("the perf connection closed: {closed:?}"),
      _ => {}
    }
  }
  delivered
}

/// The payload bytes assembled into owned `Message` values out of `input`.
fn assemble_frames<Ro: Role>(
  conn: &mut Connection<Tick, Ro>,
  assembler: &mut websocket_proto::MessageAssembler,
  input: &mut [u8],
) -> usize {
  let mut events = conn
    .handle(NOW, input)
    .expect("the perf connection is open");
  let mut delivered = 0;
  while let Some(event) = events.next() {
    if let Event::Closed(closed) = event {
      panic!("the perf connection closed: {closed:?}");
    }
    if let Some(message) = assembler.push(&event).expect("the perf message assembles") {
      delivered += message.len();
      black_box(message);
    }
  }
  delivered
}

/// Every message written as one compressed frame into `out`: the bytes written.
fn write_compressed(
  conn: &mut Connection<Tick, Server>,
  messages: &[&str],
  out: &mut [u8],
) -> usize {
  let mut written = 0;
  for &message in messages {
    written += conn
      .encode_text_compressed(message, out)
      .expect("a perf message compresses into its buffer");
  }
  written
}

/// The first `n` messages of the corpus.
fn corpus(n: usize) -> Vec<&'static str> {
  let messages: Vec<&str> = lines(MESSAGES).take(n).collect();
  assert_eq!(
    messages.len(),
    n,
    "the corpus holds fewer than {n} messages"
  );
  messages
}

fn longest(messages: &[&str]) -> usize {
  messages
    .iter()
    .map(|message| message.len())
    .max()
    .unwrap_or(0)
}

/// permessage-deflate as a server grants it to a client that offered no context takeover in
/// either direction.
fn negotiated_deflate() -> Negotiated {
  let offer =
    b"permessage-deflate; server_no_context_takeover; client_no_context_takeover".as_slice();
  let (params, _) = accept_deflate_offer([offer], &ServerDeflateConfig::new())
    .expect("a server grants the perf offer");
  Negotiated::none().with_deflate(Some(params))
}

fn server(negotiated: &Negotiated) -> Connection<Tick, Server> {
  Connection::new(negotiated, ConnectionConfig::new(), Server::new(), NOW)
}

fn client(negotiated: &Negotiated) -> Connection<Tick, Client<MaskKeys>> {
  Connection::new(
    negotiated,
    ConnectionConfig::new(),
    Client::new(MaskKeys(SEED)),
    NOW,
  )
}

/// The clock the connections are given: a count of microseconds, of which they only ever see one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Tick(u64);

impl Instant for Tick {
  fn checked_add_duration(self, duration: core::time::Duration) -> Option<Self> {
    u64::try_from(duration.as_micros())
      .ok()
      .and_then(|micros| self.0.checked_add(micros))
      .map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
    self
      .0
      .checked_sub(earlier.0)
      .map(core::time::Duration::from_micros)
  }
}

/// The client's masking keys: a xorshift64* stream from a fixed seed.
struct MaskKeys(u64);

impl MaskKeys {
  fn step(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    self.0 = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
  }
}

impl rand_core::TryRng for MaskKeys {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    Ok((self.step() >> 32) as u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    Ok(self.step())
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    for chunk in dst.chunks_mut(8) {
      let bytes = self.step().to_le_bytes();
      chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    Ok(())
  }
}
