//! W10: h2-proto's frame decoder, HPACK decoder, and a whole connection.
//!
//! - `h2_frame_decode` decodes `n` pre-encoded HTTP/2 frames (cycling across
//!   `DATA`, `HEADERS`, `SETTINGS`, `PING`, `WINDOW_UPDATE`, and
//!   `PRIORITY_UPDATE`) through [`h2_proto::frame::decode_frame`] with zero
//!   allocations inside the measured region.
//! - `h2_hpack_request` and `h2_hpack_response` decode `n` HPACK-encoded
//!   request or response header fields via [`h2_proto::hpack::Decoder::decode_into`]
//!   into a caller-owned scratch buffer.
//! - `h2_hpack_literals` encodes `n` request header fields into a `Vec` and
//!   decodes them with the decoder's own scratch, the two calls that a connection
//!   makes. Both have their dynamic tables off, so whatever the static table does
//!   not hold travels with all of its octets.
//! - `h2_exchange` runs `n` requests, one after the other, over a client and a
//!   server whose handshake is done: a GET, a 200, and a body of 64 octets.
//! - `h2_answers_dated` runs `n` requests in the same way, and the answers have
//!   no body, but the fields of a server whose clock goes on: every sixteenth
//!   answer has a new `date`.
//! - `h2_upload` and `h2_download` send one body of `n` frames of 16 KiB, a
//!   megabyte at the larger size, up in a POST or down in the answer to a GET.
//!   The receiver gets the octets in pieces of 16,384, as records of TLS bring
//!   them, so nearly every frame is split. It releases what it has read after
//!   each piece, and the sender gets the credit back.
//!
//! In the last four both ends are in the region, and what the connections hand
//! over is what they made. Bodies go out through `start_data`: the sender's
//! connection makes the header of each frame and never sees the payload. The one exception is the body of a transfer, so that
//! the row does not count a copy of its own: the sender's octets are looked at
//! and dropped, and the receiver reads the same octets from a buffer that was
//! filled outside the region. The run outside the region compares the two.

use std::hint::black_box;

use h2_proto::{
  Client, Connection, DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN, InboundItem, Limits, Role, Server,
  StreamId,
  frame::{
    self, encode_data, encode_headers, encode_ping, encode_priority_update, encode_settings,
    encode_window_update,
  },
  hpack::{Decoder, Encoder, IndexingPolicy},
};

use super::Region;

const REQUEST_HEADERS: &[(&[u8], &[u8])] = &[
  (b":method", b"GET"),
  (b":scheme", b"https"),
  (b":authority", b"api.example.com"),
  (b":path", b"/v1/orders/recent?limit=50&symbol=BTC-USD"),
  (b"user-agent", b"fulmar-perf/1.0"),
  (b"accept", b"application/json"),
  (b"accept-encoding", b"gzip, deflate, br"),
  (b"accept-language", b"en-US,en;q=0.9"),
  (b"cache-control", b"no-cache"),
  (b"x-request-id", b"01948d7e-3c1f-7a2b-8f12-90123456789a"),
  (b"x-trace-id", b"4bf92f3577b34da6a3ce929d0e0e4736"),
  (b"x-client-region", b"eu-west-1"),
  (b"x-forwarded-proto", b"https"),
  (b"sec-fetch-mode", b"cors"),
  (b"sec-fetch-site", b"same-origin"),
  (b"te", b"trailers"),
];

const RESPONSE_HEADERS: &[(&[u8], &[u8])] = &[
  (b":status", b"200"),
  (b"content-type", b"application/json; charset=utf-8"),
  (b"content-length", b"128"),
  (b"cache-control", b"private, max-age=0, no-store"),
  (b"date", b"Tue, 22 Dec 2026 06:00:00 GMT"),
  (b"etag", b"\"7f8a9b0c1d2e3f4a\""),
  (b"server", b"fulmar/0.1"),
  (b"vary", b"accept-encoding"),
  (
    b"strict-transport-security",
    b"max-age=63072000; includeSubDomains",
  ),
  (b"x-content-type-options", b"nosniff"),
  (b"x-ratelimit-remaining", b"998"),
  (b"x-request-id", b"01948d7e-3c1f-7a2b-8f12-90123456789a"),
];

pub(super) fn frame_decode(n: usize, region: &mut Region<'_>) {
  let mut stream_wire = Vec::new();
  let mut tmp = [0u8; 256];
  let sid = StreamId::new(1).expect("sid");
  let settings = Limits::for_server().to_settings(false);

  for i in 0..n {
    let written = match i % 6 {
      0 => {
        encode_data(sid, b"0123456789abcdef0123456789abcdef", false, &mut tmp).expect("encode_data")
      }
      1 => encode_headers(
        sid,
        &[0x82, 0x86, 0x84, 0x41, 0x03, b'a', b'p', b'i'],
        false,
        true,
        None,
        &mut tmp,
      )
      .expect("encode_headers"),
      2 => encode_settings(&settings, &mut tmp).expect("encode_settings"),
      3 => encode_ping(b"PERFPING", false, &mut tmp).expect("encode_ping"),
      4 => encode_window_update(sid, 16_384, &mut tmp).expect("encode_window_update"),
      _ => encode_priority_update(sid, b"u=1, i", &mut tmp).expect("encode_priority_update"),
    };
    stream_wire.extend_from_slice(&tmp[..written]);
  }

  assert_eq!(decode_all_frames(&stream_wire), n);
  region(&mut || {
    black_box(decode_all_frames(black_box(&stream_wire)));
  });
}

fn decode_all_frames(mut wire: &[u8]) -> usize {
  let mut count = 0usize;
  while !wire.is_empty() {
    let (consumed, raw) =
      frame::decode_frame(wire, DEFAULT_MAX_FRAME_SIZE).expect("valid perf frame");
    black_box(&raw);
    wire = &wire[consumed..];
    count += 1;
  }
  count
}

pub(super) fn hpack_request(n: usize, region: &mut Region<'_>) {
  hpack_decode_corpus(&REQUEST_HEADERS[..n], region);
}

pub(super) fn hpack_response(n: usize, region: &mut Region<'_>) {
  hpack_decode_corpus(&RESPONSE_HEADERS[..n], region);
}

fn hpack_decode_corpus(fields: &[(&[u8], &[u8])], region: &mut Region<'_>) {
  let mut enc = Encoder::disabled();
  let mut block = Vec::new();
  for &(name, value) in fields {
    enc
      .encode_field_vec(name, value, IndexingPolicy::WithoutIndexing, &mut block)
      .expect("encode_field_vec");
  }
  let mut scratch = vec![0u8; block.len() * 4 + 256];
  let mut dec = Decoder::disabled();
  let mut check_count = 0usize;
  dec
    .decode_into(&block, &mut scratch, |hf| {
      let (en, ev) = fields[check_count];
      assert_eq!((hf.name(), hf.value()), (en, ev));
      check_count += 1;
    })
    .expect("decode_into");
  assert_eq!(check_count, fields.len());

  region(&mut || {
    let mut d = Decoder::disabled();
    let mut seen = 0usize;
    d.decode_into(black_box(&block), &mut scratch, |hf| {
      seen += hf.name().len() + hf.value().len();
    })
    .expect("decode_into");
    black_box(seen);
  });
}

pub(super) fn hpack_literals(n: usize, region: &mut Region<'_>) {
  let fields = &REQUEST_HEADERS[..n];
  let mut encoder = Encoder::disabled();
  let mut decoder = Decoder::disabled();
  let mut block = Vec::new();
  let mut there_and_back = |fields: &[(&[u8], &[u8])]| {
    block.clear();
    for &(name, value) in fields {
      encoder
        .encode_field_vec(name, value, IndexingPolicy::WithoutIndexing, &mut block)
        .expect("encode_field_vec");
    }
    let mut at = 0usize;
    decoder
      .decode(&block, |field| {
        assert!((field.name(), field.value()) == fields[at]);
        at += 1;
      })
      .expect("decode");
    at
  };
  assert_eq!(there_and_back(fields), n);
  region(&mut || {
    black_box(there_and_back(black_box(fields)));
  });
}

/// Octets of one DATA frame, and of one piece that the receiver gets.
const FRAME: usize = 16_384;

/// Octets of the body in `h2_exchange`.
const SMALL_BODY: usize = 64;

/// A stream's window that holds a whole transfer, so that credit is given back
/// at the default thresholds and never waited for.
const STREAM_WINDOW: u32 = 1 << 20;

const GET: [(&str, &str); 4] = [
  (":method", "GET"),
  (":scheme", "https"),
  (":authority", "perf.example"),
  (":path", "/item"),
];

const POST: [(&str, &str); 4] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":authority", "perf.example"),
  (":path", "/item"),
];

/// A client and a server whose handshake is done, and a buffer for the frames
/// that go between them.
struct Pair {
  client: Connection<Client>,
  server: Connection<Server>,
  wire: [u8; 1024],
}

impl Pair {
  fn new() -> Self {
    let client = Limits::for_client().with_initial_window_size(STREAM_WINDOW);
    let server = Limits::for_server().with_initial_window_size(STREAM_WINDOW);
    let mut pair = Self {
      client: Connection::new(client.expect("window")),
      server: Connection::new(server.expect("window")),
      wire: [0; 1024],
    };
    pair.client.start().expect("client start");
    pair.server.start().expect("server start");
    for _ in 0..2 {
      pair.feed_server();
      pair.feed_client();
    }
    assert!(pair.client.peer_settings_received() && pair.server.peer_settings_received());
    pair
  }

  /// Carries what the client has to send to the server.
  fn feed_server(&mut self) -> usize {
    carry(&mut self.client, &mut self.server, &mut self.wire)
  }

  /// Carries what the server has to send to the client.
  fn feed_client(&mut self) -> usize {
    carry(&mut self.server, &mut self.client, &mut self.wire)
  }
}

/// Carries every frame that `from` has queued to `to`, and returns how many
/// octets of bodies were in them.
fn carry<A: Role, B: Role>(
  from: &mut Connection<A>,
  to: &mut Connection<B>,
  wire: &mut [u8],
) -> usize {
  let mut read = 0usize;
  while let Some(tx) = from.poll_transmit() {
    let len = tx.len();
    wire[..len].copy_from_slice(tx.bytes());
    from.consume_transmit(len).expect("consume_transmit");
    read += feed(to, &wire[..len]);
  }
  read
}

/// Gives all of `input` to `to`, takes the events, and returns how many octets
/// of bodies were in it.
fn feed<Ro: Role>(to: &mut Connection<Ro>, mut input: &[u8]) -> usize {
  let mut read = 0usize;
  while !input.is_empty() {
    let taken = to
      .handle_bytes(input, |item| {
        if let InboundItem::Data(data) = item {
          read += data.payload().len();
        }
      })
      .expect("handle_bytes");
    input = &input[taken..];
    while to.poll_event().is_some() {}
  }
  read
}

pub(super) fn exchange(n: usize, region: &mut Region<'_>) {
  let mut pair = Pair::new();
  let body = [b'b'; SMALL_BODY];
  assert_eq!(exchanges(&mut pair, &body, n), n * SMALL_BODY);
  region(&mut || {
    black_box(exchanges(&mut pair, &body, black_box(n)));
  });
}

fn exchanges(pair: &mut Pair, body: &[u8; SMALL_BODY], n: usize) -> usize {
  let mut read = 0usize;
  for _ in 0..n {
    let sid = pair.client.send_request(&GET, true).expect("request");
    pair.feed_server();
    let head = [(":status", "200"), ("content-length", "64")];
    pair
      .server
      .send_response(sid, &head, false)
      .expect("response");
    pair.feed_client();
    let start = pair.server.start_data(sid, SMALL_BODY, true).expect("DATA");
    assert_eq!(start.len(), SMALL_BODY);
    let frame = &mut pair.wire[..FRAME_HEADER_LEN + SMALL_BODY];
    frame[..FRAME_HEADER_LEN].copy_from_slice(start.header());
    frame[FRAME_HEADER_LEN..].copy_from_slice(body);
    let got = feed(&mut pair.client, frame);
    pair
      .client
      .release_data(sid, got as u32)
      .expect("release_data");
    pair.feed_server();
    read += got;
  }
  read
}

/// How many answers have the same `date` in `h2_answers_dated`.
const ANSWERS_PER_DATE: usize = 16;

pub(super) fn answers_dated(n: usize, region: &mut Region<'_>) {
  let mut pair = Pair::new();
  let mut second = 0;
  // The table has old dates in front of the fields that come back.
  dated(&mut pair, &mut second, 4 * ANSWERS_PER_DATE);
  region(&mut || dated(&mut pair, &mut second, black_box(n)));
}

fn dated(pair: &mut Pair, second: &mut u32, n: usize) {
  let mut date = date_at(*second);
  for at in 0..n {
    if at % ANSWERS_PER_DATE == 0 {
      *second += 1;
      date = date_at(*second);
    }
    let sid = pair.client.send_request(&GET, true).expect("request");
    pair.feed_server();
    let head: [(&[u8], &[u8]); 4] = [
      (b":status", b"200"),
      (b"date", &date),
      (b"content-length", b"0"),
      (b"content-type", b"text/plain"),
    ];
    let sent = pair.server.send_response(sid, &head, true);
    sent.expect("response");
    pair.feed_client();
  }
}

/// The `date` of a second of one day.
fn date_at(second: u32) -> [u8; 29] {
  let mut date = *b"Sat, 02 Jan 2027 00:00:00 GMT";
  let parts = [second / 3_600 % 24, second / 60 % 60, second % 60];
  for (part, at) in parts.into_iter().zip([17, 20, 23]) {
    date[at] = b'0' + (part / 10) as u8;
    date[at + 1] = b'0' + (part % 10) as u8;
  }
  date
}

/// One body, as its sender holds it and as its frames look on the wire.
struct Body {
  frames: usize,
  data: Vec<u8>,
  wire: Vec<u8>,
}

impl Body {
  fn new(frames: usize) -> Self {
    let data = vec![b'd'; FRAME];
    let sid = StreamId::new(1).expect("sid");
    let mut wire = vec![0u8; frames * (FRAME_HEADER_LEN + FRAME)];
    for (i, frame) in wire.chunks_mut(FRAME_HEADER_LEN + FRAME).enumerate() {
      encode_data(sid, &data, i + 1 == frames, frame).expect("encode_data");
    }
    Self {
      frames,
      data: data.repeat(frames),
      wire,
    }
  }

  /// Writes `sid` into the header of every frame.
  fn put_on_stream(&mut self, sid: StreamId) {
    for frame in self.wire.chunks_mut(FRAME_HEADER_LEN + FRAME) {
      frame[5..FRAME_HEADER_LEN].copy_from_slice(&sid.get().to_be_bytes());
    }
  }
}

/// Sends all of `body` on `sid` and returns how many octets of it were read.
/// `on_sent` sees each run of octets that the sender puts out.
fn transfer<A: Role, B: Role>(
  from: &mut Connection<A>,
  to: &mut Connection<B>,
  credit: &mut [u8],
  body: &mut Body,
  sid: StreamId,
  on_sent: &mut dyn FnMut(&[u8]),
) -> usize {
  body.put_on_stream(sid);
  let mut read = 0usize;
  // The frames are longer than the pieces by their headers, so a piece never
  // holds an octet that has not been sent.
  for (i, piece) in body.wire.chunks(FRAME).enumerate() {
    if i < body.frames {
      let at = i * FRAME;
      let start = from
        .start_data(sid, FRAME, i + 1 == body.frames)
        .expect("DATA");
      assert_eq!(start.len(), FRAME);
      on_sent(start.header());
      on_sent(&body.data[at..at + FRAME]);
    }
    let got = feed(to, piece);
    to.release_data(sid, got as u32).expect("release_data");
    carry(to, from, credit);
    read += got;
  }
  read
}

pub(super) fn upload(n: usize, region: &mut Region<'_>) {
  let mut pair = Pair::new();
  let mut body = Body::new(n);
  let mut sent = Vec::new();
  let read = upload_once(&mut pair, &mut body, &mut |octets| {
    sent.extend_from_slice(octets);
  });
  assert_eq!(read, n * FRAME);
  assert!(sent == body.wire);
  region(&mut || {
    black_box(upload_once(&mut pair, black_box(&mut body), &mut |_| {}));
  });
}

fn upload_once(pair: &mut Pair, body: &mut Body, on_sent: &mut dyn FnMut(&[u8])) -> usize {
  let sid = pair.client.send_request(&POST, false).expect("request");
  pair.feed_server();
  let read = transfer(
    &mut pair.client,
    &mut pair.server,
    &mut pair.wire,
    body,
    sid,
    on_sent,
  );
  pair
    .server
    .send_response(sid, &[(":status", "204")], true)
    .expect("response");
  pair.feed_client();
  assert!(pair.client.stream(sid).is_none() && pair.server.stream(sid).is_none());
  read
}

pub(super) fn download(n: usize, region: &mut Region<'_>) {
  let mut pair = Pair::new();
  let mut body = Body::new(n);
  let mut sent = Vec::new();
  let read = download_once(&mut pair, &mut body, &mut |octets| {
    sent.extend_from_slice(octets);
  });
  assert_eq!(read, n * FRAME);
  assert!(sent == body.wire);
  region(&mut || {
    black_box(download_once(&mut pair, black_box(&mut body), &mut |_| {}));
  });
}

fn download_once(pair: &mut Pair, body: &mut Body, on_sent: &mut dyn FnMut(&[u8])) -> usize {
  let sid = pair.client.send_request(&GET, true).expect("request");
  pair.feed_server();
  pair
    .server
    .send_response(sid, &[(":status", "200")], false)
    .expect("response");
  pair.feed_client();
  let read = transfer(
    &mut pair.server,
    &mut pair.client,
    &mut pair.wire,
    body,
    sid,
    on_sent,
  );
  assert!(pair.client.stream(sid).is_none() && pair.server.stream(sid).is_none());
  read
}
