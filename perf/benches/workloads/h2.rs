//! W10: h2-proto's frame decoder and HPACK decoder.
//!
//! - `h2_frame_decode` decodes `n` pre-encoded HTTP/2 frames (cycling across
//!   `DATA`, `HEADERS`, `SETTINGS`, `PING`, `WINDOW_UPDATE`, and
//!   `PRIORITY_UPDATE`) through [`h2_proto::frame::decode_frame`] with zero
//!   allocations inside the measured region.
//! - `h2_hpack_request` and `h2_hpack_response` decode `n` HPACK-encoded
//!   request or response header fields via [`h2_proto::hpack::Decoder::decode_into`]
//!   into a caller-owned scratch buffer.

use std::hint::black_box;

use h2_proto::{
  DEFAULT_MAX_FRAME_SIZE, Limits, StreamId,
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
