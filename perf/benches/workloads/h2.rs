//! W10: h2-proto's frame decoder, HPACK decoder, and zero-allocation Sans-I/O
//! client/server stream loopback.
//!
//! - `h2_frame_decode` decodes `n` pre-encoded HTTP/2 frames (cycling across
//!   `DATA`, `HEADERS`, `SETTINGS`, `PING`, `WINDOW_UPDATE`, and
//!   `PRIORITY_UPDATE`) through [`h2_proto::frame::decode_frame`] with zero
//!   allocations inside the measured region.
//! - `h2_hpack_request` and `h2_hpack_response` decode `n` HPACK-encoded
//!   request or response header fields via [`h2_proto::hpack::Decoder::decode_into`]
//!   into a caller-owned scratch buffer.
//! - `h2_loopback_streams` executes `n` sequential GET request/response streams
//!   over a pre-handshaken zero-allocation [`BareConnection`] client/server
//!   pair, verifying full framing + HPACK + validation + flow-control + stream
//!   FSM throughput with zero heap allocations inside the measured region.

use std::hint::black_box;

use h2_proto::{
  BareBuffers, BareConnection, BareHpackBuffers, BareRxBuffers, BareTxBuffers, Client,
  DEFAULT_MAX_FRAME_SIZE, InboundItem, Limits, Server, StreamId, StreamSlot,
  frame::{
    self, encode_data, encode_headers, encode_ping, encode_priority_update, encode_settings,
    encode_window_update,
  },
  hpack::{Decoder, Encoder, EntryMeta, IndexingPolicy},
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

pub(super) fn loopback_streams(n: usize, region: &mut Region<'_>) {
  let mut c_rx_frame = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut c_cont = [0u8; 512];
  let mut c_hpack_rx = [0u8; 4096];
  let mut c_tx_buf = [0u8; 1536];
  let mut c_tx_hpack = [0u8; 512];
  let mut c_dec_bytes = [0u8; 4096];
  let mut c_dec_meta = [EntryMeta::default(); 128];
  let mut c_streams = [StreamSlot::EMPTY; 4];

  let mut s_rx_frame = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 512];
  let mut s_hpack_rx = [0u8; 4096];
  let mut s_tx_buf = [0u8; 1536];
  let mut s_tx_hpack = [0u8; 512];
  let mut s_dec_bytes = [0u8; 4096];
  let mut s_dec_meta = [EntryMeta::default(); 128];
  let mut s_streams = [StreamSlot::EMPTY; 4];

  let c_limits = Limits::for_client()
    .with_header_table_size(0)
    .with_max_concurrent_streams(4)
    .with_max_header_list_size(512);
  let s_limits = Limits::for_server()
    .with_header_table_size(0)
    .with_max_concurrent_streams(4)
    .with_max_header_list_size(512);

  let mut client = BareConnection::<Client>::with_buffers(
    c_limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx_frame, &mut c_cont, &mut c_hpack_rx),
      BareTxBuffers::new(&mut c_tx_buf, &mut c_tx_hpack),
      BareHpackBuffers::decoder_only(&mut c_dec_bytes, &mut c_dec_meta),
      &mut c_streams,
    ),
  )
  .expect("client");
  let mut server = BareConnection::<Server>::with_buffers(
    s_limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut s_rx_frame, &mut s_cont, &mut s_hpack_rx),
      BareTxBuffers::new(&mut s_tx_buf, &mut s_tx_hpack),
      BareHpackBuffers::decoder_only(&mut s_dec_bytes, &mut s_dec_meta),
      &mut s_streams,
    ),
  )
  .expect("server");

  client.start().expect("c start");
  server.start().expect("s start");
  let mut wire = [0u8; 1024];
  pump_bare(&mut client, &mut server, &mut wire, &mut |_| {});
  pump_bare(&mut server, &mut client, &mut wire, &mut |_| {});
  pump_bare(&mut client, &mut server, &mut wire, &mut |_| {});
  pump_bare(&mut server, &mut client, &mut wire, &mut |_| {});

  let req = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "perf.example"),
    (":path", "/ping"),
  ];
  let resp = [(":status", "200"), ("content-length", "2")];

  // Warmup & check outside region.
  assert_eq!(
    run_n_streams(&mut client, &mut server, &mut wire, &req, &resp, 1),
    2
  );

  region(&mut || {
    black_box(run_n_streams(
      &mut client,
      &mut server,
      &mut wire,
      &req,
      &resp,
      black_box(n),
    ));
  });
}

fn run_n_streams(
  client: &mut BareConnection<'_, Client>,
  server: &mut BareConnection<'_, Server>,
  wire: &mut [u8],
  req: &[(&str, &str)],
  resp: &[(&str, &str)],
  n: usize,
) -> usize {
  let mut total_body = 0usize;
  for _ in 0..n {
    let sid = client.send_request(&req, true).expect("req");
    pump_bare(client, server, wire, &mut |_| {});
    server.send_response(sid, &resp, false).expect("resp");
    let _ = server.send_data(sid, b"ok", true).expect("data");
    pump_bare(server, client, wire, &mut |item| {
      if let InboundItem::Data(d) = item {
        total_body += d.payload().len();
      }
    });
    client.release_data(sid, 2).expect("release");
    pump_bare(client, server, wire, &mut |_| {});
  }
  total_body
}

fn pump_bare<RoA: h2_proto::Role, RoB: h2_proto::Role>(
  src: &mut BareConnection<'_, RoA>,
  dst: &mut BareConnection<'_, RoB>,
  wire: &mut [u8],
  on_item: &mut impl FnMut(InboundItem<'_>),
) {
  while let Some(tx) = src.poll_transmit() {
    let mut len = 0usize;
    for seg in tx.segments() {
      let take = seg.len().min(wire.len().saturating_sub(len));
      wire[len..len + take].copy_from_slice(&seg[..take]);
      len += take;
    }
    src.consume_transmit(len).expect("consume");
    dst
      .handle_bytes(&wire[..len], &mut *on_item)
      .expect("handle");
  }
}
