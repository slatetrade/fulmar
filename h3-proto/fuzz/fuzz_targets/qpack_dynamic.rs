//! Fuzz target: RFC 9204 QPACK dynamic table, encoder stream (`0x02`),
//! decoder stream (`0x03`), and dynamic field-section decode/encode must never
//! panic on arbitrary interleaved inputs.
#![no_main]

use h3_proto::{
  event::StreamId,
  qpack::{QpackDecoder, QpackEncoder},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if data.len() < 4 {
    return;
  }
  let max_cap = usize::from(data[0]).saturating_mul(16);
  let max_blocked = u64::from(data[1] & 0x07);
  let enc_len = usize::from(data[2]).min(data.len().saturating_sub(3));
  let rest = &data[3..];
  let (enc_bytes, tail) = rest.split_at(enc_len);
  let split = tail.len() / 2;
  let (sec_bytes, dec_bytes) = tail.split_at(split);

  let mut decoder = QpackDecoder::new(max_cap, max_blocked);
  let _ = decoder.feed_encoder_stream(enc_bytes, |_| {});
  let mut out = Vec::new();
  let _ = decoder.decode_section(StreamId::new(0), sec_bytes, &mut out);
  if let Some(dec_out) = decoder.poll_decoder_stream() {
    let take = dec_out.len() / 2;
    decoder.consume_decoder_stream(take);
  }
  while decoder.poll_decoder_stream().is_some() {}

  let mut encoder = QpackEncoder::new(max_cap);
  encoder.configure_peer(max_cap as u64, max_blocked);
  if !out.is_empty() {
    let mut enc_buf = [0u8; 512];
    let _ = encoder.encode_pairs(Some(StreamId::new(0)), &out, &mut enc_buf);
  }
  if let Some(enc_out) = encoder.poll_encoder_stream() {
    let take = enc_out.len() / 2;
    encoder.consume_encoder_stream(take);
  }
  while encoder.poll_encoder_stream().is_some() {}
  let _ = encoder.feed_decoder_stream(dec_bytes);
});
