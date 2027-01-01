//! RFC 9204 / RFC 9114 §4.2.2 QPACK unit tests covering integer edge cases,
//! Huffman non-UTF-8 literals, full static-table round-trips, dynamic table
//! lifecycle and eviction boundaries, blocked-stream budgeting, decoder-stream
//! feedback, field-section size limits, and malformed wire prefixes.

#[cfg(any(feature = "std", feature = "alloc"))]
use std::vec::Vec;

#[cfg(any(feature = "std", feature = "alloc"))]
use http_semantics::huffman::encode as huffman_encode;

#[cfg(any(feature = "std", feature = "alloc"))]
use super::{
  DecoderInstruction, DecoderStreamDecoder, OwnedHeaderField, QpackDecoder, QpackEncoder,
  int::encode_int, parse_dynamic_prefix, push_insert_count_increment, push_section_ack,
  push_stream_cancellation,
};
#[cfg(any(feature = "std", feature = "alloc"))]
use crate::{error::H3Error, event::StreamId};

mod decode;
#[cfg(any(feature = "std", feature = "alloc"))]
mod encode;
mod int_huffman;
#[cfg(any(feature = "std", feature = "alloc"))]
mod table;

#[cfg(any(feature = "std", feature = "alloc"))]
fn hf(name: &str, value: &str) -> OwnedHeaderField {
  OwnedHeaderField::new(name, value.as_bytes(), false)
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn drain_encoder_stream(enc: &mut QpackEncoder) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(chunk) = enc.poll_encoder_stream() {
    let len = chunk.len();
    out.extend_from_slice(chunk);
    enc.consume_encoder_stream(len);
  }
  out
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn drain_decoder_instrs(dec: &mut QpackDecoder) -> Vec<DecoderInstruction> {
  let mut wire = Vec::new();
  while let Some(chunk) = dec.poll_decoder_stream() {
    wire.extend_from_slice(chunk);
  }
  dec.ack_decoder_stream();
  let mut instrs = Vec::new();
  DecoderStreamDecoder::new()
    .feed(&wire, |instr| {
      instrs.push(instr);
      Ok::<(), ()>(())
    })
    .expect("decoder stream instructions valid");
  instrs
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn feed_section_ack(enc: &mut QpackEncoder, id: StreamId) -> Result<(), H3Error> {
  let mut wire = Vec::new();
  push_section_ack(&mut wire, id).expect("encode SectionAck");
  enc.feed_decoder_stream(&wire)
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn feed_stream_cancel(enc: &mut QpackEncoder, id: StreamId) -> Result<(), H3Error> {
  let mut wire = Vec::new();
  push_stream_cancellation(&mut wire, id).expect("encode StreamCancellation");
  enc.feed_decoder_stream(&wire)
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn feed_insert_inc(enc: &mut QpackEncoder, inc: u64) -> Result<(), H3Error> {
  let mut wire = Vec::new();
  push_insert_count_increment(&mut wire, inc).expect("encode InsertCountIncrement");
  enc.feed_decoder_stream(&wire)
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn section_ric(wire: &[u8], max_cap: u64, total_ic: u64) -> u64 {
  parse_dynamic_prefix(wire, max_cap, total_ic)
    .expect("valid dynamic prefix")
    .ric()
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn push_prefixed(out: &mut Vec<u8>, value: u64, prefix_bits: u32, flags: u8) {
  let mut tmp = [0u8; 16];
  let n = encode_int(&mut tmp, 0, value, prefix_bits, flags).expect("encode prefixed integer");
  out.extend_from_slice(&tmp[..n]);
}

#[cfg(any(feature = "std", feature = "alloc"))]
fn push_huff_value(out: &mut Vec<u8>, raw: &[u8]) {
  let mut huff = std::vec![0u8; raw.len().saturating_mul(4).saturating_add(8)];
  let n = huffman_encode(raw, &mut huff).expect("huffman encode value");
  push_prefixed(out, n as u64, 7, 0x80);
  out.extend_from_slice(&huff[..n]);
}
