use std::vec::Vec;

use super::{
  super::{
    DynamicDecodeError, EncoderStreamDecoder, QpackDecoder, QpackEncoder, QpackError,
    push_set_capacity, stream_codec::StreamDecodeError,
  },
  drain_encoder_stream, feed_insert_inc, feed_section_ack, feed_stream_cancel, hf, section_ric,
};
use crate::{error::H3Error, event::StreamId};

#[test]
fn blocked_streams_cap_allows_already_blocked_stream_but_not_new_streams() {
  // RFC 9204 §2.1.2: cap = 1 blocked stream.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 1);
  let mut dec = QpackDecoder::new(4096, 1);

  let s0_first = [hf("x-s0-a", "value-a")];
  let s4_pairs = [hf("x-s0-a", "value-a"), hf("x-s4-b", "value-b")];
  let s0_second = [
    hf("x-s0-a", "value-a"),
    hf("x-s4-b", "value-b"),
    hf("x-s0-c", "value-c"),
  ];
  let s8_pairs = [hf("x-s0-c", "value-c")];

  // Stream 0 occupies the single blocked-stream slot (RIC = 1).
  let mut w0_first = [0u8; 256];
  let n0_first = enc
    .encode_pairs(Some(StreamId::new(0)), &s0_first, &mut w0_first)
    .expect("encode s0 #1");
  assert_eq!(
    section_ric(&w0_first[..n0_first], 4096, enc.table().insert_count()),
    1
  );

  // New stream 4 must avoid unacknowledged dynamic entries (RIC = 0).
  let mut w4 = [0u8; 256];
  let n4 = enc
    .encode_pairs(Some(StreamId::new(4)), &s4_pairs, &mut w4)
    .expect("encode s4");
  assert_eq!(section_ric(&w4[..n4], 4096, enc.table().insert_count()), 0);
  assert_eq!(enc.table().insert_count(), 2);

  // Already-blocked stream 0 may still encode another blocking section (RIC = 3).
  let mut w0_second = [0u8; 256];
  let n0_second = enc
    .encode_pairs(Some(StreamId::new(0)), &s0_second, &mut w0_second)
    .expect("encode s0 #2");
  assert_eq!(
    section_ric(&w0_second[..n0_second], 4096, enc.table().insert_count()),
    3
  );

  // Another new stream 8 still cannot block (RIC = 0).
  let mut w8 = [0u8; 256];
  let n8 = enc
    .encode_pairs(Some(StreamId::new(8)), &s8_pairs, &mut w8)
    .expect("encode s8");
  assert_eq!(section_ric(&w8[..n8], 4096, enc.table().insert_count()), 0);

  // Verify wire compatibility on a decoder with max_blocked_streams = 1:
  // stream 4 decodes immediately without encoder-stream bytes, stream 0 blocks
  // on #1, and both stream 0 sections decode once encoder-stream bytes arrive.
  let mut out = Vec::new();
  dec
    .decode_section(StreamId::new(4), &w4[..n4], &mut out)
    .expect("s4 decodes unblocked");
  assert_eq!(out.as_slice(), s4_pairs.as_slice());
  assert_eq!(
    dec.decode_section(StreamId::new(0), &w0_first[..n0_first], &mut out),
    Err(DynamicDecodeError::Blocked(1))
  );
  let enc_bytes = drain_encoder_stream(&mut enc);
  dec
    .feed_encoder_stream(&enc_bytes, |_| {})
    .expect("deliver encoder stream");
  dec
    .decode_section(StreamId::new(0), &w0_first[..n0_first], &mut out)
    .expect("s0 #1 decodes");
  assert_eq!(out.as_slice(), s0_first.as_slice());
  dec
    .decode_section(StreamId::new(0), &w0_second[..n0_second], &mut out)
    .expect("s0 #2 decodes");
  assert_eq!(out.as_slice(), s0_second.as_slice());
}

#[test]
fn section_ack_advances_krc_and_selectively_unblocks_streams() {
  // RFC 9204 §2.1.2 / §4.4.1: cap = 2 blocked streams; stream 0 holds [ric=1],
  // stream 4 holds FIFO [ric=2, ric=3].
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 2);
  let mut wire = [0u8; 256];

  let p1 = [hf("x-k1", "v1")];
  let p12 = [hf("x-k1", "v1"), hf("x-k2", "v2")];
  let p2 = [hf("x-k2", "v2")];
  let p3 = [hf("x-k3", "v3")];

  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &p1, &mut wire)
    .expect("s0");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 1);

  let n = enc
    .encode_pairs(Some(StreamId::new(4)), &p12, &mut wire)
    .expect("s4 #1");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 2);

  let n = enc
    .encode_pairs(Some(StreamId::new(4)), &p3, &mut wire)
    .expect("s4 #2");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 3);

  // Both blocked slots {s0, s4} are full -> new stream 8 falls back to RIC = 0.
  let n = enc
    .encode_pairs(Some(StreamId::new(8)), &p3, &mut wire)
    .expect("s8 saturated");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  let _ = drain_encoder_stream(&mut enc);

  // First SectionAck(4) pops FIFO ric=2, advances KRC to 2, unblocks stream 0
  // (ric=1 <= 2) across streams, and leaves stream 4's second section (ric=3 > 2) blocked.
  feed_section_ack(&mut enc, StreamId::new(4)).expect("first SectionAck(4)");
  assert_eq!(enc.table().known_received_count(), 2);

  // Exactly 1 blocked slot is free: stream 12 can reference abs=2 (RIC=3).
  let n = enc
    .encode_pairs(Some(StreamId::new(12)), &p3, &mut wire)
    .expect("s12 takes freed slot");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 3);

  // Now {s4 (ric=3), s12 (ric=3)} fill both slots again -> stream 16 cannot block on abs=2.
  let n = enc
    .encode_pairs(Some(StreamId::new(16)), &p3, &mut wire)
    .expect("s16 cannot block");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  // Stream 16 can still reference known-received entry abs=1 (< KRC=2) without blocking.
  let n = enc
    .encode_pairs(Some(StreamId::new(16)), &p2, &mut wire)
    .expect("s16 uses known-received");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 2);

  // Second SectionAck(4) pops ric=3, advancing KRC to 3 and unblocking both s4 and s12.
  feed_section_ack(&mut enc, StreamId::new(4)).expect("second SectionAck(4)");
  assert_eq!(enc.table().known_received_count(), 3);

  // Lower-RIC SectionAck(0) (ric=1) keeps KRC at 3.
  feed_section_ack(&mut enc, StreamId::new(0)).expect("SectionAck(0)");
  assert_eq!(enc.table().known_received_count(), 3);

  // Both blocked slots are now free: two new streams can block on fresh inserts.
  let n = enc
    .encode_pairs(Some(StreamId::new(20)), &[hf("x-k4", "v4")], &mut wire)
    .expect("s20 blocks");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 4);
  let n = enc
    .encode_pairs(Some(StreamId::new(24)), &[hf("x-k5", "v5")], &mut wire)
    .expect("s24 blocks");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 5);
}

#[test]
fn stream_cancellation_frees_one_blocked_slot_without_advancing_krc() {
  // RFC 9204 §2.1.2 / §4.4.2: two sibling streams reference the same unacked insert.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 2);
  let shared = [hf("x-shared", "val")];
  let mut wire = [0u8; 256];

  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &shared, &mut wire)
    .expect("s0");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 1);
  let n = enc
    .encode_pairs(Some(StreamId::new(4)), &shared, &mut wire)
    .expect("s4");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 1);
  assert_eq!(enc.table().known_received_count(), 0);
  assert_eq!(enc.table().total_refs(), 2);

  // Cap (2) is full: stream 8 falls back to RIC = 0.
  let n = enc
    .encode_pairs(Some(StreamId::new(8)), &shared, &mut wire)
    .expect("s8 saturated");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  // Cancel stream 0: KRC remains 0, sibling stream 4 keeps its reference and stays blocked,
  // and blocked-stream count drops from 2 to 1.
  feed_stream_cancel(&mut enc, StreamId::new(0)).expect("StreamCancellation(0)");
  assert_eq!(enc.table().known_received_count(), 0);
  assert_eq!(enc.table().total_refs(), 1);

  // Exactly 1 slot freed: stream 12 can reference unacked abs=0 (RIC=1).
  let n = enc
    .encode_pairs(Some(StreamId::new(12)), &shared, &mut wire)
    .expect("s12 takes freed slot");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 1);

  // Both slots {s4, s12} are now full again -> stream 16 falls back to RIC = 0.
  let n = enc
    .encode_pairs(Some(StreamId::new(16)), &shared, &mut wire)
    .expect("s16 blocked by sibling s4");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);
}

#[test]
fn insert_count_increment_selectively_unblocks_prior_to_section_ack() {
  // RFC 9204 §2.1.2 / §4.4.3: cap = 2; s0 needs RIC=1, s4 needs RIC=2.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 2);
  let mut wire = [0u8; 256];

  let p1 = [hf("x-i1", "v1")];
  let p2 = [hf("x-i2", "v2")];
  let p3 = [hf("x-i3", "v3")];

  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &p1, &mut wire)
    .expect("s0");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 1);
  let n = enc
    .encode_pairs(Some(StreamId::new(4)), &p2, &mut wire)
    .expect("s4");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 2);

  // Cap saturated: stream 8 falls back to RIC = 0.
  let n = enc
    .encode_pairs(Some(StreamId::new(8)), &p2, &mut wire)
    .expect("s8 saturated");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  let _ = drain_encoder_stream(&mut enc);

  // InsertCountIncrement(1) without any SectionAck unblocks s0 (ric=1 <= 1) while
  // keeping s4 (ric=2 > 1) blocked and preserving all active section references.
  feed_insert_inc(&mut enc, 1).expect("InsertCountIncrement(1)");
  assert_eq!(enc.table().known_received_count(), 1);
  assert_eq!(enc.table().total_refs(), 2);

  // Exactly 1 blocked slot freed: stream 12 inserts abs=2 and gets RIC=3.
  let n = enc
    .encode_pairs(Some(StreamId::new(12)), &p3, &mut wire)
    .expect("s12 takes slot freed by increment");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 3);

  // Cap {s4 (ric=2), s12 (ric=3)} is saturated again -> stream 16 gets RIC = 0.
  let n = enc
    .encode_pairs(Some(StreamId::new(16)), &p2, &mut wire)
    .expect("s16 saturated while s4 blocked");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  // Stream 0 was unblocked by InsertCountIncrement(1) (ric=1 <= krc=1), so even
  // though s0 is still unacknowledged, re-encoding on s0 with an unreceived entry
  // cannot claim a third blocked slot while {s4, s12} fill the cap.
  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &p3, &mut wire)
    .expect("s0 unblocked cannot take a third blocked slot");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  // Another InsertCountIncrement(1) (KRC -> 2) unblocks s4 while leaving s12 blocked.
  let _ = drain_encoder_stream(&mut enc);
  feed_insert_inc(&mut enc, 1).expect("second InsertCountIncrement(1)");
  assert_eq!(enc.table().known_received_count(), 2);

  let n = enc
    .encode_pairs(Some(StreamId::new(20)), &p3, &mut wire)
    .expect("s20 takes slot freed by second increment");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 3);
  let n = enc
    .encode_pairs(Some(StreamId::new(24)), &p3, &mut wire)
    .expect("s24 saturated by s12 and s20");
  assert_eq!(section_ric(&wire[..n], 4096, enc.table().insert_count()), 0);

  // Subsequent SectionAck(0) still succeeds because InsertCountIncrement did not drop it.
  feed_section_ack(&mut enc, StreamId::new(0)).expect("SectionAck(0) after increment");
}

#[test]
fn unacked_stream_cap_blocks_new_streams_but_allows_tracked_stream() {
  // RFC 9204 §2.1.1 / §7.1: fill all 64 tracked unacked stream slots.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 0);
  let seed = [hf("x-cap-seed", "stable")];
  let mut wire = [0u8; 256];

  // Seed 1 known-received entry (stream 0 encodes with RIC=0 under blocked_streams=0).
  let n0 = enc
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .expect("seed");
  assert_eq!(section_ric(&wire[..n0], 4096, 1), 0);
  let _ = drain_encoder_stream(&mut enc);
  feed_insert_inc(&mut enc, 1).expect("ack seed insert");
  assert_eq!(enc.table().known_received_count(), 1);

  for i in 1..=64u64 {
    let n = enc
      .encode_pairs(Some(StreamId::new(i * 4)), &seed, &mut wire)
      .expect("fill tracked stream slot");
    assert_eq!(
      section_ric(&wire[..n], 4096, 1),
      1,
      "stream {i} within cap must use dynamic table"
    );
  }
  assert_eq!(enc.table().total_refs(), 64);

  // New stream 65*4 exceeds MAX_UNACKED_STREAMS (64) and falls back to literals (RIC=0).
  let n_new = enc
    .encode_pairs(Some(StreamId::new(65 * 4)), &seed, &mut wire)
    .expect("new stream fallback");
  assert_eq!(section_ric(&wire[..n_new], 4096, 1), 0);

  // Already-tracked stream 4 may encode a second dynamic section while all 64 slots are full.
  let n_same = enc
    .encode_pairs(Some(StreamId::new(4)), &seed, &mut wire)
    .expect("tracked stream second dynamic section");
  assert_eq!(section_ric(&wire[..n_same], 4096, 1), 1);
  assert_eq!(enc.table().total_refs(), 65);

  // First SectionAck(4) leaves stream 4's second section tracked -> all 64 stream slots
  // remain occupied, so new stream 66*4 still falls back to RIC=0.
  feed_section_ack(&mut enc, StreamId::new(4)).expect("first SectionAck(4)");
  assert_eq!(enc.table().total_refs(), 64);
  let n_still_full = enc
    .encode_pairs(Some(StreamId::new(66 * 4)), &seed, &mut wire)
    .expect("still full after first ack");
  assert_eq!(section_ric(&wire[..n_still_full], 4096, 1), 0);

  // Second SectionAck(4) frees stream 4's slot -> new stream 66*4 resumes dynamic encoding.
  feed_section_ack(&mut enc, StreamId::new(4)).expect("second SectionAck(4)");
  let n_resumed = enc
    .encode_pairs(Some(StreamId::new(66 * 4)), &seed, &mut wire)
    .expect("resumed after second ack");
  assert_eq!(section_ric(&wire[..n_resumed], 4096, 1), 1);

  // Third SectionAck(4) is spurious and fails with QPACK_DECODER_STREAM_ERROR.
  assert_eq!(
    feed_section_ack(&mut enc, StreamId::new(4)),
    Err(H3Error::QpackDecoderStreamError)
  );
}

#[test]
fn encoder_stream_rejects_int_overflow_and_invalid_huffman() {
  // RFC 9204 §4.3 / §4.1.1 / §4.1.2: invalid Huffman strings and integer overflows
  // on the encoder stream fail with QPACK_ENCODER_STREAM_ERROR.
  let huff_cases: &[(&str, &[u8], QpackError)] = &[
    (
      "InsertWithNameRef bad Huffman padding",
      &[0xc1, 0x81, 0x00],
      QpackError::HuffmanPadding,
    ),
    (
      "InsertWithNameRef Huffman EOS",
      &[0xc1, 0x84, 0xff, 0xff, 0xff, 0xff],
      QpackError::HuffmanEos,
    ),
    (
      "InsertWithLiteralName bad Huffman name padding",
      &[0x61, 0x00, 0x00],
      QpackError::HuffmanPadding,
    ),
    (
      "InsertWithLiteralName Huffman EOS in name",
      &[0x64, 0xff, 0xff, 0xff, 0xff, 0x00],
      QpackError::HuffmanEos,
    ),
    (
      "InsertWithLiteralName bad Huffman value padding",
      &[0x43, b'x', b'-', b'h', 0x81, 0x00],
      QpackError::HuffmanPadding,
    ),
    (
      "InsertWithLiteralName Huffman EOS in value",
      &[0x43, b'x', b'-', b'h', 0x84, 0xff, 0xff, 0xff, 0xff],
      QpackError::HuffmanEos,
    ),
  ];

  let mut init_cap = Vec::new();
  push_set_capacity(&mut init_cap, 256).expect("encode SetCapacity");

  for &(label, wire, expected_qpack) in huff_cases {
    // Low-level EncoderStreamDecoder reports the exact Huffman codec error.
    let mut codec = EncoderStreamDecoder::new();
    assert_eq!(
      codec.feed(wire, |_| Ok::<(), ()>(())),
      Err(StreamDecodeError::Codec(expected_qpack)),
      "{label}: whole feed"
    );

    // Byte-by-byte feeding matches whole-buffer error.
    let mut codec_byte = EncoderStreamDecoder::new();
    let mut byte_err = None;
    for chunk in wire.chunks(1) {
      if let Err(err) = codec_byte.feed(chunk, |_| Ok::<(), ()>(())) {
        byte_err = Some(err);
        break;
      }
    }
    assert_eq!(
      byte_err,
      Some(StreamDecodeError::Codec(expected_qpack)),
      "{label}: byte-by-byte"
    );

    // QpackDecoder maps the codec violation to QPACK_ENCODER_STREAM_ERROR without inserting.
    let mut dec = QpackDecoder::new(256, 0);
    dec
      .feed_encoder_stream(&init_cap, |_| {})
      .expect("init cap");
    assert_eq!(
      dec.feed_encoder_stream(wire, |_| {}),
      Err(H3Error::QpackEncoderStreamError),
      "{label}: QpackDecoder"
    );
    assert_eq!(dec.table().insert_count(), 0, "{label}: no partial insert");
  }

  // Integer overflow on SetCapacity, Duplicate, and InsertWithNameRef index.
  let overflow_tail = [0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
  for (label, first) in [
    ("SetCapacity overflow", 0x3fu8),
    ("Duplicate overflow", 0x1fu8),
    ("InsertWithNameRef index overflow", 0xffu8),
  ] {
    let mut wire = std::vec![first];
    wire.extend_from_slice(&overflow_tail);
    let mut codec = EncoderStreamDecoder::new();
    assert_eq!(
      codec.feed(&wire, |_| Ok::<(), ()>(())),
      Err(StreamDecodeError::Codec(QpackError::BadInteger)),
      "{label}: codec"
    );
    let mut dec = QpackDecoder::new(256, 0);
    dec
      .feed_encoder_stream(&init_cap, |_| {})
      .expect("init cap");
    assert_eq!(
      dec.feed_encoder_stream(&wire, |_| {}),
      Err(H3Error::QpackEncoderStreamError),
      "{label}: QpackDecoder"
    );
  }
}
