//! RFC 9204 QPACK dynamic table unit tests, Appendix B interop vectors,
//! chunk-invariant stream codec tests, and RIC wrap-around property tests.

use std::{string::String, vec::Vec};

use super::*;
use crate::event::StreamId;

fn hf(name: &str, value: &str) -> OwnedHeaderField {
  OwnedHeaderField::new(name, value.as_bytes(), false)
}

fn hfn(name: &str, value: &str) -> OwnedHeaderField {
  OwnedHeaderField::new(name, value.as_bytes(), true)
}

#[test]
fn dynamic_table_accounting_eviction_and_duplicate() {
  // Capacity 100 bytes: entry (a, b) occupies 1 + 1 + 32 (34) bytes.
  let mut table = DynamicTable::with_capacity(200, 100).unwrap();
  assert_eq!(table.capacity(), 100);
  assert_eq!(table.max_capacity(), 200);
  assert_eq!(table.size(), 0);
  assert_eq!(table.insert_count(), 0);
  assert_eq!(table.dropped_count(), 0);

  let i0 = table.insert(b"k0", b"v0").unwrap(); // 36 bytes
  let i1 = table.insert(b"k1", b"v1").unwrap(); // 36 bytes -> total 72
  assert_eq!((i0, i1), (0, 1));
  assert_eq!(table.size(), 72);
  assert_eq!(table.get_abs(0), Ok((&b"k0"[..], &b"v0"[..])));
  assert_eq!(table.get_encoder_relative(0), Ok((&b"k1"[..], &b"v1"[..])));
  assert_eq!(table.get_encoder_relative(1), Ok((&b"k0"[..], &b"v0"[..])));

  // Pin entry 0: inserting a third 36-byte entry would evict entry 0 -> EvictionBlocked.
  table.add_ref(0).unwrap();
  assert_eq!(table.insert(b"k2", b"v2"), Err(QpackError::EvictionBlocked));
  assert_eq!(table.insert_count(), 2);

  // Release ref on entry 0: now inserting k2 evicts k0 cleanly.
  table.release_ref(0);
  let i2 = table.insert(b"k2", b"v2").unwrap();
  assert_eq!(i2, 2);
  assert_eq!(table.dropped_count(), 1);
  assert_eq!(table.get_abs(0), Err(QpackError::BadDynamicIndex));
  assert_eq!(table.get_abs(1), Ok((&b"k1"[..], &b"v1"[..])));

  // RFC 9204 §3.2.2 Duplicate of oldest entry (rel=1 -> k1): inserting the duplicate
  // evicts k1 itself, so cloning BEFORE eviction must succeed!
  let i3 = table.duplicate(1).unwrap();
  assert_eq!(i3, 3);
  assert_eq!(table.dropped_count(), 2);
  assert_eq!(table.get_abs(1), Err(QpackError::BadDynamicIndex));
  assert_eq!(table.get_abs(3), Ok((&b"k1"[..], &b"v1"[..])));

  // Entry larger than active capacity rejected; capacity > max_capacity rejected.
  assert_eq!(
    table.insert(&[b'x'; 70], b""),
    Err(QpackError::EntryTooLarge)
  );
  assert_eq!(table.set_capacity(201), Err(QpackError::InvalidCapacity));
  table.set_capacity(0).unwrap();
  assert_eq!(table.len(), 0);
  assert_eq!(table.size(), 0);
}

#[test]
fn rfc_9204_appendix_b_interop_vectors() {
  // RFC 9204 Appendix B.1: Literal Field Line With Name Reference (static, RIC=0).
  let b1: &[u8] = &[
    0x00, 0x00, // RIC=0, DeltaBase=0
    0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d,
    0x6c, // :path = /index.html
  ];
  let empty_table = DynamicTable::new(220);
  let mut out = Vec::new();
  let ric = decode_field_section_dynamic(b1, &empty_table, &mut out).unwrap();
  assert_eq!(ric, 0);
  assert_eq!(out, std::vec![hf(":path", "/index.html")]);

  // RFC 9204 Appendix B.2: Dynamic Table (SetCapacity=220, Insert :authority=www.example.com,
  // Insert custom-key=custom-value, Section referencing both via pre-base relative indices).
  let mut dec = QpackDecoder::new(220, 4);
  let enc_b2: &[u8] = &[
    0x3f, 0xbd, 0x01, // Set Dynamic Table Capacity = 220
    0xc0, 0x0f, // Insert Static Name Ref(0 = :authority), len 15
    b'w', b'w', b'w', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    0x4a, // Insert Literal Name, len 10
    b'c', b'u', b's', b't', b'o', b'm', b'-', b'k', b'e', b'y', 0x0c, // value len 12
    b'c', b'u', b's', b't', b'o', b'm', b'-', b'v', b'a', b'l', b'u', b'e',
  ];
  // Feed 1 byte at a time to verify chunk invariance.
  for chunk in enc_b2.chunks(1) {
    dec.feed_encoder_stream(chunk, |_| {}).unwrap();
  }
  assert_eq!(dec.table().capacity(), 220);
  assert_eq!(dec.table().insert_count(), 2);

  // Field section: RIC=2 (MaxEntries=6, FullRange=12 -> EncRIC = 2%12 + 1 = 3),
  // Sign=0, DeltaBase=0 (Base=2), Indexed dynamic rel=1 (:authority), Indexed dynamic rel=0 (custom-key).
  let sec_b2: &[u8] = &[0x03, 0x00, 0x81, 0x80];
  dec
    .decode_section(StreamId::new(4), sec_b2, &mut out)
    .unwrap();
  assert_eq!(
    out,
    std::vec![
      hf(":authority", "www.example.com"),
      hf("custom-key", "custom-value"),
    ]
  );

  // RFC 9204 Appendix B.3: Speculative Insert & Post-Base Indexed / Post-Base Name Ref.
  // Insert entry 2 (custom-key2: custom-value2), then decode a section with Base=2, RIC=3
  // (Sign=1, DeltaBase=0 -> Base = 3 - 0 - 1 = 2; EncRIC = 3%12 + 1 = 4) using Post-Base Index 0
  // and Post-Base Name Ref 0.
  let mut enc_b3 = Vec::new();
  push_insert_literal(&mut enc_b3, b"custom-key2", b"custom-value2").unwrap();
  dec.feed_encoder_stream(&enc_b3, |_| {}).unwrap();
  assert_eq!(dec.table().insert_count(), 3);

  let sec_b3: &[u8] = &[
    0x04, 0x80, // EncRIC=4 (RIC=3), Sign=1, DeltaBase=0 -> Base=2
    0x10, // Indexed With Post-Base Index 0 -> abs = 2 + 0 = 2
    0x00, 0x03, b'a', b'l', b't', // Literal With Post-Base Name Ref 0 -> custom-key2: alt
  ];
  dec
    .decode_section(StreamId::new(8), sec_b3, &mut out)
    .unwrap();
  assert_eq!(
    out,
    std::vec![hf("custom-key2", "custom-value2"), hf("custom-key2", "alt"),]
  );

  // RFC 9204 Appendix B.4: Duplicate instruction & Dynamic Name Ref insert.
  let mut enc_b4 = Vec::new();
  push_duplicate(&mut enc_b4, 2).unwrap(); // duplicate entry 0 (:authority=www.example.com) -> abs 3
  push_insert_name_ref(&mut enc_b4, false, 0, b"other.example").unwrap(); // dynamic rel 0 (:authority) -> abs 4
  dec.feed_encoder_stream(&enc_b4, |_| {}).unwrap();
  assert_eq!(dec.table().insert_count(), 5);
  assert_eq!(
    dec.table().get_abs(4),
    Ok((&b":authority"[..], &b"other.example"[..]))
  );

  // RFC 9204 Appendix B.5: Blocked section (RIC=6 > insert_count=5 -> Blocked(6)).
  // MaxEntries=6, FullRange=12 -> EncRIC = 6%12 + 1 = 7.
  let sec_b5: &[u8] = &[0x07, 0x00, 0x80];
  assert_eq!(
    dec.decode_section(StreamId::new(12), sec_b5, &mut out),
    Err(DynamicDecodeError::Blocked(6))
  );
  // Out-of-bounds dynamic index (`abs >= ric`) is QPACK_DECOMPRESSION_FAILED.
  let bad_ric: &[u8] = &[0x00, 0x00, 0x80]; // RIC=0 with dynamic ref
  assert!(matches!(
    dec.decode_section(StreamId::new(16), bad_ric, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
  ));
}

#[test]
fn encoder_and_decoder_stream_codecs_chunk_invariant() {
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 4096).unwrap();
  push_insert_name_ref(&mut enc_wire, true, 1, b"/api/v1").unwrap();
  push_insert_name_ref(&mut enc_wire, false, 0, b"/api/v2").unwrap();
  push_insert_literal(&mut enc_wire, b"x-trace", b"abc123").unwrap();
  push_duplicate(&mut enc_wire, 2).unwrap();

  let mut enc_dec = EncoderStreamDecoder::new();
  let mut got_enc = Vec::new();
  for chunk in enc_wire.chunks(1) {
    enc_dec
      .feed(chunk, |i| {
        got_enc.push(i);
        Ok::<(), ()>(())
      })
      .unwrap();
  }
  assert!(enc_dec.is_idle());
  assert_eq!(
    got_enc,
    std::vec![
      EncoderInstruction::SetCapacity(4096),
      EncoderInstruction::InsertWithNameRef(InsertNameRef::new(true, 1, b"/api/v1".to_vec())),
      EncoderInstruction::InsertWithNameRef(InsertNameRef::new(false, 0, b"/api/v2".to_vec())),
      EncoderInstruction::InsertWithLiteralName(InsertLiteral::new(
        b"x-trace".to_vec(),
        b"abc123".to_vec()
      )),
      EncoderInstruction::Duplicate(2),
    ]
  );

  let mut dec_wire = Vec::new();
  push_section_ack(&mut dec_wire, StreamId::new(0)).unwrap();
  push_section_ack(&mut dec_wire, StreamId::new(1024)).unwrap();
  push_stream_cancellation(&mut dec_wire, StreamId::new(2048)).unwrap();
  push_insert_count_increment(&mut dec_wire, 7).unwrap();

  let mut dec_dec = DecoderStreamDecoder::new();
  let mut got_dec = Vec::new();
  for chunk in dec_wire.chunks(1) {
    dec_dec
      .feed(chunk, |i| {
        got_dec.push(i);
        Ok::<(), ()>(())
      })
      .unwrap();
  }
  assert_eq!(
    got_dec,
    std::vec![
      DecoderInstruction::SectionAck(StreamId::new(0)),
      DecoderInstruction::SectionAck(StreamId::new(1024)),
      DecoderInstruction::StreamCancellation(StreamId::new(2048)),
      DecoderInstruction::InsertCountIncrement(7),
    ]
  );

  // InsertCountIncrement(0) rejected per RFC 9204 §4.4.3.
  assert_eq!(
    push_insert_count_increment(&mut dec_wire, 0),
    Err(QpackError::BadInteger)
  );
  let mut dec_bad = DecoderStreamDecoder::new();
  assert!(dec_bad.feed(&[0x00], |_| Ok::<(), ()>(())).is_err());
}

#[test]
fn encoder_decoder_full_roundtrip_with_acks_and_zero_blocked_streams() {
  // Verify deadlock freedom when peer advertises max_blocked_streams == 0:
  // first request inserts entries onto QpackEncOut without referencing unacked entries;
  // after decoder processes QpackEncOut and returns InsertCountIncrement, second request
  // compresses using the dynamic table with zero blocked streams!
  let mut enc = QpackEncoder::new(4096);
  let mut dec = QpackDecoder::new(4096, 0);
  enc.configure_peer(4096, 0);

  let pairs = std::vec![
    hf(":method", "GET"),
    hf(":scheme", "https"),
    hf(":authority", "dynamic.example"),
    hf(":path", "/v1/resource/alpha"),
    hf("x-custom-token", "stable-value"),
  ];

  // Stream 0: peer_max_blocked_streams == 0, so encoder emits inserts on QpackEncOut
  // while encoding stream 0 with RIC=0 (never risks blocking!).
  let mut wire0 = [0u8; 512];
  let n0 = enc
    .encode_pairs(Some(StreamId::new(0)), &pairs, &mut wire0)
    .unwrap();
  assert_eq!(
    wire0[0], 0x00,
    "stream 0 must not block when peer_blocked == 0"
  );

  // Deliver encoder stream instructions to decoder; decoder emits InsertCountIncrement.
  let enc_bytes = enc.poll_encoder_stream().unwrap().to_vec();
  enc.ack_encoder_stream();
  dec.feed_encoder_stream(&enc_bytes, |_| {}).unwrap();
  assert!(dec.table().insert_count() >= 2);
  let dec_bytes = dec.poll_decoder_stream().unwrap().to_vec();
  dec.ack_decoder_stream();
  enc.feed_decoder_stream(&dec_bytes).unwrap();
  assert_eq!(
    enc.table().known_received_count(),
    dec.table().insert_count()
  );

  // Stream 4: entries are now known-received, so encoder references them dynamically!
  let mut wire4 = [0u8; 512];
  let n4 = enc
    .encode_pairs(Some(StreamId::new(4)), &pairs, &mut wire4)
    .unwrap();
  assert!(
    n4 < n0,
    "dynamic encoding ({n4}B) must be smaller than static ({n0}B)"
  );
  assert_ne!(wire4[0], 0x00, "stream 4 must use non-zero RIC");

  let mut decoded = Vec::new();
  dec
    .decode_section(StreamId::new(4), &wire4[..n4], &mut decoded)
    .unwrap();
  assert_eq!(decoded, pairs);

  // Feed SectionAck back to encoder so refs drop to 0 and eviction is unblocked.
  let ack_bytes = dec.poll_decoder_stream().unwrap().to_vec();
  dec.ack_decoder_stream();
  enc.feed_decoder_stream(&ack_bytes).unwrap();
  // Spurious extra SectionAck for stream 4 is QPACK_DECODER_STREAM_ERROR (RFC 9204 §4.4.1).
  assert_eq!(
    enc.feed_decoder_stream(&ack_bytes),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
}

#[test]
fn insert_count_increment_not_suppressed_while_still_blocked_and_nonzero_delta_base_ric_zero() {
  // 1) A still-blocked stream (ric = 2) MUST NOT suppress InsertCountIncrement
  //    when insert_count advances to 1 (prevents RFC 9204 wrap-around deadlock).
  let mut dec = QpackDecoder::new(256, 4);
  dec.park_blocked(StreamId::new(0), 2).unwrap();
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 256).unwrap();
  push_insert_literal(&mut enc_wire, b"x-k1", b"v1").unwrap();
  let mut unblocked = Vec::new();
  dec
    .feed_encoder_stream(&enc_wire, |id| unblocked.push(id))
    .unwrap();
  assert!(unblocked.is_empty());
  let dec_wire = dec
    .out
    .poll()
    .expect("must emit InsertCountIncrement(1) while stream 0 is still blocked")
    .to_vec();
  dec.out.reclaim();
  let mut got = Vec::new();
  DecoderStreamDecoder::new()
    .feed(&dec_wire, |instr| {
      got.push(instr);
      Ok::<(), ()>(())
    })
    .unwrap();
  assert_eq!(got, std::vec![DecoderInstruction::InsertCountIncrement(1)]);

  // 2) Section with RIC == 0 and non-zero positive DeltaBase (RFC 9204 §4.5.1.2)
  //    carrying only static entries decodes cleanly and emits no SectionAck.
  let sec = [0x00u8, 0x05, 0xd1]; // RIC=0, Sign=0 DeltaBase=5, Static[17] (:method GET)
  let mut out = Vec::new();
  dec
    .decode_section(StreamId::new(4), &sec, &mut out)
    .unwrap();
  assert_eq!(out, std::vec![hf(":method", "GET")]);
  assert!(dec.poll_decoder_stream().is_none());
}

#[test]
fn unclamped_peer_ric_modulus_and_known_received_eviction() {
  // A peer advertising > 1 MiB (1_048_608 -> MaxEntries = 32_769, FullRange = 65_538)
  // must encode RIC 65_536 as 65_537 (NOT 1 as under 1 MiB clamp) and decode back to 65_536.
  let peer_cap: u64 = 1_048_608;
  let enc_ric = encode_required_insert_count(65_536, peer_cap).unwrap();
  assert_eq!(enc_ric, 65_537);
  let dec_ric = decode_required_insert_count(enc_ric, peer_cap, 65_538).unwrap();
  assert_eq!(dec_ric, 65_536);

  // Verify QpackEncoder uses peer_wire_max_cap for prefix encoding even above 1 MiB.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(peer_cap, 4);
  let pairs = std::vec![hf("x-large-peer", "val")];
  let mut wire = [0u8; 128];
  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &pairs, &mut wire)
    .unwrap();
  let pref = parse_dynamic_prefix(&wire[..n], peer_cap, 1).unwrap();
  assert_eq!(pref.ric(), 1);

  // RFC 9204 §2.1.1 encoder must NOT evict unacknowledged entries (abs >= known_received_count).
  let mut enc2 = QpackEncoder::new(128);
  enc2.configure_peer(128, 0);
  // Each entry is 4 + 7 + 32 = 43 bytes (<= 128 / 2 = 64). Two fit (86 B); a third would evict entry 0!
  let p1 = std::vec![hf("x-k1", "1234567")];
  let p2 = std::vec![hf("x-k2", "1234567")];
  let p3 = std::vec![hf("x-k3", "1234567")];
  let mut buf = [0u8; 128];
  let _ = enc2
    .encode_pairs(Some(StreamId::new(0)), &p1, &mut buf)
    .unwrap();
  let _ = enc2
    .encode_pairs(Some(StreamId::new(4)), &p2, &mut buf)
    .unwrap();
  assert_eq!(enc2.table().insert_count(), 2);
  assert_eq!(enc2.table().dropped_count(), 0);
  // Before any feedback (krc == 0), p3 MUST NOT evict entry 0!
  let _ = enc2
    .encode_pairs(Some(StreamId::new(8)), &p3, &mut buf)
    .unwrap();
  assert_eq!(enc2.table().insert_count(), 2);
  assert_eq!(enc2.table().dropped_count(), 0);
  // Transmit encoder stream and receive InsertCountIncrement(2) -> krc == 2.
  let enc_bytes = enc2.poll_encoder_stream().unwrap().to_vec();
  enc2.consume_encoder_stream(enc_bytes.len());
  let mut inc = Vec::new();
  push_insert_count_increment(&mut inc, 2).unwrap();
  enc2.feed_decoder_stream(&inc).unwrap();
  assert_eq!(enc2.table().known_received_count(), 2);
  // Now entry 0 is known-received and unreferenced, so p3 evicts entry 0 cleanly!
  let _ = enc2
    .encode_pairs(Some(StreamId::new(12)), &p3, &mut buf)
    .unwrap();
  assert_eq!(enc2.table().insert_count(), 3);
  assert_eq!(enc2.table().dropped_count(), 1);
}

#[test]
fn decoded_budget_encoder_global_caps_and_tx_insert_count() {
  // Indexed amplification capped at MAX_DECODED_FIELD_SECTION_BYTES & MAX_DECODED_FIELD_LINES
  // while preserving wire-over-local error precedence.
  let mut table = DynamicTable::with_capacity(8192, 8192).unwrap();
  let big_val = std::vec![b'a'; 4096];
  table.insert(b"x-big", &big_val).unwrap();
  // Prefix: RIC=1, Base=1 (MaxEntries = 256, FullRange = 512 -> EncRIC = 2, DeltaBase = 0).
  // 20 repeats of 1-byte dynamic index 0 (0x80) -> 20 * (5 + 4096 + 32) = 82,660 > 65,536.
  let mut amp = std::vec![0x02u8, 0x00];
  amp.extend(core::iter::repeat_n(0x80u8, 20));
  let mut out = Vec::new();
  assert_eq!(
    decode_field_section_dynamic(&amp, &table, &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );
  assert!(out.is_empty());
  // Append a trailing bad dynamic index (rel = 1, out of range): wire error must win!
  amp.push(0x81);
  assert_eq!(
    decode_field_section_dynamic(&amp, &table, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
  );
  // Line-count cap: 513 static indexed lines (:method GET = 0xd1) -> LocalLimit.
  let mut many = std::vec![0x00u8, 0x00];
  many.extend(core::iter::repeat_n(0xd1u8, MAX_DECODED_FIELD_LINES + 1));
  assert_eq!(
    decode_field_section_dynamic(&many, &table, &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  // InsertCountIncrement rejected before insert bytes are actually transmitted!
  // Each rejected attempt poisons its encoder, so test each boundary on a fresh instance.
  let seed = std::vec![hf("x-seed", "stable-val")];
  let mut wire = [0u8; 256];
  let mut inc1 = Vec::new();
  push_insert_count_increment(&mut inc1, 1).unwrap();

  // Never polled yet -> MUST reject and poison!
  let mut enc_unpolled = QpackEncoder::new(4096);
  enc_unpolled.configure_peer(4096, 0);
  let _ = enc_unpolled
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .unwrap();
  assert_eq!(
    enc_unpolled.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
  // Polled + consume(0) -> MUST reject!
  let mut enc_zero = QpackEncoder::new(4096);
  enc_zero.configure_peer(4096, 0);
  let _ = enc_zero
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .unwrap();
  let enc_len = enc_zero.poll_encoder_stream().unwrap().len();
  assert!(enc_len > 2);
  enc_zero.consume_encoder_stream(0);
  assert_eq!(
    enc_zero.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
  // Partial consume (< full insert end) -> MUST reject!
  let mut enc_part = QpackEncoder::new(4096);
  enc_part.configure_peer(4096, 0);
  let _ = enc_part
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .unwrap();
  let rem_len = enc_part.poll_encoder_stream().unwrap().len();
  enc_part.consume_encoder_stream(rem_len - 1);
  assert_eq!(
    enc_part.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
  // Finish all bytes -> InsertCountIncrement(1) succeeds!
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 0);
  let _ = enc
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .unwrap();
  assert_eq!(enc.table().insert_count(), 1);
  let full = enc.poll_encoder_stream().unwrap().len();
  enc.consume_encoder_stream(full - 1);
  let last_len = enc.poll_encoder_stream().unwrap().len();
  assert_eq!(last_len, 1);
  enc.consume_encoder_stream(last_len);
  enc.feed_decoder_stream(&inc1).unwrap();
  assert_eq!(enc.table().known_received_count(), 1);

  // Connection-wide MAX_UNACKED_STREAMS (64) falls back cleanly to static-only
  // and recovers once a stream is acknowledged/cancelled.
  for i in 1..=64u64 {
    let n = enc
      .encode_pairs(Some(StreamId::new(i * 4)), &seed, &mut wire)
      .unwrap();
    assert!(n > 0);
    assert_ne!(
      wire[0], 0x00,
      "stream {i} within cap should encode dynamically"
    );
  }
  let n_over = enc
    .encode_pairs(Some(StreamId::new(65 * 4)), &seed, &mut wire)
    .unwrap();
  assert!(n_over > 0);
  assert_eq!(
    wire[0], 0x00,
    "stream 65 above MAX_UNACKED_STREAMS must fall back to static-only"
  );
  // Ack stream 4 (first dynamic stream) -> frees a slot -> stream 66 encodes dynamically!
  let mut ack4 = Vec::new();
  push_section_ack(&mut ack4, StreamId::new(4)).unwrap();
  enc.feed_decoder_stream(&ack4).unwrap();
  let n_after = enc
    .encode_pairs(Some(StreamId::new(66 * 4)), &seed, &mut wire)
    .unwrap();
  assert!(n_after > 0);
  assert_ne!(
    wire[0], 0x00,
    "stream 66 must resume dynamic encoding after SectionAck frees capacity"
  );
}

#[test]
fn ready_streams_free_the_blocked_budget() {
  // Stream A, which could go on, must NOT consume the blocked-stream budget!
  let mut dec = QpackDecoder::new(4096, 1);
  dec.park_blocked(StreamId::new(0), 1).unwrap();
  assert_eq!(dec.blocked_count(), 1);
  // Feed SetCapacity + 2 inserts so A (ric=1) is unblocked (ic=2) BEFORE A is taken up again.
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 4096).unwrap();
  push_insert_literal(&mut enc_wire, b"x-a", b"1").unwrap();
  push_insert_literal(&mut enc_wire, b"x-b", b"2").unwrap();
  let mut unblocked = Vec::new();
  dec
    .feed_encoder_stream(&enc_wire, |id| unblocked.push(id))
    .unwrap();
  assert_eq!(unblocked, std::vec![StreamId::new(0)]);
  assert_eq!(dec.blocked_count(), 0);
  assert!(dec.is_ready_to_unblock(StreamId::new(0)));
  // Stream B requiring RIC 3 must succeed while A is still parked-ready!
  dec.park_blocked(StreamId::new(4), 3).unwrap();
  assert_eq!(dec.blocked_count(), 1);
  // Taking A clears its pending notification and leaves B blocked.
  let _ = dec.take_ready(StreamId::new(0));
  assert!(!dec.is_blocked(StreamId::new(0)) && dec.is_blocked(StreamId::new(4)));
  assert_eq!(dec.pop_unblocked(), None);
  assert_eq!(dec.blocked_count(), 1);

  // With max_blocked_streams == 0 no stream may wait.
  let mut dec0 = QpackDecoder::new(4096, 0);
  assert_eq!(
    dec0.park_blocked(StreamId::new(0), 1),
    Err(crate::error::H3Error::QpackDecompressionFailed)
  );
}

#[test]
fn standalone_prefix_retention_provisional_tx_cancel_and_atomic_encode() {
  // Standalone QpackDecoder::decode_section retains resolved prefix per
  // blocked stream, enforces max_blocked_streams, fires on_unblocked, and
  // rejects evicted entry 0 after insert-count wrap-around (RFC 9204 §2.2.3).
  let mut dec = QpackDecoder::new(64, 1);
  let mut out = Vec::new();
  // Capacity 64 -> MaxEntries = 2, FullRange = 4. [0x02, 0x00, 0x80] resolves
  // to RIC=1, Base=1, referencing abs 0.
  let sec = [0x02u8, 0x00, 0x80];
  assert_eq!(
    dec.decode_section(StreamId::new(0), &sec, &mut out),
    Err(DynamicDecodeError::Blocked(1))
  );
  assert_eq!(dec.blocked_count(), 1);
  // Second distinct stream on a separate decoder exceeds max_blocked_streams == 1.
  let mut dec_over = QpackDecoder::new(64, 1);
  assert_eq!(
    dec_over.decode_section(StreamId::new(0), &sec, &mut out),
    Err(DynamicDecodeError::Blocked(1))
  );
  assert_eq!(
    dec_over.decode_section(StreamId::new(4), &sec, &mut out),
    Err(DynamicDecodeError::Protocol(
      QpackError::BlockedStreamsExceeded
    ))
  );
  // Feed 5 distinct 34-byte inserts (1+1+32=34 -> 1 fits in cap 64 -> ic=5, dropped=4).
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 64).unwrap();
  for k in 0..5u8 {
    let name = [b'a' + k];
    let val = [b'0' + k];
    push_insert_literal(&mut enc_wire, &name, &val).unwrap();
  }
  let mut unblocked = Vec::new();
  dec
    .feed_encoder_stream(&enc_wire, |id| unblocked.push(id))
    .unwrap();
  assert_eq!(unblocked, std::vec![StreamId::new(0)]);
  assert_eq!(dec.table().insert_count(), 5);
  assert_eq!(dec.table().dropped_count(), 4);
  // Retrying stream 0 MUST use the saved RIC=1 prefix and reject evicted entry 0!
  assert_eq!(
    dec.decode_section(StreamId::new(0), &sec, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
  );

  // Interleaved feed_decoder_stream(&[]) before consume_encoder_stream(0)
  // must NOT permanently credit unwritten inserts.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 4);
  let p = std::vec![hf("x-prov", "val")];
  let mut wire = [0u8; 128];
  let _ = enc
    .encode_pairs(Some(StreamId::new(0)), &p, &mut wire)
    .unwrap();
  let _ = enc.poll_encoder_stream().unwrap();
  enc.feed_decoder_stream(&[]).unwrap();
  enc.consume_encoder_stream(0);
  let mut inc1 = Vec::new();
  push_insert_count_increment(&mut inc1, 1).unwrap();
  assert_eq!(
    enc.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );

  // Separate encoder verifies full consume -> inc1 succeeds, and rollback_section
  // releases unstarted tracked sections cleanly.
  let mut enc_ok = QpackEncoder::new(4096);
  enc_ok.configure_peer(4096, 4);
  let _ = enc_ok
    .encode_pairs(Some(StreamId::new(0)), &p, &mut wire)
    .unwrap();
  let full_len = enc_ok.poll_encoder_stream().unwrap().len();
  enc_ok.consume_encoder_stream(full_len);
  enc_ok.feed_decoder_stream(&inc1).unwrap();
  assert_eq!(enc_ok.table().known_received_count(), 1);
  let mut ack0 = Vec::new();
  push_section_ack(&mut ack0, StreamId::new(0)).unwrap();
  enc_ok.feed_decoder_stream(&ack0).unwrap();

  let (_, tok) = enc_ok
    .encode_pairs_tracked(Some(StreamId::new(4)), &p, &mut wire)
    .unwrap();
  assert_ne!(tok, 0);
  enc_ok.rollback_section(StreamId::new(4), tok);
  let mut ack4 = Vec::new();
  push_section_ack(&mut ack4, StreamId::new(4)).unwrap();
  assert_eq!(
    enc_ok.feed_decoder_stream(&ack4),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );

  // Failed encode_pairs (BufferExhausted) restores DynamicTable and
  // encoder-stream buffer bit-for-bit, even across staged evictions.
  let mut enc_atom = QpackEncoder::new(96);
  enc_atom.configure_peer(96, 4);
  let seed = std::vec![hf("x-a", "1234567")]; // 3+7+32 = 42 B (<= 48)
  let _ = enc_atom
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .unwrap();
  let n_enc = enc_atom.poll_encoder_stream().unwrap().len();
  enc_atom.consume_encoder_stream(n_enc);
  let mut ack_s0 = Vec::new();
  push_section_ack(&mut ack_s0, StreamId::new(0)).unwrap();
  enc_atom.feed_decoder_stream(&ack_s0).unwrap();
  assert_eq!(enc_atom.table().insert_count(), 1);
  assert_eq!(enc_atom.table().dropped_count(), 0);
  assert_eq!(enc_atom.pending_encoder_bytes(), 0);

  // Trigger two inserts (second evicting entry 0!) plus a huge literal that
  // overflows a tiny 16-byte output buffer.
  let fail_pairs = std::vec![
    hf("x-b", "1234567"),
    hf("x-c", "1234567"),
    hf("cookie", "0123456789abcdef0123456789abcdef"),
  ];
  let mut tiny = [0u8; 16];
  assert!(matches!(
    enc_atom.encode_pairs(Some(StreamId::new(4)), &fail_pairs, &mut tiny),
    Err(EncodeError::BufferExhausted)
  ));
  assert_eq!(enc_atom.table().insert_count(), 1);
  assert_eq!(enc_atom.table().dropped_count(), 0);
  assert_eq!(enc_atom.table().len(), 1);
  assert_eq!(
    enc_atom.table().get_abs(0),
    Ok((&b"x-a"[..], &b"1234567"[..]))
  );
  assert_eq!(enc_atom.pending_encoder_bytes(), 0);
  assert!(enc_atom.poll_encoder_stream().is_none());

  // collect_headers_with_limit enforces a local byte ceiling, and none for lines.
  struct ManyHeaders(usize);
  impl crate::headers::Headers for ManyHeaders {
    fn for_each(
      &self,
      f: &mut dyn FnMut(crate::headers::HeaderField<'_>),
    ) -> Result<(), crate::Error> {
      for _ in 0..self.0 {
        f(crate::headers::HeaderField::new("x-k", b"v"));
      }
      Ok(())
    }
  }
  let many = collect_headers_with_limit(&ManyHeaders(MAX_DECODED_FIELD_LINES + 1), None);
  assert_eq!(
    many.map(|(fields, size)| (fields.len(), size)),
    Ok((
      MAX_DECODED_FIELD_LINES + 1,
      (MAX_DECODED_FIELD_LINES + 1) * 36
    ))
  );
  let big_val = String::from_utf8(std::vec![b'z'; MAX_SENT_FIELD_SECTION_BYTES]).unwrap();
  let big_slice: &[(&str, &str)] = &[("x-big", big_val.as_str())];
  assert!(matches!(
    collect_headers_with_limit(big_slice, None),
    Err(EncodeError::TooLarge)
  ));
}

#[test]
fn provisional_deferral_cancel_memo_unclamped_decoder_and_bounded_literals() {
  // Matching InsertCountIncrement(1) during an unconsumed poll_encoder_stream()
  // must defer until confirmed; consume_encoder_stream(0) disproves it, keeps
  // known_received_count at 0, and surfaces QpackDecoderStreamError.
  let mut enc = QpackEncoder::new(128);
  enc.configure_peer(128, 0);
  let pair = std::vec![hf("x-r3-1", "val")];
  let mut wire = [0u8; 128];
  let _ = enc
    .encode_pairs(Some(StreamId::new(0)), &pair, &mut wire)
    .unwrap();
  assert_eq!(enc.table().insert_count(), 1);
  let _ = enc.poll_encoder_stream().unwrap();
  let mut inc1 = Vec::new();
  push_insert_count_increment(&mut inc1, 1).unwrap();
  // Deferred (not rejected yet because poll-advances driver has not called consume(0)).
  enc.feed_decoder_stream(&inc1).unwrap();
  assert_eq!(
    enc.table().known_received_count(),
    0,
    "provisional increment must NOT advance known_received_count before confirmation"
  );
  // Zero-byte consume disproves the provisional write!
  enc.consume_encoder_stream(0);
  assert_eq!(enc.table().known_received_count(), 0);
  assert_eq!(
    enc.decoder_stream_error(),
    Some(crate::error::H3Error::QpackDecoderStreamError)
  );
  assert_eq!(
    enc.feed_decoder_stream(&[]),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );

  // Positive path: poll-advances driver confirms on next ack/poll -> applies deferred inc!
  let mut enc_ok = QpackEncoder::new(128);
  enc_ok.configure_peer(128, 0);
  let _ = enc_ok
    .encode_pairs(Some(StreamId::new(0)), &pair, &mut wire)
    .unwrap();
  let _ = enc_ok.poll_encoder_stream().unwrap();
  enc_ok.feed_decoder_stream(&inc1).unwrap();
  assert_eq!(enc_ok.table().known_received_count(), 0);
  enc_ok.ack_encoder_stream();
  assert_eq!(enc_ok.decoder_stream_error(), None);
  assert_eq!(enc_ok.table().known_received_count(), 1);

  // Standalone QpackEncoder remembers peer StreamCancellation(id) and falls
  // back to static-only encoding (RIC=0) for subsequent sections on id.
  let mut cancel4 = Vec::new();
  push_stream_cancellation(&mut cancel4, StreamId::new(4)).unwrap();
  enc_ok.feed_decoder_stream(&cancel4).unwrap();
  let n_cancelled = enc_ok
    .encode_pairs(Some(StreamId::new(4)), &pair, &mut wire)
    .unwrap();
  assert!(n_cancelled > 0);
  assert_eq!(
    wire[0], 0x00,
    "peer-cancelled stream 4 must not create new dynamic references"
  );

  // Standalone QpackDecoder::new(2 MiB, 4) honors the exact 2 MiB ceiling
  // for RIC reconstruction (RIC 65_536 -> EncRIC 65_537) without clamping to 1 MiB.
  let two_mib: usize = 2 * 1024 * 1024;
  let dec2m = QpackDecoder::new(two_mib, 4);
  assert_eq!(dec2m.table().max_capacity(), two_mib);
  let enc_ric = encode_required_insert_count(65_536, two_mib as u64).unwrap();
  assert_eq!(enc_ric, 65_537);
  let dec_ric =
    decode_required_insert_count(enc_ric, dec2m.table().max_capacity() as u64, 65_538).unwrap();
  assert_eq!(dec_ric, 65_536);

  // Oversized raw and Huffman literals trigger LocalLimit without losing
  // wire-over-local error precedence (trailing invalid Huffman EOS still reports
  // Protocol(HuffmanEos)!).
  let table = DynamicTable::new(0);
  let mut out = Vec::new();
  // Literal with static name ref 1 (:path), raw value of 70_000 bytes (> 64 KiB).
  let mut oversized_raw = std::vec![0x00u8, 0x00, 0x51];
  let mut len_buf = [0u8; 10];
  let ln = super::int::encode_int(&mut len_buf, 0, 70_000, 7, 0x00).unwrap();
  oversized_raw.extend_from_slice(&len_buf[..ln]);
  oversized_raw.extend(core::iter::repeat_n(b'a', 70_000));
  assert_eq!(
    decode_field_section_dynamic(&oversized_raw, &table, &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );
  // Append a second line with Huffman EOS (0xff 0xff 0xff 0xff -> 32 one-bits = EOS):
  // wire Huffman error MUST win even after local_err is already set!
  oversized_raw.extend_from_slice(&[0x51, 0x84, 0xff, 0xff, 0xff, 0xff]);
  assert_eq!(
    decode_field_section_dynamic(&oversized_raw, &table, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::HuffmanEos))
  );

  // Oversized Huffman literal (45_000 bytes of 0x00 -> 0x00 encodes '0' in 5 bits,
  // expanding to ~72_000 bytes > 64 KiB) with valid trailing padding (0x07? No, 45_000
  // bytes = 360_000 bits, 360_000 / 5 = 72_000 exact '0' symbols with 0 padding bits!).
  let mut oversized_huff = std::vec![0x00u8, 0x00, 0x51];
  let hn = super::int::encode_int(&mut len_buf, 0, 45_000, 7, 0x80).unwrap();
  oversized_huff.extend_from_slice(&len_buf[..hn]);
  oversized_huff.extend(core::iter::repeat_n(0x00u8, 45_000));
  assert_eq!(
    decode_field_section_dynamic(&oversized_huff, &table, &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );
  // Corrupt the last 5 bytes on an exact 5-bit symbol boundary (44_995 * 8 = 71_992 * 5)
  // to trigger HuffmanEos inside the oversized Huffman literal!
  let mut bad_huff = oversized_huff;
  let last_idx = bad_huff.len() - 5;
  bad_huff[last_idx..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff]);
  assert_eq!(
    decode_field_section_dynamic(&bad_huff, &table, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::HuffmanEos))
  );
}

#[test]
fn insert_follows_table_capacity_and_queued_increments_merge() {
  // A 16,385-byte string fits a 65,536-byte decoder table; > 65,536 fails.
  let mut dec = QpackDecoder::new(65_536, 0);
  let big_val = std::vec![b'k'; 16_385];
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 65_536).unwrap();
  push_insert_literal(&mut enc_wire, b"x-cookie", &big_val).unwrap();
  dec.feed_encoder_stream(&enc_wire, |_| {}).unwrap();
  assert_eq!(dec.table().insert_count(), 1);
  assert_eq!(
    dec.table().get_abs(0).unwrap(),
    (b"x-cookie".as_slice(), big_val.as_slice())
  );

  // 300 deferred InsertCountIncrement(1) instructions while an encoder
  // stream poll is in flight merge cleanly without hitting ExcessiveLoad.
  // Encode 30 sections of 10 unique fields each (= 300 inserts, staying under
  // MAX_UNACKED_SECTIONS_PER_STREAM = 64 and MAX_TOTAL_UNACKED_SECTIONS = 256).
  let mut enc = QpackEncoder::new(65_536);
  enc.configure_peer(65_536, 4);
  let mut wire = [0u8; 512];
  for s in 0..30u32 {
    let mut pairs = Vec::with_capacity(10);
    for j in 0..10u32 {
      let idx = s * 10 + j;
      pairs.push(hf(&std::format!("x-inc-{idx}"), "v"));
    }
    let _ = enc
      .encode_pairs(Some(StreamId::new(0)), &pairs, &mut wire)
      .unwrap();
  }
  let inserts = enc.table().insert_count();
  assert!(inserts >= 260, "expected >= 260 inserts, got {inserts}");
  let polled_len = enc.poll_encoder_stream().unwrap().len();
  // Send `inserts` individual InsertCountIncrement(1) instructions while in flight.
  let mut dec_wire = Vec::new();
  for _ in 0..inserts {
    push_insert_count_increment(&mut dec_wire, 1).unwrap();
  }
  enc.feed_decoder_stream(&dec_wire).unwrap();
  enc.consume_encoder_stream(polled_len);
  assert_eq!(enc.decoder_stream_error(), None);
  assert_eq!(enc.table().known_received_count(), inserts);
}

#[test]
fn dynamic_engine_never_indexed_poisoning_redaction_and_duplication() {
  // Maximum dynamic table capacity is 64 KiB.
  assert_eq!(MAX_DYNAMIC_TABLE_CAPACITY, 65_536);

  // N=1 never-indexed fields and the 4 sensitive headers write N=1 and are
  // never inserted into the dynamic table; decoder preserves never_index == true.
  let mut enc = QpackEncoder::new(4096);
  let mut dec = QpackDecoder::new(4096, 4);
  enc.configure_peer(4096, 4);
  let fields = std::vec![
    hf(":method", "GET"),
    hfn("x-api-key", "super-secret"),
    hf("authorization", "Bearer xyz"),
    hf("cookie", "sid=secret"),
    hf("x-normal", "indexable"),
  ];
  let mut wire = [0u8; 512];
  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &fields, &mut wire)
    .unwrap();
  // Only `x-normal` should be inserted (1 entry, none of the sensitive / N=1 fields).
  assert_eq!(enc.table().insert_count(), 1);
  assert_eq!(
    enc.table().get_abs(0),
    Ok((b"x-normal".as_slice(), b"indexable".as_slice()))
  );
  let enc_bytes = enc.poll_encoder_stream().unwrap().to_vec();
  enc.ack_encoder_stream();
  dec.feed_encoder_stream(&enc_bytes, |_| {}).unwrap();
  let mut out = Vec::new();
  dec
    .decode_section(StreamId::new(0), &wire[..n], &mut out)
    .unwrap();
  assert_eq!(out.len(), 5);
  assert!(!out[0].never_index);
  assert!(out[1].never_index && out[1].name == "x-api-key");
  assert!(out[2].never_index && out[2].name == "authorization");
  assert!(out[3].never_index && out[3].name == "cookie");
  assert!(!out[4].never_index && out[4].name == "x-normal");

  // All four stream/dynamic types poison on their first error.
  let mut d3 = QpackDecoder::new(4096, 0);
  let mut seed_enc = Vec::new();
  push_set_capacity(&mut seed_enc, 4096).unwrap();
  push_insert_literal(&mut seed_enc, b"x-user", b"alice").unwrap();
  d3.feed_encoder_stream(&seed_enc, |_| {}).unwrap();
  // Feed start of an oversized 5,000-byte string (> 4,096 capacity) -> error & poison.
  let mut bad_start = Vec::new();
  push_insert_literal(&mut bad_start, b"x-big", &[b'a'; 5000]).unwrap();
  assert_eq!(
    d3.feed_encoder_stream(&bad_start[..10], |_| {}),
    Err(crate::error::H3Error::QpackEncoderStreamError)
  );
  // Subsequent valid insert bytes MUST stay poisoned (never insert `admin`).
  let mut poison_follow = Vec::new();
  push_insert_literal(&mut poison_follow, b"x-user", b"admin").unwrap();
  assert_eq!(
    d3.feed_encoder_stream(&poison_follow, |_| {}),
    Err(crate::error::H3Error::QpackEncoderStreamError)
  );
  assert_eq!(d3.table().insert_count(), 1);
  assert!(
    d3.decode_section(StreamId::new(0), &[0x00, 0x00, 0xd1], &mut out)
      .is_err()
  );

  // DecoderStreamDecoder poisons after InsertCountIncrement(0).
  let mut dsd = DecoderStreamDecoder::new();
  assert!(dsd.feed(&[0x00], |_| Ok::<(), ()>(())).is_err());
  assert!(dsd.feed(&[0x80], |_| Ok::<(), ()>(())).is_err());

  // InsertNameRef, InsertLiteral, EncoderInstruction redact field bytes in Debug.
  let nr = InsertNameRef::new(true, 1, b"SECRET-VAL-1".to_vec());
  let lit = InsertLiteral::new(b"x-sec-name".to_vec(), b"SECRET-VAL-2".to_vec());
  let instr = EncoderInstruction::InsertWithLiteralName(lit.clone());
  for rendered in [
    std::format!("{nr:?}"),
    std::format!("{lit:?}"),
    std::format!("{instr:?}"),
  ] {
    assert!(!rendered.contains("SECRET-VAL") && !rendered.contains("x-sec-name"));
  }

  // 10 identical requests with blocked_streams = 0 before
  // any ack insert ONCE only (no repeated duplicate insertions).
  let mut enc_m = QpackEncoder::new(4096);
  enc_m.configure_peer(4096, 0);
  let req_m = std::vec![hf("x-tenant", "acme-corp-value")];
  for i in 0..10u64 {
    let n = enc_m
      .encode_pairs(Some(StreamId::new(i * 4)), &req_m, &mut wire)
      .unwrap();
    assert_eq!(wire[0], 0x00, "blocked_streams=0 must not risk blocking");
    assert!(n > 0);
  }
  assert_eq!(
    enc_m.table().insert_count(),
    1,
    "F-M: unacknowledged entry must not be re-inserted on repeated requests"
  );

  // One busy header on a 1,024-byte table with 80 distinct
  // new headers duplicates the busy header when it enters the oldest quarter so
  // the table never freezes.
  let mut enc_n = QpackEncoder::new(1024);
  let mut dec_n = QpackDecoder::new(1024, 4);
  enc_n.configure_peer(1024, 4);
  for i in 0..80u64 {
    let sid = StreamId::new(i * 4);
    let pairs = std::vec![
      hf("x-hot", "always-present-header-value"),
      hf("x-uniq", &std::format!("unique-payload-number-{i:04}")),
    ];
    let n = enc_n.encode_pairs(Some(sid), &pairs, &mut wire).unwrap();
    if let Some(eb) = enc_n.poll_encoder_stream() {
      let eb = eb.to_vec();
      enc_n.ack_encoder_stream();
      dec_n.feed_encoder_stream(&eb, |_| {}).unwrap();
    }
    dec_n.decode_section(sid, &wire[..n], &mut out).unwrap();
    assert_eq!(out, pairs);
    if let Some(db) = dec_n.poll_decoder_stream() {
      let db = db.to_vec();
      dec_n.ack_decoder_stream();
      enc_n.feed_decoder_stream(&db).unwrap();
    }
  }
  assert!(
    enc_n.table().dropped_count() >= 50,
    "F-N: hot entry must duplicate and drain so new headers keep evicting (dropped={})",
    enc_n.table().dropped_count()
  );
}

#[test]
fn insert_with_name_ref_shares_name_buffer_and_survives_self_eviction() {
  // Two live entries share the same name buffer (zero name-byte copy).
  let mut dec = QpackDecoder::new(4096, 4);
  let long_name = std::vec![b'x'; 2000];
  let mut wire = Vec::new();
  push_set_capacity(&mut wire, 4096).unwrap();
  push_insert_literal(&mut wire, &long_name, b"v0").unwrap();
  push_insert_name_ref(&mut wire, false, 0, b"v1").unwrap();
  dec.feed_encoder_stream(&wire, |_| {}).unwrap();
  let (n0, v0) = dec.table().get_abs(0).unwrap();
  let (n1, v1) = dec.table().get_abs(1).unwrap();
  assert_eq!((v0, v1), (&b"v0"[..], &b"v1"[..]));
  assert_eq!(n0.len(), 2000);
  assert_eq!(n0.as_ptr(), n1.as_ptr());

  // Self-eviction: a table fitting only one entry clones the name handle before
  // evicting entry 0, so repeated 2-byte inserts stay valid.
  let mut dec1 = QpackDecoder::new(2048, 4);
  let mut wire1 = Vec::new();
  push_set_capacity(&mut wire1, 2048).unwrap();
  push_insert_literal(&mut wire1, &long_name, b"").unwrap();
  for _ in 0..8 {
    push_insert_name_ref(&mut wire1, false, 0, b"").unwrap();
  }
  dec1.feed_encoder_stream(&wire1, |_| {}).unwrap();
  assert_eq!(dec1.table().insert_count(), 9);
  assert_eq!(dec1.table().dropped_count(), 8);
  assert_eq!(dec1.table().get_abs(8).unwrap(), (&long_name[..], &b""[..]));
}

#[test]
fn dynamic_table_compaction_matches_model_and_bounds_buffer_after_shrink() {
  struct Model {
    entries: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    cap: usize,
    max_cap: usize,
  }

  impl Model {
    fn new(max_cap: usize) -> Self {
      Self {
        entries: std::collections::VecDeque::new(),
        size: 0,
        cap: 0,
        max_cap,
      }
    }

    fn evict(&mut self, target: usize) {
      while self.size > target {
        let Some((n, v)) = self.entries.pop_front() else {
          self.size = 0;
          break;
        };
        self.size = self.size.saturating_sub(n.len() + v.len() + 32);
      }
    }

    fn set_capacity(&mut self, new_cap: usize) -> bool {
      if new_cap > self.max_cap {
        return false;
      }
      self.evict(new_cap);
      self.cap = new_cap;
      true
    }

    fn insert(&mut self, name: Vec<u8>, val: Vec<u8>) -> bool {
      let need = name.len() + val.len() + 32;
      if need > self.cap {
        return false;
      }
      self.evict(self.cap - need);
      self.size += need;
      self.entries.push_back((name, val));
      true
    }

    fn insert_name_ref(&mut self, rel: usize, val: Vec<u8>) -> bool {
      let Some(idx) = self.entries.len().checked_sub(1 + rel) else {
        return false;
      };
      let name = self.entries[idx].0.clone();
      self.insert(name, val)
    }

    fn duplicate(&mut self, rel: usize) -> bool {
      let Some(idx) = self.entries.len().checked_sub(1 + rel) else {
        return false;
      };
      let (name, val) = self.entries[idx].clone();
      self.insert(name, val)
    }

    fn snapshot(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
      self.entries.iter().cloned().collect()
    }
  }

  let mut rng = 0x9e37_79b9_7f4a_7c15u64;
  let mut next_u64 = || {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    rng
  };

  let mut shrink_count = 0usize;
  let cases: &[(usize, usize)] = if cfg!(miri) {
    &[(512, 160), (2048, 220)]
  } else {
    &[(256, 600), (1024, 900), (4096, 1200)]
  };
  for &(max_cap, steps) in cases {
    let mut table = DynamicTable::new(max_cap);
    let mut model = Model::new(max_cap);
    table.set_capacity(max_cap).unwrap();
    assert!(model.set_capacity(max_cap));

    for step in 0..steps {
      let prev_len = table.buf_len();
      let prev_moved = table.compacted_bytes_moved();
      let mut appended_after_compact = 0usize;
      let op = next_u64() % 100;
      if op < 38 {
        let cap = table.capacity();
        let max_payload = cap.saturating_sub(32).min(512);
        let nlen = if max_payload == 0 {
          0
        } else {
          ((next_u64() as usize) % (max_payload.min(64) + 1))
            .max(1)
            .min(max_payload)
        };
        let vlen = if max_payload <= nlen {
          0
        } else {
          (next_u64() as usize) % (max_payload - nlen + 1)
        };
        let name: Vec<u8> = (0..nlen)
          .map(|i| b'a' + ((next_u64().wrapping_add(i as u64) % 26) as u8))
          .collect();
        let val: Vec<u8> = (0..vlen)
          .map(|i| b'0' + ((next_u64().wrapping_add(i as u64) % 64) as u8))
          .collect();
        let m_ok = model.insert(name.clone(), val.clone());
        let t_ok = table.insert(&name, &val).is_ok();
        assert_eq!(t_ok, m_ok, "step {step} insert mismatch");
        if t_ok {
          appended_after_compact = name.len() + val.len();
        }
      } else if op < 68 {
        let len = table.len();
        if len > 0 {
          let rel = (next_u64() as usize) % len;
          let max_v = table.capacity().saturating_sub(33).min(256);
          let vlen = if max_v == 0 {
            0
          } else {
            (next_u64() as usize) % (max_v + 1)
          };
          let val: Vec<u8> = (0..vlen)
            .map(|i| b'A' + ((next_u64().wrapping_add(i as u64) % 26) as u8))
            .collect();
          let m_ok = model.insert_name_ref(rel, val.clone());
          let t_ok = table.insert_with_name_ref(rel as u64, &val).is_ok();
          assert_eq!(t_ok, m_ok, "step {step} name_ref mismatch");
        }
      } else if op < 92 {
        let len = table.len();
        if len > 0 {
          let rel = (next_u64() as usize) % len;
          let m_ok = model.duplicate(rel);
          let t_ok = table.duplicate(rel as u64).is_ok();
          assert_eq!(t_ok, m_ok, "step {step} duplicate mismatch");
        }
      } else {
        let new_cap = match next_u64() % 5 {
          0 => 0,
          1 => max_cap,
          2 => max_cap / 2,
          3 => max_cap / 4,
          _ => ((next_u64() as usize) % (max_cap + 1)).max(32).min(max_cap),
        };
        assert_eq!(
          table.set_capacity(new_cap).is_ok(),
          model.set_capacity(new_cap)
        );
      }

      let cur_len = table.buf_len();
      if table.compacted_bytes_moved() > prev_moved {
        assert!(
          table.last_compacted_len() <= table.compact_threshold_bytes() / 2,
          "step {step} (max_cap={max_cap}): compact left {} > half threshold {}",
          table.last_compacted_len(),
          table.compact_threshold_bytes() / 2
        );
      }
      if cur_len < prev_len {
        shrink_count += 1;
        let post_compact = cur_len.saturating_sub(appended_after_compact);
        assert!(
          post_compact <= table.compact_threshold_bytes() / 2,
          "step {step} (max_cap={max_cap}): compacted buf_len {post_compact} exceeded half threshold {}",
          table.compact_threshold_bytes() / 2
        );
      }
      assert_eq!(table.size(), model.size, "step {step} size mismatch");
      assert_eq!(
        table.entries_snapshot(),
        model.snapshot(),
        "step {step} entries mismatch"
      );
      assert!(
        table.buf_len()
          <= table
            .compact_threshold_bytes()
            .saturating_add(table.capacity()),
        "step {step}: buf_len {} exceeded threshold + cap",
        table.buf_len()
      );
    }
  }
  assert!(shrink_count > 0, "random test must exercise compaction");
}

#[test]
fn dynamic_table_compaction_bounds_moved_bytes_under_duplicate_prefix_attack() {
  // Sequence adapted from the pinned-prefix duplicate workload: keeps `k` 1-byte names near
  // offset 0 via duplicates, fills the arena past `compact_threshold()`, then issues 1-byte
  // `Duplicate(0)` instructions that each evict a single 1-byte name at the front.
  let caps: &[usize] = if cfg!(miri) { &[4096] } else { &[4096, 16_384] };
  let cycles = if cfg!(miri) { 1 } else { 3 };
  let filler_name = [b'f'; 28];

  for &cap in caps {
    let mut table = DynamicTable::new(cap);
    table.set_capacity(cap).unwrap();
    let k = (cap / 33) * 3 / 5;
    let f = (cap - 33 * k) / 60;
    assert!(k >= 10 && f >= 2);
    let mut wire = 0u64;

    for c in 0..cycles {
      if c > 0 {
        table.set_capacity(0).unwrap();
        table.set_capacity(cap).unwrap();
        wire += 4;
      }
      for i in 0..k {
        let name = [b'a' + (i % 26) as u8];
        table.insert(&name, b"").unwrap();
        wire += 3;
      }
      while table.get_abs(table.dropped_count()).unwrap().0.len() != 1 || table.size() + 60 <= cap {
        table.insert(&filler_name, b"").unwrap();
        wire += 2;
      }
      while table.buf_len() + 28 * f <= table.compact_threshold_bytes() {
        for _ in 0..k {
          let rel = (table.len() - 1) as u64;
          table.duplicate(rel).unwrap();
          wire += 2;
        }
        for _ in 0..f {
          table.insert(&filler_name, b"").unwrap();
          wire += 2;
        }
      }
      for _ in 0..k {
        let rel = (table.len() - 1) as u64;
        table.duplicate(rel).unwrap();
        wire += 2;
      }
      while table.buf_len() + 28 <= table.compact_threshold_bytes()
        && table.get_abs(table.dropped_count()).unwrap().0.len() != 1
      {
        table.insert(&filler_name, b"").unwrap();
        wire += 2;
      }
      let mut old_bytes = 0usize;
      for abs in table.dropped_count()..table.insert_count() {
        let (n, v) = table.get_abs(abs).unwrap();
        if n.len() == 1 && v.is_empty() {
          break;
        }
        old_bytes += n.len() + v.len() + 32;
      }
      let y = (old_bytes + cap).saturating_sub(table.size() + 32);
      if y > 0 && y + 32 <= cap {
        let big_val = std::vec![b'v'; y];
        table.insert(b"", &big_val).unwrap();
        wire += 3 + (y * 5).div_ceil(8) as u64;
      }
      let low = (table.dropped_count()..table.insert_count())
        .filter(|&abs| {
          let (n, v) = table.get_abs(abs).unwrap();
          n.len() == 1 && v.is_empty()
        })
        .count();
      if low >= 2 {
        let rel = (table.len() - low) as u64;
        table.duplicate(rel).unwrap();
        wire += 2;
        let moved_before = table.compacted_bytes_moved();
        for _ in 0..(low - 2) {
          table.duplicate(0).unwrap();
          wire += 1;
        }
        let dup_moved = table.compacted_bytes_moved() - moved_before;
        assert!(
          dup_moved <= (cap as u64) * 2,
          "cap={cap}: 1-byte duplicate burst moved {dup_moved} bytes (unbounded shift regression)"
        );
      }
    }

    let total_moved = table.compacted_bytes_moved();
    assert!(
      total_moved <= wire * 4,
      "cap={cap}: moved {total_moved} bytes for {wire} wire bytes (> 4x)"
    );
    assert!(
      table.buf_len() <= table.compact_threshold_bytes(),
      "cap={cap}: final buf_len {} > threshold {}",
      table.buf_len(),
      table.compact_threshold_bytes()
    );
  }
}

#[test]
fn dynamic_table_compaction_bounds_arena_growth_under_name_ref_cascade() {
  // Sequence where dynamic name references repeatedly pin low 1-byte names while appending
  // growing values across table turnovers; dense repacking must keep `buf.len()` bounded
  // and shrink excess capacity on every compaction path.
  let caps: &[usize] = if cfg!(miri) { &[4096] } else { &[4096, 16_384] };
  let filler_28 = [b'f'; 28];

  for &cap in caps {
    let mut n = 1usize;
    while cap / (2 * n) >= 256 {
      n *= 2;
    }
    let chunk_size = cap / n;
    let mut table = DynamicTable::new(cap);
    table.set_capacity(cap).unwrap();
    let threshold = table.compact_threshold_bytes();

    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| (i.trailing_ones(), i));

    // Insert 2*n distinct 1-byte names using unique tag bytes (`v` slots then `s` slots).
    let mut v_tags = Vec::with_capacity(n);
    let mut s_tags = Vec::with_capacity(n);
    for i in 0..n {
      let tag = (i as u8).wrapping_mul(2);
      table.insert(&[tag], b"").unwrap();
      v_tags.push(tag);
    }
    for &i in &order {
      let tag = (i as u8).wrapping_mul(2).wrapping_add(1);
      table.insert(&[tag], b"").unwrap();
      s_tags.push((i, tag));
    }
    let all_tags: Vec<u8> = v_tags
      .iter()
      .copied()
      .chain(s_tags.iter().map(|&(_, t)| t))
      .collect();

    let find_rel = |table: &DynamicTable, tag: u8| -> u64 {
      let top = table.insert_count();
      for rel in 0..table.len() {
        let abs = top - 1 - rel as u64;
        let (name, val) = table.get_abs(abs).unwrap();
        if name == [tag] && val.is_empty() {
          return rel as u64;
        }
      }
      panic!("pinned tag {tag} missing from dynamic table");
    };

    let chunks_bytes = if chunk_size > 98 {
      n * (chunk_size - 98)
    } else {
      0
    };
    while table.buf_len() + chunks_bytes + 28 * 40 < threshold {
      let room = cap.saturating_sub(33 * all_tags.len());
      let batch = (room / 60).saturating_sub(2).max(1);
      for _ in 0..batch {
        if table.buf_len() + chunks_bytes + 28 * 40 >= threshold {
          break;
        }
        table.insert(&filler_28, b"").unwrap();
      }
      for &tag in &all_tags {
        let rel = find_rel(&table, tag);
        table.duplicate(rel).unwrap();
      }
    }

    let s_tag_for = |i: usize| (i as u8).wrapping_mul(2).wrapping_add(1);
    for (i, &v_tag) in v_tags.iter().enumerate() {
      let vr = find_rel(&table, v_tag);
      table.duplicate(vr).unwrap();
      let sr = find_rel(&table, s_tag_for(i));
      table.duplicate(sr).unwrap();
    }
    for (i, &v_tag) in v_tags.iter().enumerate() {
      let vr = find_rel(&table, v_tag);
      table.duplicate(vr).unwrap();
      let sr = find_rel(&table, s_tag_for(i));
      table.duplicate(sr).unwrap();
      if chunk_size > 98 {
        let pad = std::vec![b'p'; chunk_size - 98];
        table.insert(&pad, b"").unwrap();
      }
    }

    let mut p = n;
    let mut k = chunk_size;
    let mut peak_buf = table.buf_len();
    loop {
      for _ in 0..p {
        // Second-oldest entry holds the chunk's `s` slice (oldest is `v` or prior turnover pair).
        let rel = (table.len() - 2) as u64;
        let val = std::vec![b'g'; k - 33];
        table.insert_with_name_ref(rel, &val).unwrap();
        peak_buf = peak_buf.max(table.buf_len());
      }
      if p == 1 {
        break;
      }
      p /= 2;
      k *= 2;
    }

    let max_allowed_buf = threshold + cap;
    assert!(
      peak_buf <= max_allowed_buf,
      "cap={cap}: peak buf {peak_buf} exceeded threshold + cap ({max_allowed_buf})"
    );
    assert!(
      table.buf_len() <= threshold,
      "cap={cap}: final buf_len {} exceeded threshold {threshold}",
      table.buf_len()
    );
    assert!(
      table.buf_capacity() <= max_allowed_buf.saturating_mul(2),
      "cap={cap}: final buf_capacity {} remained unbounded",
      table.buf_capacity()
    );
  }
}

#[test]
fn set_capacity_shrinks_arena_when_evicting_all_entries_to_nonzero_capacity() {
  let max_cap = if cfg!(miri) { 4_096 } else { 65_536 };
  let val_len = if cfg!(miri) { 500 } else { 3_000 };
  let mut table = DynamicTable::new(max_cap);
  table.set_capacity(max_cap).unwrap();
  let val = std::vec![b'a'; val_len];
  let count = (max_cap / (val_len + 38)) * 2 + 2;
  for _ in 0..count {
    table.insert(b"x-fill", &val).unwrap();
  }
  let cap_before = table.buf_capacity();
  assert!(cap_before >= max_cap, "expected arena growth before shrink");

  table.set_capacity(64).unwrap();
  assert_eq!(table.len(), 0);
  assert_eq!(table.buf_len(), 0);
  let most = table.compact_threshold_bytes().saturating_add(64);
  assert!(
    table.buf_capacity() <= most.saturating_mul(2),
    "emptied arena kept excess capacity {} (bound ~{most}, before {cap_before})",
    table.buf_capacity()
  );
  assert!(table.buf_capacity() < cap_before);

  table.set_capacity(0).unwrap();
  assert_eq!(table.buf_capacity(), 0);
}

#[test]
fn encoder_compacts_table_at_section_commit() {
  let cap = 4_096;
  let mut enc = QpackEncoder::new(cap);
  let mut dec = QpackDecoder::new(cap, 16);
  enc.configure_peer(cap as u64, 16);

  let mut wire = std::vec![0u8; 16_384];
  let mut stream_id = 0u64;
  let mut round = 0usize;

  // Fill the encoder arena close to `compact_threshold` (8,192 B) with acknowledged entries.
  while enc.table().buf_len() < 7_200 {
    let val = std::format!("{round:0>280}");
    let pairs = std::vec![hf(&std::format!("x-w{round:02}"), &val)];
    let n = enc
      .encode_pairs(Some(StreamId::new(stream_id)), &pairs, &mut wire)
      .unwrap();
    if let Some(eb) = enc.poll_encoder_stream() {
      let eb = eb.to_vec();
      enc.ack_encoder_stream();
      dec.feed_encoder_stream(&eb, |_| {}).unwrap();
    }
    let mut decoded = Vec::new();
    dec
      .decode_section(StreamId::new(stream_id), &wire[..n], &mut decoded)
      .unwrap();
    assert_eq!(decoded, pairs);
    if let Some(db) = dec.poll_decoder_stream() {
      let db = db.to_vec();
      dec.ack_decoder_stream();
      enc.feed_decoder_stream(&db).unwrap();
    }
    stream_id += 4;
    round += 1;
  }
  assert!(enc.table().buf_len() < enc.table().compact_threshold_bytes());

  // One section inserting 12 distinct 285 B entries pushes the arena well past 2 * C (~11 KiB)
  // while the journal is active; commit must compact immediately back under the threshold.
  let burst: Vec<OwnedHeaderField> = (0..12)
    .map(|i| hf(&std::format!("x-c{i:02}"), &std::format!("{i:0>280}")))
    .collect();
  let n = enc
    .encode_pairs(Some(StreamId::new(stream_id)), &burst, &mut wire)
    .unwrap();
  assert!(
    enc.table().buf_len() <= enc.table().compact_threshold_bytes(),
    "encoder table rested at {} bytes > threshold {} after commit",
    enc.table().buf_len(),
    enc.table().compact_threshold_bytes()
  );

  // Confirm the committed section decodes identically.
  if let Some(eb) = enc.poll_encoder_stream() {
    let eb = eb.to_vec();
    enc.ack_encoder_stream();
    dec.feed_encoder_stream(&eb, |_| {}).unwrap();
  }
  let mut decoded = Vec::new();
  dec
    .decode_section(StreamId::new(stream_id), &wire[..n], &mut decoded)
    .unwrap();
  assert_eq!(decoded, burst);
}

#[test]
fn encoder_allocates_hash_index_lazily_on_first_insertion() {
  let mut enc = QpackEncoder::new(4_096);
  enc.configure_peer(4_096, 4);
  assert_eq!(enc.table().capacity(), 4_096);
  assert_eq!(
    enc.table().index_buckets(),
    0,
    "configure_peer must not allocate encoder hash buckets before first insertion"
  );

  // Static-only headers leave the index unallocated.
  let static_only = std::vec![
    hf(":method", "GET"),
    hf(":scheme", "https"),
    hf(":path", "/")
  ];
  let mut wire = [0u8; 256];
  let _ = enc
    .encode_pairs(Some(StreamId::new(0)), &static_only, &mut wire)
    .unwrap();
  assert_eq!(enc.table().insert_count(), 0);
  assert_eq!(enc.table().index_buckets(), 0);

  // First dynamic insertion allocates the index and populates lookups.
  let dynamic_req = std::vec![hf("x-lazy-index", "hello")];
  let _ = enc
    .encode_pairs(Some(StreamId::new(4)), &dynamic_req, &mut wire)
    .unwrap();
  assert!(enc.table().insert_count() >= 1);
  assert!(enc.table().index_buckets() >= 256);
  assert!(
    enc
      .table()
      .find_name_value(b"x-lazy-index", b"hello", u64::MAX)
      .is_some()
  );

  // Growing capacity after an earlier insertion resizes before staged eviction so rollback stays exact.
  let mut tbl = DynamicTable::new_encoder(4_096);
  tbl.set_capacity(256).unwrap();
  assert_eq!(tbl.index_buckets(), 0);
  let a0 = tbl.insert(b"x-k", b"v0").unwrap();
  tbl.note_acknowledged_ric(1);
  let buckets_small = tbl.index_buckets();
  assert!(buckets_small >= 16);

  tbl.set_capacity(4_096).unwrap();
  assert_eq!(tbl.index_buckets(), buckets_small);
  let mut journal = super::dynamic_table::InsertJournal::new();
  let big = std::vec![b'b'; 4_050];
  let _ = tbl.insert_staged(b"x-big", &big, &mut journal).unwrap();
  assert!(tbl.index_buckets() >= 256);
  tbl.rollback_staged(journal);
  assert_eq!(tbl.find_name_value(b"x-k", b"v0", u64::MAX), Some(a0));
  assert_eq!(tbl.find_name(b"x-k", u64::MAX), Some(a0));
  assert_eq!(tbl.find_name(b"x-big", u64::MAX), None);
}

#[test]
fn set_capacity_refuses_evicting_pinned_or_unacked_entries() {
  let mut table = DynamicTable::new_encoder(256);
  table.set_capacity(200).unwrap();
  let abs0 = table.insert(b"x-key", b"val-0").unwrap();
  assert_eq!(abs0, 0);
  assert_eq!(table.known_received_count(), 0);

  // Entry 0 is not yet acknowledged (known_received_count == 0): shrinking past it is refused.
  assert_eq!(table.set_capacity(0), Err(QpackError::EvictionBlocked));
  assert_eq!(table.capacity(), 200);
  assert_eq!(table.get_abs(0), Ok((&b"x-key"[..], &b"val-0"[..])));

  // Acknowledge entry 0, then pin it with an active reference: shrinking is still refused.
  table.increment_known_received_up_to(1, 1).unwrap();
  table.add_ref(0).unwrap();
  assert_eq!(table.set_capacity(0), Err(QpackError::EvictionBlocked));
  assert_eq!(table.capacity(), 200);
  assert_eq!(table.get_abs(0), Ok((&b"x-key"[..], &b"val-0"[..])));

  // Once unpinned and acknowledged, shrinking to 0 evicts entry 0 cleanly.
  table.release_ref(0);
  table.set_capacity(0).unwrap();
  assert_eq!(table.capacity(), 0);
  assert_eq!(table.len(), 0);
}

#[test]
fn stream_codecs_accept_62_bit_integers_and_reject_u64_overflow() {
  const MAX_62: u64 = (1u64 << 62) - 1;

  // Decoder stream accepts 62-bit integers on all three instruction kinds, whole and byte-by-byte.
  let mut dec_wire = Vec::new();
  push_section_ack(&mut dec_wire, StreamId::new(MAX_62)).unwrap();
  push_stream_cancellation(&mut dec_wire, StreamId::new(MAX_62)).unwrap();
  push_insert_count_increment(&mut dec_wire, MAX_62).unwrap();
  for chunk_size in [dec_wire.len(), 1] {
    let mut dec = DecoderStreamDecoder::new();
    let mut got = Vec::new();
    for chunk in dec_wire.chunks(chunk_size) {
      dec
        .feed(chunk, |instr| {
          got.push(instr);
          Ok::<(), ()>(())
        })
        .unwrap();
    }
    assert_eq!(
      got,
      std::vec![
        DecoderInstruction::SectionAck(StreamId::new(MAX_62)),
        DecoderInstruction::StreamCancellation(StreamId::new(MAX_62)),
        DecoderInstruction::InsertCountIncrement(MAX_62),
      ]
    );
  }

  // Encoder stream accepts a 62-bit integer on Duplicate, whole and byte-by-byte.
  let mut enc_wire = Vec::new();
  push_duplicate(&mut enc_wire, MAX_62).unwrap();
  for chunk_size in [enc_wire.len(), 1] {
    let mut enc = EncoderStreamDecoder::new();
    let mut got = Vec::new();
    for chunk in enc_wire.chunks(chunk_size) {
      enc
        .feed(chunk, |instr| {
          got.push(instr);
          Ok::<(), ()>(())
        })
        .unwrap();
    }
    assert_eq!(got, std::vec![EncoderInstruction::Duplicate(MAX_62)]);
  }

  // Both stream codecs reject integers overflowing u64::MAX with BadInteger.
  let overflow_cont = [0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
  let mut bad_enc = std::vec![0x3f];
  bad_enc.extend_from_slice(&overflow_cont);
  let mut enc = EncoderStreamDecoder::new();
  assert_eq!(
    enc.feed(&bad_enc, |_| Ok::<(), ()>(())),
    Err(super::stream_codec::StreamDecodeError::Codec(
      QpackError::BadInteger
    ))
  );

  let mut bad_dec = std::vec![0x3f];
  bad_dec.extend_from_slice(&overflow_cont);
  let mut dec = DecoderStreamDecoder::new();
  assert_eq!(
    dec.feed(&bad_dec, |_| Ok::<(), ()>(())),
    Err(super::stream_codec::StreamDecodeError::Codec(
      QpackError::BadInteger
    ))
  );
}
mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn ric_roundtrip_across_wrap_around(
      max_cap in 32u64..=4096u64,
      total_ic in 0u64..=10_000u64,
      ahead_frac in 0u64..=100u64,
    ) {
      let max_entries = max_cap >> 5;
      // Pick any valid RIC in `1..=(total_ic + max_entries)` and within the
      // encoder's legal `FullRange` window `[total_ic.saturating_sub(max_entries - 1)..=total_ic + max_entries]`.
      let lo = total_ic.saturating_sub(max_entries.saturating_sub(1)).max(1);
      let hi = total_ic.saturating_add(max_entries);
      let span = hi.saturating_sub(lo);
      let ric = lo.saturating_add((span.saturating_mul(ahead_frac)) / 100);
      let enc = encode_required_insert_count(ric, max_cap).unwrap();
      let dec = decode_required_insert_count(enc, max_cap, total_ic).unwrap();
      prop_assert_eq!(dec, ric);
    }

    #[test]
    fn dynamic_decoder_never_panics_on_arbitrary_streams(
      enc_bytes in proptest::collection::vec(any::<u8>(), 0..=128),
      dec_bytes in proptest::collection::vec(any::<u8>(), 0..=64),
      sec_bytes in proptest::collection::vec(any::<u8>(), 0..=128),
    ) {
      let mut decoder = QpackDecoder::new(512, 4);
      let _ = decoder.feed_encoder_stream(&enc_bytes, |_| {});
      let mut out = Vec::new();
      let _ = decoder.decode_section(StreamId::new(0), &sec_bytes, &mut out);

      let mut encoder = QpackEncoder::new(512);
      encoder.configure_peer(512, 4);
      let _ = encoder.feed_decoder_stream(&dec_bytes);
    }
  }
}
