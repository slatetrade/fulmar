//! RFC 9204 QPACK dynamic table unit tests, Appendix B interop vectors,
//! chunk-invariant stream codec tests, and RIC wrap-around property tests.

use std::{string::String, vec::Vec};

use super::*;
use crate::event::StreamId;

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
  assert_eq!(
    out,
    std::vec![(String::from(":path"), String::from("/index.html"))]
  );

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
      (String::from(":authority"), String::from("www.example.com")),
      (String::from("custom-key"), String::from("custom-value")),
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
    std::vec![
      (String::from("custom-key2"), String::from("custom-value2")),
      (String::from("custom-key2"), String::from("alt")),
    ]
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
    (String::from(":method"), String::from("GET")),
    (String::from(":scheme"), String::from("https")),
    (String::from(":authority"), String::from("dynamic.example")),
    (String::from(":path"), String::from("/v1/resource/alpha")),
    (String::from("x-custom-token"), String::from("stable-value")),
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
  dec.park_blocked(StreamId::new(0), 2, &[], false).unwrap();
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
  assert_eq!(
    out,
    std::vec![(String::from(":method"), String::from("GET"))]
  );
  assert!(dec.poll_decoder_stream().is_none());
}

#[test]
fn r1_unclamped_peer_ric_modulus_and_known_received_eviction() {
  // R1-1: peer advertising > 1 MiB (1_048_608 -> MaxEntries = 32_769, FullRange = 65_538)
  // must encode RIC 65_536 as 65_537 (NOT 1 as under 1 MiB clamp) and decode back to 65_536.
  let peer_cap: u64 = 1_048_608;
  let enc_ric = encode_required_insert_count(65_536, peer_cap).unwrap();
  assert_eq!(enc_ric, 65_537);
  let dec_ric = decode_required_insert_count(enc_ric, peer_cap, 65_538).unwrap();
  assert_eq!(dec_ric, 65_536);

  // Verify QpackEncoder uses peer_wire_max_cap for prefix encoding even above 1 MiB.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(peer_cap, 4);
  let pairs = std::vec![(String::from("x-large-peer"), String::from("val"))];
  let mut wire = [0u8; 128];
  let n = enc
    .encode_pairs(Some(StreamId::new(0)), &pairs, &mut wire)
    .unwrap();
  let pref = parse_dynamic_prefix(&wire[..n], peer_cap, 1).unwrap();
  assert_eq!(pref.ric(), 1);

  // R1-2: RFC 9204 §2.1.1 encoder must NOT evict unacknowledged entries (abs >= known_received_count).
  let mut enc2 = QpackEncoder::new(128);
  enc2.configure_peer(128, 0);
  // Each entry is 4 + 7 + 32 = 43 bytes (<= 128 / 2 = 64). Two fit (86 B); a third would evict entry 0!
  let p1 = std::vec![(String::from("x-k1"), String::from("1234567"))];
  let p2 = std::vec![(String::from("x-k2"), String::from("1234567"))];
  let p3 = std::vec![(String::from("x-k3"), String::from("1234567"))];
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
fn r1_decoded_budget_encoder_global_caps_and_tx_insert_count() {
  // R1-5: Indexed amplification capped at MAX_DECODED_FIELD_SECTION_BYTES & MAX_DECODED_FIELD_LINES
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

  // R1-8: InsertCountIncrement rejected before insert bytes are actually transmitted!
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 0);
  let seed = std::vec![(String::from("x-seed"), String::from("stable-val"))];
  let mut wire = [0u8; 256];
  let _ = enc
    .encode_pairs(Some(StreamId::new(0)), &seed, &mut wire)
    .unwrap();
  assert_eq!(enc.table().insert_count(), 1);
  let mut inc1 = Vec::new();
  push_insert_count_increment(&mut inc1, 1).unwrap();
  // Never polled yet -> MUST reject!
  assert_eq!(
    enc.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
  // Polled + consume(0) -> MUST reject!
  let enc_len = enc.poll_encoder_stream().unwrap().len();
  assert!(enc_len > 2);
  enc.consume_encoder_stream(0);
  assert_eq!(
    enc.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
  // Partial consume (< full insert end) -> MUST reject!
  let rem_len = enc.poll_encoder_stream().unwrap().len();
  enc.consume_encoder_stream(rem_len - 1);
  assert_eq!(
    enc.feed_decoder_stream(&inc1),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );
  // Finish last byte -> InsertCountIncrement(1) succeeds!
  let last_len = enc.poll_encoder_stream().unwrap().len();
  assert_eq!(last_len, 1);
  enc.consume_encoder_stream(last_len);
  enc.feed_decoder_stream(&inc1).unwrap();
  assert_eq!(enc.table().known_received_count(), 1);

  // R1-6: Connection-wide MAX_UNACKED_STREAMS (64) falls back cleanly to static-only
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
fn r1_ready_streams_free_blocked_budget_and_ceiling_precedes_tail_cap() {
  // R1-7: Ready-to-replay stream A must NOT consume the blocked-stream budget!
  let mut dec = QpackDecoder::new(4096, 1);
  dec.park_blocked(StreamId::new(0), 1, &[], false).unwrap();
  assert_eq!(dec.blocked_count(), 1);
  // Feed SetCapacity + 2 inserts so A (ric=1) is unblocked (ic=2) BEFORE A is replayed.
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
  dec.park_blocked(StreamId::new(4), 3, &[], false).unwrap();
  assert_eq!(dec.blocked_count(), 1);
  // Taking A clears its pending notification and leaves B blocked.
  assert!(dec.take_ready(StreamId::new(0)).is_some());
  assert_eq!(dec.blocked_count(), 1);

  // R1-12: max_blocked_streams == 0 must return QpackDecompressionFailed even when
  // the coalesced tail exceeds MAX_BLOCKED_TAIL_BYTES!
  let mut dec0 = QpackDecoder::new(4096, 0);
  let big_tail = std::vec![0u8; MAX_BLOCKED_TAIL_BYTES + 16];
  assert_eq!(
    dec0.park_blocked(StreamId::new(0), 1, &big_tail, false),
    Err(crate::error::H3Error::QpackDecompressionFailed)
  );
}

#[test]
fn r2b_standalone_prefix_retention_provisional_tx_cancel_and_atomic_encode() {
  // R2-3: Standalone QpackDecoder::decode_section retains resolved prefix per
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
  // Second distinct stream exceeds max_blocked_streams == 1.
  assert_eq!(
    dec.decode_section(StreamId::new(4), &sec, &mut out),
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

  // R2-5: Interleaved feed_decoder_stream(&[]) before consume_encoder_stream(0)
  // must NOT permanently credit unwritten inserts.
  let mut enc = QpackEncoder::new(4096);
  enc.configure_peer(4096, 4);
  let p = std::vec![(String::from("x-prov"), String::from("val"))];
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
  let full_len = enc.poll_encoder_stream().unwrap().len();
  enc.consume_encoder_stream(full_len);
  enc.feed_decoder_stream(&inc1).unwrap();
  assert_eq!(enc.table().known_received_count(), 1);

  // R2-6: Local cancel_stream preserves transmitted sections so their
  // dynamic references remain protected until peer SectionAck/StreamCancellation.
  enc.cancel_stream(StreamId::new(0));
  let mut ack0 = Vec::new();
  push_section_ack(&mut ack0, StreamId::new(0)).unwrap();
  enc.feed_decoder_stream(&ack0).unwrap();

  // Unstarted tracked section IS rolled back by cancel_stream.
  let (_, tok) = enc
    .encode_pairs_tracked(Some(StreamId::new(4)), &p, &mut wire)
    .unwrap();
  assert_ne!(tok, 0);
  enc.cancel_stream(StreamId::new(4));
  let mut ack4 = Vec::new();
  push_section_ack(&mut ack4, StreamId::new(4)).unwrap();
  assert_eq!(
    enc.feed_decoder_stream(&ack4),
    Err(crate::error::H3Error::QpackDecoderStreamError)
  );

  // R2-7: Failed encode_pairs (BufferExhausted) restores DynamicTable and
  // encoder-stream buffer bit-for-bit, even across staged evictions.
  let mut enc_atom = QpackEncoder::new(96);
  enc_atom.configure_peer(96, 4);
  let seed = std::vec![(String::from("x-a"), String::from("1234567"))]; // 3+7+32 = 42 B (<= 48)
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
    (String::from("x-b"), String::from("1234567")),
    (String::from("x-c"), String::from("1234567")),
    (
      String::from("cookie"),
      String::from("0123456789abcdef0123456789abcdef")
    ),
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

  // R2-9: collect_headers_with_limit enforces independent local byte and line ceilings.
  struct ManyHeaders(usize);
  impl crate::headers::Headers for ManyHeaders {
    fn for_each(&self, f: &mut dyn FnMut(&str, &str)) -> Result<(), crate::Error> {
      for _ in 0..self.0 {
        f("x-k", "v");
      }
      Ok(())
    }
  }
  assert!(matches!(
    collect_headers_with_limit(&ManyHeaders(MAX_DECODED_FIELD_LINES + 1), None),
    Err(EncodeError::TooLarge)
  ));
  let big_val = String::from_utf8(std::vec![b'z'; MAX_DECODED_FIELD_SECTION_BYTES]).unwrap();
  let big_slice: &[(&str, &str)] = &[("x-big", big_val.as_str())];
  assert!(matches!(
    collect_headers_with_limit(big_slice, None),
    Err(EncodeError::TooLarge)
  ));
}

#[test]
fn r3_provisional_deferral_cancel_memo_unclamped_decoder_and_bounded_literals() {
  // R3-1: Matching InsertCountIncrement(1) during an unconsumed poll_encoder_stream()
  // must defer until confirmed; consume_encoder_stream(0) disproves it, keeps
  // known_received_count at 0, and surfaces QpackDecoderStreamError.
  let mut enc = QpackEncoder::new(128);
  enc.configure_peer(128, 0);
  let pair = std::vec![(String::from("x-r3-1"), String::from("val"))];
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

  // R3-2: Standalone QpackEncoder remembers peer StreamCancellation(id) and falls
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

  // R3-5: Standalone QpackDecoder::new(2 MiB, 4) honors the exact 2 MiB ceiling
  // for RIC reconstruction (RIC 65_536 -> EncRIC 65_537) without clamping to 1 MiB.
  let two_mib: usize = 2 * 1024 * 1024;
  let dec2m = QpackDecoder::new(two_mib, 4);
  assert_eq!(dec2m.table().max_capacity(), two_mib);
  let enc_ric = encode_required_insert_count(65_536, two_mib as u64).unwrap();
  assert_eq!(enc_ric, 65_537);
  let dec_ric =
    decode_required_insert_count(enc_ric, dec2m.table().max_capacity() as u64, 65_538).unwrap();
  assert_eq!(dec_ric, 65_536);

  // R3-6: Oversized raw and Huffman literals trigger LocalLimit without losing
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
