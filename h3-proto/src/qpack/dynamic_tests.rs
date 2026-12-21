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
    dec.decode_section(StreamId::new(12), bad_ric, &mut out),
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
  let enc_bytes = enc.out.poll().unwrap().to_vec();
  enc.out.reclaim();
  dec.feed_encoder_stream(&enc_bytes, |_| {}).unwrap();
  assert!(dec.table().insert_count() >= 2);
  let dec_bytes = dec.out.poll().unwrap().to_vec();
  dec.out.reclaim();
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
  let ack_bytes = dec.out.poll().unwrap().to_vec();
  dec.out.reclaim();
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
  assert!(dec.out.poll().is_none());
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn ric_roundtrip_across_wrap_around(
      max_cap in 32usize..=4096usize,
      total_ic in 0u64..=10_000u64,
      ahead_frac in 0u64..=100u64,
    ) {
      let max_entries = (max_cap as u64) >> 5;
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
