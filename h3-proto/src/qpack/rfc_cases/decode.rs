#[cfg(any(feature = "std", feature = "alloc"))]
use std::{string::String, vec::Vec};

#[cfg(any(feature = "std", feature = "alloc"))]
use http_semantics::huffman::encode as huffman_encode;

use super::super::{
  DecodeSectionError, QpackError, SectionCache, SectionLimits, decode_and_cache,
  decode_field_section_into, int::encode_int,
};
#[cfg(any(feature = "std", feature = "alloc"))]
use super::{
  super::{
    DecoderInstruction, DecoderStreamDecoder, DynamicDecodeError, DynamicTable, QpackDecoder,
    decode_field_section, decode_field_section_dynamic, decode_required_insert_count,
    parse_dynamic_prefix, push_insert_literal, push_set_capacity,
  },
  drain_decoder_instrs, hf, push_huff_value, push_prefixed,
};
use crate::error::{H3Error, TruncatedDetail};
#[cfg(any(feature = "std", feature = "alloc"))]
use crate::{
  connection::{Connection, Frame, General, Server},
  error::Error,
  event::{Event, Provided, StreamId, StreamKind, StreamRole},
  frame::{FrameType, encode_header},
  limits::Limits,
};

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn field_section_size_rejects_non_huffman_literal_name_over_budget() {
  // RFC 9114 §4.2.2: decoded size counts 32-byte entry overhead + name.len() + value.len().
  // With limit 64B and an empty value, max raw literal name is exactly 32 bytes.
  let limits = SectionLimits {
    bytes: 64,
    lines: 16,
  };
  let mut dec = QpackDecoder::new(256, 0);
  dec.limits = limits;

  let build_raw_name_section = |name_len: usize| -> Vec<u8> {
    let mut wire = std::vec![0x00u8, 0x00];
    push_prefixed(&mut wire, name_len as u64, 3, 0x20); // Literal With Literal Name, H=0
    wire.extend(core::iter::repeat_n(b'a', name_len));
    wire.push(0x00); // empty raw value
    wire
  };

  let mut out = Vec::new();
  let exact_32 = build_raw_name_section(32);
  dec
    .decode_section(StreamId::new(0), &exact_32, &mut out)
    .expect("32-byte name + 32B overhead == 64B fits");
  assert_eq!(out.len(), 1);
  assert_eq!(out[0].name.len(), 32);
  assert!(out[0].value.is_empty());

  let over_33 = build_raw_name_section(33);
  assert_eq!(
    dec.decode_section(StreamId::new(4), &over_33, &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );
  assert!(out.is_empty());

  // Static decode_and_cache enforces the same exact 32 vs 33 literal-name boundary.
  let mut scratch = [0u8; 128];
  let mut cache = SectionCache::empty();
  assert!(decode_and_cache(&exact_32, &mut scratch, &mut cache, limits).is_ok());
  assert!(matches!(
    decode_and_cache(&over_33, &mut scratch, &mut cache, limits),
    Err(DecodeSectionError::LocalLimit)
  ));

  // Second-line remaining budget: limit 80B, line 1 ("x-a": "b") takes 36B -> 44B left
  // -> after 32B overhead, line 2 raw name fits at 12B and fails at 13B.
  dec.limits = SectionLimits {
    bytes: 80,
    lines: 16,
  };
  let build_two_lines = |second_name_len: usize| -> Vec<u8> {
    let mut wire = std::vec![0x00u8, 0x00, 0x23, b'x', b'-', b'a', 0x01, b'b'];
    push_prefixed(&mut wire, second_name_len as u64, 3, 0x20);
    wire.extend(core::iter::repeat_n(b'n', second_name_len));
    wire.push(0x00);
    wire
  };
  dec
    .decode_section(StreamId::new(8), &build_two_lines(12), &mut out)
    .expect("line 2 12-byte name fits exact 80B limit");
  assert_eq!(out.len(), 2);
  assert_eq!(
    dec.decode_section(StreamId::new(12), &build_two_lines(13), &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  // Wire-over-local precedence: trailing bad static index (99) supersedes LocalLimit.
  dec.limits = limits;
  let mut over_then_bad = over_33;
  over_then_bad.extend_from_slice(&[0xff, 0x24]); // static index 63 + 36 = 99
  assert_eq!(
    dec.decode_section(StreamId::new(16), &over_then_bad, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadStaticIndex))
  );
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn field_section_size_bounds_huffman_value_after_overhead_and_name() {
  // RFC 9114 §4.2.2: limit 64B, 15-byte name -> 32 + 15 = 47B charged before Huffman value,
  // leaving exactly 17 decoded bytes. 18 'a's compress to only 12 wire bytes (< 17) so any
  // check using wire length or omitting 32 + name_len would wrongly accept it.
  let limits = SectionLimits {
    bytes: 64,
    lines: 16,
  };
  let mut dec = QpackDecoder::new(256, 4);
  dec.limits = limits;
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 256).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-dyn-ref-name1", b"v").expect("insert 15-byte name");
  dec
    .feed_encoder_stream(&enc_wire, |_| {})
    .expect("seed dynamic table");
  let _ = drain_decoder_instrs(&mut dec);

  let val_ok = [b'a'; 17];
  let val_over = [b'a'; 18];
  let mut out = Vec::new();

  // 1) Static Literal With Name Reference (index 31 = "accept-encoding", 15 bytes).
  let build_static_ref = |val: &[u8]| -> Vec<u8> {
    let mut w = std::vec![0x00u8, 0x00];
    push_prefixed(&mut w, 31, 4, 0x50);
    push_huff_value(&mut w, val);
    w
  };
  dec
    .decode_section(StreamId::new(0), &build_static_ref(&val_ok), &mut out)
    .expect("static name-ref 17B Huffman value fits");
  assert_eq!(out[0].name, "accept-encoding");
  assert_eq!(out[0].value, val_ok);
  assert_eq!(
    dec.decode_section(StreamId::new(4), &build_static_ref(&val_over), &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  // 2) Pre-base Dynamic Literal With Name Reference (RIC=1, Base=1, rel=0 -> 15-byte name).
  let build_dyn_pre_ref = |val: &[u8]| -> Vec<u8> {
    let mut w = std::vec![0x02u8, 0x00, 0x40];
    push_huff_value(&mut w, val);
    w
  };
  dec
    .decode_section(StreamId::new(8), &build_dyn_pre_ref(&val_ok), &mut out)
    .expect("pre-base dynamic name-ref 17B Huffman value fits");
  assert_eq!(out[0].name, "x-dyn-ref-name1");
  assert_eq!(out[0].value, val_ok);
  assert_eq!(
    dec.decode_section(StreamId::new(12), &build_dyn_pre_ref(&val_over), &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  // 3) Post-base Dynamic Literal With Name Reference (RIC=1, Sign=1 DeltaBase=0 -> Base=0, idx=0).
  let build_dyn_post_ref = |val: &[u8]| -> Vec<u8> {
    let mut w = std::vec![0x02u8, 0x80, 0x00];
    push_huff_value(&mut w, val);
    w
  };
  dec
    .decode_section(StreamId::new(16), &build_dyn_post_ref(&val_ok), &mut out)
    .expect("post-base dynamic name-ref 17B Huffman value fits");
  assert_eq!(out[0].name, "x-dyn-ref-name1");
  assert_eq!(out[0].value, val_ok);
  assert_eq!(
    dec.decode_section(StreamId::new(20), &build_dyn_post_ref(&val_over), &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  // 4) Literal With Literal Name (raw name and Huffman name, both 15 bytes).
  let lit_name = b"x-lit-ref-name1";
  let build_lit_raw_name = |val: &[u8]| -> Vec<u8> {
    let mut w = std::vec![0x00u8, 0x00];
    push_prefixed(&mut w, lit_name.len() as u64, 3, 0x20);
    w.extend_from_slice(lit_name);
    push_huff_value(&mut w, val);
    w
  };
  dec
    .decode_section(StreamId::new(24), &build_lit_raw_name(&val_ok), &mut out)
    .expect("literal raw-name 17B Huffman value fits");
  assert_eq!(out[0].value, val_ok);
  assert_eq!(
    dec.decode_section(StreamId::new(28), &build_lit_raw_name(&val_over), &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  let mut huff_name_buf = [0u8; 64];
  let huff_name_len = huffman_encode(lit_name, &mut huff_name_buf).expect("encode literal name");
  let build_lit_huff_name = |val: &[u8]| -> Vec<u8> {
    let mut w = std::vec![0x00u8, 0x00];
    push_prefixed(&mut w, huff_name_len as u64, 3, 0x28);
    w.extend_from_slice(&huff_name_buf[..huff_name_len]);
    push_huff_value(&mut w, val);
    w
  };
  dec
    .decode_section(StreamId::new(32), &build_lit_huff_name(&val_ok), &mut out)
    .expect("literal huff-name 17B Huffman value fits");
  assert_eq!(out[0].name, "x-lit-ref-name1");
  assert_eq!(out[0].value, val_ok);
  assert_eq!(
    dec.decode_section(StreamId::new(36), &build_lit_huff_name(&val_over), &mut out),
    Err(DynamicDecodeError::LocalLimit)
  );

  // Wire-over-local precedence: over-budget Huffman value ending with EOS on a static
  // name-ref line must report Protocol(HuffmanEos), never LocalLimit.
  // 8 'a's = [0x18, 0xc6, 0x31, 0x8c, 0x63] (40 bits, byte-aligned); 3x = 24 'a's (> 17B).
  let mut eos_section = std::vec![0x00u8, 0x00];
  push_prefixed(&mut eos_section, 31, 4, 0x50);
  let mut bad_val = [0x18u8, 0xc6, 0x31, 0x8c, 0x63].repeat(3);
  bad_val.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
  push_prefixed(&mut eos_section, bad_val.len() as u64, 7, 0x80);
  eos_section.extend_from_slice(&bad_val);
  assert_eq!(
    dec.decode_section(StreamId::new(40), &eos_section, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::HuffmanEos))
  );
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn lower_ric_section_does_not_regress_decoder_known_received_count() {
  // RFC 9204 §2.2.2.1: decoding RIC=1 after RIC=3 must keep Known Received Count at 3.
  // Capacity 512 -> MaxEntries = 16, FullRange = 32: RIC=3 -> EncRIC=4, RIC=1 -> EncRIC=2.
  let mut dec = QpackDecoder::new(512, 4);
  let mut out = Vec::new();
  let sec_ric3 = [0x04u8, 0x00, 0x80]; // RIC=3, Base=3, rel=0 -> abs=2
  let sec_ric1 = [0x02u8, 0x00, 0x80]; // RIC=1, Base=1, rel=0 -> abs=0
  let sec_ric0 = [0x00u8, 0x00, 0xd1]; // RIC=0, static :method GET

  // Park stream 0 on RIC=3 so feeding 3 inserts suppresses InsertCountIncrement,
  // letting SectionAck(0) advance decoder Known Received Count directly from 0 to 3.
  assert_eq!(
    dec.decode_section(StreamId::new(0), &sec_ric3, &mut out),
    Err(DynamicDecodeError::Blocked(3))
  );
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 512).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-0", b"v0").expect("insert 0");
  push_insert_literal(&mut enc_wire, b"x-1", b"v1").expect("insert 1");
  push_insert_literal(&mut enc_wire, b"x-2", b"v2").expect("insert 2");
  let mut unblocked = Vec::new();
  dec
    .feed_encoder_stream(&enc_wire, |id| unblocked.push(id))
    .expect("feed 3 inserts");
  assert_eq!(unblocked, std::vec![StreamId::new(0)]);
  assert!(dec.poll_decoder_stream().is_none());

  // Decode RIC=3 section -> KRC becomes 3, emits SectionAck(0).
  dec
    .decode_section(StreamId::new(0), &sec_ric3, &mut out)
    .expect("decode RIC=3");
  assert_eq!(out, std::vec![hf("x-2", "v2")]);
  assert_eq!(
    drain_decoder_instrs(&mut dec),
    std::vec![DecoderInstruction::SectionAck(StreamId::new(0))]
  );

  // Decode lower-RIC section (RIC=1 < KRC=3) and RIC=0 section: KRC must remain 3.
  dec
    .decode_section(StreamId::new(4), &sec_ric1, &mut out)
    .expect("decode lower RIC=1");
  assert_eq!(out, std::vec![hf("x-0", "v0")]);
  assert_eq!(
    drain_decoder_instrs(&mut dec),
    std::vec![DecoderInstruction::SectionAck(StreamId::new(4))]
  );
  dec
    .decode_section(StreamId::new(8), &sec_ric0, &mut out)
    .expect("decode RIC=0");
  assert!(dec.poll_decoder_stream().is_none());

  // Feed 1 additional insert (insert_count 3 -> 4): if KRC stayed 3, the emitted
  // InsertCountIncrement must be exactly 1 (regression to 1 would emit 3; underflow none).
  let mut inc_wire = Vec::new();
  push_insert_literal(&mut inc_wire, b"x-3", b"v3").expect("insert 3");
  dec
    .feed_encoder_stream(&inc_wire, |_| {})
    .expect("feed 4th insert");
  assert_eq!(
    drain_decoder_instrs(&mut dec),
    std::vec![DecoderInstruction::InsertCountIncrement(1)]
  );
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn decoder_accepts_base_above_insert_count_with_valid_pre_base_indices() {
  // RFC 9204 §4.5.1.2: Base > insert_count with RIC > 0 is valid when every resolved
  // pre-base relative index (Base - 1 - rel) lies below RIC.
  let mut dec = QpackDecoder::new(512, 4);
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 512).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-base-0", b"alpha").expect("insert 0");
  push_insert_literal(&mut enc_wire, b"x-base-1", b"beta").expect("insert 1");
  dec
    .feed_encoder_stream(&enc_wire, |_| {})
    .expect("seed 2 entries");
  assert_eq!(dec.table().insert_count(), 2);

  // MaxEntries = 16, FullRange = 32 -> RIC = 2 encodes as EncRIC = 3.
  // Sign = 0, DeltaBase = 5 -> Base = 2 + 5 = 7 (> insert_count = 2).
  // Pre-base rel=5 -> abs = 7 - 1 - 5 = 1; rel=6 -> abs = 7 - 1 - 6 = 0.
  let mut valid_sec = std::vec![
    0x03u8, 0x05, // RIC=2, Base=7
    0x85, // Indexed dynamic pre-base rel=5 -> abs=1 (x-base-1: beta)
    0x86, // Indexed dynamic pre-base rel=6 -> abs=0 (x-base-0: alpha)
    0x45, 0x08, // Literal dynamic pre-base name-ref rel=5 -> name x-base-1, len 8
  ];
  valid_sec.extend_from_slice(b"override");

  let mut out = Vec::new();
  dec
    .decode_section(StreamId::new(0), &valid_sec, &mut out)
    .expect("Base > insert_count with valid pre-base indices succeeds");
  assert_eq!(
    out,
    std::vec![
      hf("x-base-1", "beta"),
      hf("x-base-0", "alpha"),
      hf("x-base-1", "override"),
    ]
  );

  // Relative indices resolving to abs >= RIC (rel=4 -> abs=2, rel=0 -> abs=6) must fail.
  for bad_rel in [0x84u8, 0x80u8] {
    let bad_sec = [0x03u8, 0x05, bad_rel];
    assert_eq!(
      decode_field_section_dynamic(&bad_sec, dec.table(), &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
    );
  }
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn pre_base_index_at_or_above_required_insert_count_rejected_when_below_insert_count() {
  // RFC 9204 §4.5.2 / §4.5.4: a pre-base dynamic index that resolves to
  // abs >= Required Insert Count MUST be rejected even when abs < insert_count
  // (the entry exists in the dynamic table).
  let seed_decoder = || {
    let mut dec = QpackDecoder::new(512, 4);
    let mut enc_wire = Vec::new();
    push_set_capacity(&mut enc_wire, 512).expect("set cap");
    push_insert_literal(&mut enc_wire, b"x-k0", b"v0").expect("insert 0");
    push_insert_literal(&mut enc_wire, b"x-k1", b"v1").expect("insert 1");
    dec
      .feed_encoder_stream(&enc_wire, |_| {})
      .expect("seed 2 entries");
    assert_eq!(dec.table().insert_count(), 2);
    dec
  };

  // MaxEntries = 16, FullRange = 32:
  // EncRIC = 2 -> RIC = 1; Sign = 0, DeltaBase = 1 -> Base = 1 + 1 = 2.
  // Pre-base rel = 0 resolves to abs = Base - 1 - 0 = 1, where abs < insert_count (2)
  // yet abs >= RIC (1).
  let bad_indexed = [0x02u8, 0x01, 0x80];
  let bad_name_ref = [0x02u8, 0x01, 0x40, 0x01, b'v'];

  for wire in [&bad_indexed[..], &bad_name_ref[..]] {
    let mut dec = seed_decoder();
    let mut out = Vec::new();
    assert_eq!(
      decode_field_section_dynamic(wire, dec.table(), &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
    );
    assert!(out.is_empty());
    assert_eq!(
      dec.decode_section(StreamId::new(0), wire, &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
    );
    assert!(out.is_empty());
  }

  // Positive control: EncRIC = 3 -> RIC = 2, Sign = 0, DeltaBase = 0 -> Base = 2.
  // Pre-base rel = 0 resolves to abs = 1 < RIC (2) and decodes cleanly.
  let mut dec = seed_decoder();
  let mut out = Vec::new();
  let ok_indexed = [0x03u8, 0x00, 0x80];
  dec
    .decode_section(StreamId::new(4), &ok_indexed, &mut out)
    .expect("pre-base indexed below RIC succeeds");
  assert_eq!(out, std::vec![hf("x-k1", "v1")]);

  let ok_name_ref = [0x03u8, 0x00, 0x40, 0x01, b'v'];
  dec
    .decode_section(StreamId::new(8), &ok_name_ref, &mut out)
    .expect("pre-base name-ref below RIC succeeds");
  assert_eq!(out, std::vec![hf("x-k1", "v")]);
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn decoder_handles_never_indexed_bit_identically_across_all_literal_forms() {
  // RFC 9204 §4.5.4 / §4.5.5 / §4.5.6: static name-ref, pre-base dynamic name-ref,
  // post-base dynamic name-ref, and literal-name decode identically for N=0 and N=1.
  let mut dec = QpackDecoder::new(512, 4);
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 512).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-pre-name", b"v0").expect("insert 0");
  push_insert_literal(&mut enc_wire, b"x-post-name", b"v1").expect("insert 1");
  dec
    .feed_encoder_stream(&enc_wire, |_| {})
    .expect("seed 2 entries");

  // Prefix: RIC=2 (EncRIC=3), Sign=1 DeltaBase=0 -> Base = 2 - 0 - 1 = 1.
  // Pre-base rel=0 resolves to abs=0 ("x-pre-name"); post-base idx=0 resolves to abs=1 ("x-post-name").
  let build_section = |never_index: bool| -> Vec<u8> {
    let mut w = std::vec![0x03u8, 0x80];
    // 1) Static name-ref (idx=1, :path): 01 N T=1 idx(4+).
    w.push(if never_index { 0x71 } else { 0x51 });
    w.push(5);
    w.extend_from_slice(b"/nbit");
    // 2) Pre-base dynamic name-ref (rel=0, x-pre-name): 01 N T=0 rel(4+).
    w.push(if never_index { 0x60 } else { 0x40 });
    w.push(7);
    w.extend_from_slice(b"pre-val");
    // 3) Post-base dynamic name-ref (idx=0, x-post-name): 0000 N idx(3+).
    w.push(if never_index { 0x08 } else { 0x00 });
    w.push(8);
    w.extend_from_slice(b"post-val");
    // 4) Literal with literal name ("x-lit"): 001 N H=0 len(3+).
    w.push(if never_index { 0x35 } else { 0x25 });
    w.extend_from_slice(b"x-lit");
    w.push(7);
    w.extend_from_slice(b"lit-val");
    w
  };

  let mut out_n0 = Vec::new();
  dec
    .decode_section(StreamId::new(0), &build_section(false), &mut out_n0)
    .expect("decode N=0 section");
  let mut out_n1 = Vec::new();
  dec
    .decode_section(StreamId::new(4), &build_section(true), &mut out_n1)
    .expect("decode N=1 section");

  let expected_pairs: [(&str, &[u8]); 4] = [
    (":path", b"/nbit"),
    ("x-pre-name", b"pre-val"),
    ("x-post-name", b"post-val"),
    ("x-lit", b"lit-val"),
  ];
  assert_eq!(out_n0.len(), 4);
  assert_eq!(out_n1.len(), 4);
  for (idx, &(name, val)) in expected_pairs.iter().enumerate() {
    assert_eq!(out_n0[idx].name, name);
    assert_eq!(out_n0[idx].value, val);
    assert!(!out_n0[idx].never_index, "N=0 line {idx}");
    assert_eq!(out_n1[idx].name, name);
    assert_eq!(out_n1[idx].value, val);
    assert!(out_n1[idx].never_index, "N=1 line {idx}");
  }
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn prefix_sign_zero_delta_base_overflow_rejected() {
  // RFC 9204 §4.5.1.2: Base = RIC + DeltaBase overflowing u64::MAX must fail with
  // QPACK_DECOMPRESSION_FAILED, while Base == u64::MAX is accepted.
  let mut dec = QpackDecoder::new(256, 4);
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 256).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-0", b"v0").expect("insert 0");
  push_insert_literal(&mut enc_wire, b"x-1", b"v1").expect("insert 1");
  dec
    .feed_encoder_stream(&enc_wire, |_| {})
    .expect("seed 2 entries");

  // Boundary: RIC=1 (EncRIC=2), Sign=0, DeltaBase=u64::MAX - 1 -> Base == u64::MAX (valid).
  let mut boundary_ok = Vec::new();
  push_prefixed(&mut boundary_ok, 2, 8, 0x00);
  push_prefixed(&mut boundary_ok, u64::MAX - 1, 7, 0x00);
  boundary_ok.push(0xd1); // static :method GET
  assert_eq!(
    parse_dynamic_prefix(&boundary_ok, 256, 2)
      .expect("Base == u64::MAX parses")
      .ric(),
    1
  );
  let mut out = Vec::new();
  dec
    .decode_section(StreamId::new(0), &boundary_ok, &mut out)
    .expect("Base == u64::MAX decodes");
  assert_eq!(out, std::vec![hf(":method", "GET")]);

  // Overflow case 1: RIC=1, Sign=0, DeltaBase=u64::MAX -> 1 + u64::MAX overflows.
  let mut ovf1 = Vec::new();
  push_prefixed(&mut ovf1, 2, 8, 0x00);
  push_prefixed(&mut ovf1, u64::MAX, 7, 0x00);
  assert_eq!(
    parse_dynamic_prefix(&ovf1, 256, 2),
    Err(QpackError::BadInteger)
  );
  assert_eq!(
    QpackError::BadInteger.to_h3(),
    H3Error::QpackDecompressionFailed
  );
  assert_eq!(
    dec.decode_section(StreamId::new(4), &ovf1, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadInteger))
  );

  // Overflow case 2: RIC=2 (EncRIC=3), Sign=0, DeltaBase=u64::MAX - 1 -> 2 + (u64::MAX - 1).
  let mut ovf2 = Vec::new();
  push_prefixed(&mut ovf2, 3, 8, 0x00);
  push_prefixed(&mut ovf2, u64::MAX - 1, 7, 0x00);
  assert_eq!(
    parse_dynamic_prefix(&ovf2, 256, 2),
    Err(QpackError::BadInteger)
  );
  let mut dec2 = QpackDecoder::new(256, 4);
  dec2
    .feed_encoder_stream(&enc_wire, |_| {})
    .expect("seed 2 entries");
  assert_eq!(
    dec2.decode_section(StreamId::new(8), &ovf2, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadInteger))
  );
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn nonzero_encoded_ric_reconstructing_to_zero_rejected_while_zero_decodes_empty() {
  // RFC 9204 §4.5.1.1: EncodedInsertCount=0 decodes an empty section cleanly, while
  // EncodedInsertCount=1 with total_insert_count=0 reconstructs to RIC=0 and must fail.
  assert_eq!(decode_required_insert_count(0, 256, 0), Ok(0));
  assert_eq!(
    decode_required_insert_count(1, 256, 0),
    Err(QpackError::BadInteger)
  );
  assert_eq!(
    decode_required_insert_count(1, 32, 0),
    Err(QpackError::BadInteger)
  );
  assert_eq!(
    QpackError::BadInteger.to_h3(),
    H3Error::QpackDecompressionFailed
  );

  let mut dec = QpackDecoder::new(256, 4);
  let mut out = Vec::new();
  dec
    .decode_section(StreamId::new(0), &[0x00, 0x00], &mut out)
    .expect("EncodedInsertCount=0 decodes empty section");
  assert!(out.is_empty());
  assert!(dec.poll_decoder_stream().is_none());

  for max_cap in [32usize, 256] {
    let mut dec_bad = QpackDecoder::new(max_cap, 4);
    assert_eq!(
      dec_bad.decode_section(StreamId::new(4), &[0x01, 0x00], &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::BadInteger)),
      "max_cap={max_cap}"
    );
  }
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn truncated_mid_integer_for_every_field_line_prefix_fails() {
  // RFC 9204 §4.5: every field-line representation truncated mid-integer fails with
  // QPACK_DECOMPRESSION_FAILED (Truncated).
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 256).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-seed", b"v").expect("insert 0");

  // Prefix [0x02, 0x00] = RIC=1, Base=1; [0x02, 0x80] = RIC=1, Base=0.
  let vectors: &[(&str, &[u8])] = &[
    ("static indexed prefix", &[0x02, 0x00, 0xff]),
    ("static indexed continuation", &[0x02, 0x00, 0xff, 0x80]),
    ("dynamic pre-base indexed prefix", &[0x02, 0x00, 0xbf]),
    (
      "dynamic pre-base indexed continuation",
      &[0x02, 0x00, 0xbf, 0x80],
    ),
    ("post-base indexed prefix", &[0x02, 0x00, 0x1f]),
    ("post-base indexed continuation", &[0x02, 0x00, 0x1f, 0x80]),
    ("static name-ref N=0 prefix", &[0x02, 0x00, 0x5f]),
    ("static name-ref N=1 prefix", &[0x02, 0x00, 0x7f]),
    ("static name-ref continuation", &[0x02, 0x00, 0x5f, 0x80]),
    ("dynamic pre-base name-ref N=0 prefix", &[0x02, 0x00, 0x4f]),
    ("dynamic pre-base name-ref N=1 prefix", &[0x02, 0x00, 0x6f]),
    (
      "dynamic pre-base name-ref continuation",
      &[0x02, 0x00, 0x4f, 0x80],
    ),
    ("post-base name-ref N=0 prefix", &[0x02, 0x00, 0x07]),
    ("post-base name-ref N=1 prefix", &[0x02, 0x00, 0x0f]),
    ("post-base name-ref continuation", &[0x02, 0x00, 0x07, 0x80]),
    ("literal name H=0 prefix", &[0x02, 0x00, 0x27]),
    ("literal name H=1 prefix", &[0x02, 0x00, 0x2f]),
    ("literal name continuation", &[0x02, 0x00, 0x27, 0x80]),
    ("static name-ref value H=0 len", &[0x02, 0x00, 0x51, 0x7f]),
    ("static name-ref value H=1 len", &[0x02, 0x00, 0x51, 0xff]),
    (
      "dynamic pre-base name-ref value H=0 len",
      &[0x02, 0x00, 0x40, 0x7f],
    ),
    (
      "dynamic pre-base name-ref value H=1 len",
      &[0x02, 0x00, 0x40, 0xff],
    ),
    (
      "post-base name-ref value H=0 len",
      &[0x02, 0x80, 0x00, 0x7f],
    ),
    (
      "post-base name-ref value H=1 len",
      &[0x02, 0x80, 0x00, 0xff],
    ),
    (
      "literal-name value H=0 len",
      &[0x02, 0x00, 0x21, b'x', 0x7f],
    ),
    (
      "literal-name value H=1 len",
      &[0x02, 0x00, 0x21, b'x', 0xff],
    ),
  ];

  let mut out = Vec::new();
  for &(label, wire) in vectors {
    let mut dec = QpackDecoder::new(256, 4);
    dec
      .feed_encoder_stream(&enc_wire, |_| {})
      .expect("seed entry");
    let res = dec.decode_section(StreamId::new(4), wire, &mut out);
    assert!(
      matches!(
        res,
        Err(DynamicDecodeError::Protocol(QpackError::Truncated(_)))
      ),
      "{label}: expected Protocol(Truncated), got {res:?}"
    );
    if let Err(DynamicDecodeError::Protocol(qerr)) = res {
      assert_eq!(qerr.to_h3(), H3Error::QpackDecompressionFailed, "{label}");
    }
  }
}

#[test]
fn oversized_declared_literal_length_rejected_immediately_without_payload() {
  // RFC 9204 §4.1.2 / §7.1: a declared literal length past max section size with zero
  // payload bytes fails immediately with QPACK_DECOMPRESSION_FAILED (not LocalLimit).
  let mut scratch = [0u8; 64];

  for declared_len in [1_000_000u64, u64::MAX] {
    let mut sections = [[0u8; 24]; 4];
    let mut lens = [0usize; 4];

    // 0: static name-ref (:path = 0x51), raw value (H=0) with zero payload bytes.
    sections[0][..3].copy_from_slice(&[0x00, 0x00, 0x51]);
    lens[0] = encode_int(&mut sections[0], 3, declared_len, 7, 0x00).expect("encode len");

    // 1: static name-ref (:path = 0x51), Huffman value (H=1) with zero payload bytes.
    sections[1][..3].copy_from_slice(&[0x00, 0x00, 0x51]);
    lens[1] = encode_int(&mut sections[1], 3, declared_len, 7, 0x80).expect("encode len");

    // 2: literal name (H=0) with zero payload bytes.
    sections[2][..2].copy_from_slice(&[0x00, 0x00]);
    lens[2] = encode_int(&mut sections[2], 2, declared_len, 3, 0x20).expect("encode len");

    // 3: literal name (H=1) with zero payload bytes.
    sections[3][..2].copy_from_slice(&[0x00, 0x00]);
    lens[3] = encode_int(&mut sections[3], 2, declared_len, 3, 0x28).expect("encode len");

    for (case_idx, (buf, &len)) in sections.iter().zip(lens.iter()).enumerate() {
      let wire = &buf[..len];
      let mut lines = decode_field_section_into(wire, &mut scratch).expect("prefix ok");
      let err = match lines.next() {
        Err(err) => err,
        Ok(_) => panic!("case {case_idx} len={declared_len}: expected error"),
      };
      if declared_len == 1_000_000 {
        assert!(
          matches!(err, QpackError::Truncated(_)),
          "case {case_idx}: expected Truncated, got {err:?}"
        );
      } else {
        assert!(
          matches!(err, QpackError::Truncated(_) | QpackError::BadInteger),
          "case {case_idx}: expected Truncated/BadInteger, got {err:?}"
        );
      }
      assert_eq!(err.to_h3(), H3Error::QpackDecompressionFailed);

      let mut cache = SectionCache::empty();
      let cache_res = decode_and_cache(wire, &mut scratch, &mut cache, SectionLimits::DEFAULT);
      assert!(
        matches!(cache_res, Err(DecodeSectionError::Protocol(_))),
        "case {case_idx} len={declared_len}: expected Protocol, got {cache_res:?}"
      );

      #[cfg(any(feature = "std", feature = "alloc"))]
      {
        let mut dec = QpackDecoder::new(256, 0);
        let mut out = Vec::new();
        let dyn_res = dec.decode_section(StreamId::new(0), wire, &mut out);
        match dyn_res {
          Err(DynamicDecodeError::Protocol(qerr)) => {
            if declared_len == 1_000_000 {
              assert!(matches!(qerr, QpackError::Truncated(_)));
            }
            assert_eq!(qerr.to_h3(), H3Error::QpackDecompressionFailed);
          }
          other => panic!("case {case_idx} len={declared_len}: expected Protocol, got {other:?}"),
        }
      }
    }
  }
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn headers_referencing_dynamic_entries_block_before_encoder_stream_opens() {
  // RFC 9204 §2.2.1 / §4.2: a HEADERS frame arriving before the peer's QPACK encoder
  // stream type byte (0x02) must block until the encoder stream opens and delivers inserts.
  let limits = Limits::new().with_qpack(4096, 4, 0);
  let mut server = Connection::<Server, General>::new(limits);
  server.start().expect("server start");

  let mut opened = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    if let StreamKind::OpenUni(role) = tx.kind() {
      opened.push(role);
    }
  }
  let mut qpack_dec_out = None;
  for (idx, role) in opened.into_iter().enumerate() {
    let id = StreamId::new(3 + 4 * (idx as u64));
    assert_eq!(server.provide_stream(role, id), Provided::Registered);
    if role == StreamRole::QpackDecOut {
      qpack_dec_out = Some(id);
    }
  }
  let qpack_dec_out = qpack_dec_out.expect("server opens outbound QPACK decoder stream");
  while server.poll_transmit().is_some() {}

  // Deliver the client's control stream (empty SETTINGS) only; do NOT open
  // the peer's QPACK encoder stream yet (no 0x02 stream type byte).
  let mut scratch = [0u8; 512];
  let ctrl = [0x00u8, 0x04, 0x00];
  {
    let mut frames = server
      .handle_stream(StreamId::new(2), &ctrl, &mut scratch)
      .expect("client control stream ok");
    assert!(frames.next().expect("no control frames").is_none());
    assert_eq!(frames.taken(), ctrl.len());
  }
  while server.poll_transmit().is_some() {}

  // Deliver a HEADERS frame on request stream 0 referencing dynamic entry 0 (RIC=1, Base=1).
  let req_id = StreamId::new(0);
  assert_eq!(
    server.provide_stream(StreamRole::Request, req_id),
    Provided::Registered
  );
  let qpack_section = [0x02u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80];
  let mut hdr = [0u8; 16];
  let hdr_len = encode_header(FrameType::Headers, qpack_section.len() as u64, &mut hdr)
    .expect("encode HEADERS frame header");
  let mut head_frame = Vec::with_capacity(hdr_len + qpack_section.len());
  head_frame.extend_from_slice(&hdr[..hdr_len]);
  head_frame.extend_from_slice(&qpack_section);

  {
    let mut frames = server
      .handle_stream(req_id, &head_frame, &mut scratch)
      .expect("HEADERS frame parks cleanly");
    assert!(frames.next().expect("no frame while blocked").is_none());
    assert_eq!(frames.taken(), head_frame.len());
  }
  assert!(server.is_stream_blocked(req_id));
  assert_eq!(
    server.handle_stream(req_id, &[], &mut scratch).err(),
    Some(Error::Blocked)
  );
  assert_eq!(server.handle_stream_fin(req_id), Err(Error::Blocked));
  assert_eq!(server.poll_event(), None);
  assert!(!server.is_failed());

  // Open the peer's QPACK encoder stream with only the 0x02 stream type byte:
  // stream 0 remains blocked until SetCapacity + Insert arrive.
  let peer_enc_id = StreamId::new(6);
  {
    let mut frames = server
      .handle_stream(peer_enc_id, &[0x02], &mut scratch)
      .expect("encoder stream type byte ok");
    assert!(
      frames
        .next()
        .expect("no frames on encoder stream")
        .is_none()
    );
    assert_eq!(frames.taken(), 1);
  }
  assert!(server.is_stream_blocked(req_id));
  assert_eq!(server.poll_event(), None);

  // Deliver SetCapacity(4096) + Insert("x-late", "from-encoder-stream"): stream 0 unblocks.
  let mut enc_wire = Vec::new();
  push_set_capacity(&mut enc_wire, 4096).expect("set cap");
  push_insert_literal(&mut enc_wire, b"x-late", b"from-encoder-stream").expect("insert literal");
  {
    let mut frames = server
      .handle_stream(peer_enc_id, &enc_wire, &mut scratch)
      .expect("encoder instructions ok");
    assert!(
      frames
        .next()
        .expect("no frames on encoder stream")
        .is_none()
    );
    assert_eq!(frames.taken(), enc_wire.len());
  }
  assert!(!server.is_stream_blocked(req_id));
  assert_eq!(server.poll_event(), Some(Event::StreamUnblocked(req_id)));
  assert_eq!(server.poll_event(), None);

  // Resuming request stream 0 yields the decoded request with the late dynamic header.
  let mut decoded: Vec<(String, Vec<u8>)> = Vec::new();
  {
    let mut frames = server
      .handle_stream(req_id, &[], &mut scratch)
      .expect("unblocked request decodes");
    let Some(Frame::Request(mut headers)) = frames.next().expect("request frame ok") else {
      panic!("expected Frame::Request after QPACK unblock");
    };
    while let Some(pair) = headers.next().expect("header line") {
      decoded.push((String::from(pair.name()), pair.value().to_vec()));
    }
    assert!(frames.next().expect("end of frames").is_none());
    assert_eq!(frames.taken(), 0);
  }
  assert_eq!(
    decoded,
    std::vec![
      (String::from(":method"), b"GET".to_vec()),
      (String::from(":scheme"), b"https".to_vec()),
      (String::from(":path"), b"/".to_vec()),
      (String::from(":authority"), b"a".to_vec()),
      (String::from("x-late"), b"from-encoder-stream".to_vec()),
    ]
  );
  assert_eq!(server.handle_stream_fin(req_id), Ok(()));
  assert!(!server.is_failed());

  // Decoding the dynamic section emits SectionAck(0) on QpackDecOut.
  let mut dec_stream_bytes = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    if tx.kind() == StreamKind::Existing(qpack_dec_out) {
      for seg in tx.segments() {
        dec_stream_bytes.extend_from_slice(seg);
      }
    }
  }
  let mut acks = Vec::new();
  DecoderStreamDecoder::new()
    .feed(&dec_stream_bytes, |instr| {
      acks.push(instr);
      Ok::<(), ()>(())
    })
    .expect("decoder stream bytes valid");
  assert!(acks.contains(&DecoderInstruction::SectionAck(req_id)));
}

#[test]
fn empty_zero_byte_field_section_fails() {
  // RFC 9204 §4.5.1: an empty 0-byte field section lacks the mandatory 2-integer prefix.
  let mut scratch = [0u8; 64];
  let err = decode_field_section_into(&[], &mut scratch)
    .err()
    .expect("0-byte field section must fail");
  assert_eq!(err, QpackError::Truncated(TruncatedDetail::new(1)));
  assert_eq!(err.to_h3(), H3Error::QpackDecompressionFailed);

  let mut cache = SectionCache::empty();
  assert!(matches!(
    decode_and_cache(&[], &mut scratch, &mut cache, SectionLimits::DEFAULT),
    Err(DecodeSectionError::Protocol(QpackError::Truncated(_)))
  ));

  #[cfg(any(feature = "std", feature = "alloc"))]
  {
    assert_eq!(
      decode_field_section(&[]).err(),
      Some(QpackError::Truncated(TruncatedDetail::new(1)))
    );
    assert_eq!(
      parse_dynamic_prefix(&[], 4096, 0),
      Err(QpackError::Truncated(TruncatedDetail::new(1)))
    );
    let table = DynamicTable::new(4096);
    let mut out = Vec::new();
    assert_eq!(
      decode_field_section_dynamic(&[], &table, &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::Truncated(
        TruncatedDetail::new(1)
      )))
    );
    let mut dec = QpackDecoder::new(4096, 4);
    assert_eq!(
      dec.decode_section(StreamId::new(0), &[], &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::Truncated(
        TruncatedDetail::new(1)
      )))
    );
  }
}
