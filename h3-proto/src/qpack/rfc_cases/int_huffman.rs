#[cfg(any(feature = "std", feature = "alloc"))]
use std::vec::Vec;

use http_semantics::huffman::encode as huffman_encode;

use super::super::{
  QpackError, decode_field_section_into, encode_field_section,
  int::{decode_int, encode_int},
  is_sensitive_header,
  static_table::{STATIC_TABLE_LEN, entry as static_entry},
};
#[cfg(any(feature = "std", feature = "alloc"))]
use super::{
  super::{
    DynamicTable, OwnedHeaderField, QpackDecoder, QpackEncoder, decode_field_section_dynamic,
    push_set_capacity,
  },
  drain_encoder_stream, hf, push_prefixed,
};
use crate::error::{H3Error, TruncatedDetail};
#[cfg(any(feature = "std", feature = "alloc"))]
use crate::event::StreamId;

#[test]
fn decode_int_empty_buffer_returns_error() {
  // RFC 9204 §4.1.1 / RFC 7541 §5.1: every prefix width 1..=8 must fail on empty input.
  for prefix_bits in 1..=8u32 {
    let err = decode_int(&[], prefix_bits).unwrap_err();
    assert_eq!(
      err,
      QpackError::Truncated(TruncatedDetail::new(1)),
      "prefix_bits={prefix_bits}"
    );
    assert_eq!(err.to_h3(), H3Error::QpackDecompressionFailed);
  }
}

#[test]
fn huffman_non_utf8_octets_decode_verbatim() {
  // RFC 9204 §4.1.2 / RFC 9110 §5.5: H=1 literals preserve obs-text bytes verbatim.
  // RFC 7541 Appendix B code for 0xE4 is 0x3fffe9 (22 bits) + 2 ones pad = [0xff, 0xff, 0xa7].
  let mut check_e4 = [0u8; 16];
  let check_e4_len = huffman_encode(&[0xe4], &mut check_e4).expect("encode 0xE4");
  assert_eq!(&check_e4[..check_e4_len], &[0xff, 0xff, 0xa7]);

  const RAW_MULTI: &[u8] = b"caf\xe4\x80\xff";
  let mut huff_multi = [0u8; 32];
  let huff_multi_len = huffman_encode(RAW_MULTI, &mut huff_multi).expect("encode multi obs-text");

  // Static name-ref (index 95 = user-agent) with H=1 single-octet 0xE4 value.
  let sec_e4: [u8; 8] = [0x00, 0x00, 0x5f, 80, 0x83, 0xff, 0xff, 0xa7];
  let mut scratch = [0u8; 64];
  {
    let mut lines = decode_field_section_into(&sec_e4, &mut scratch).expect("prefix ok");
    let pair = lines.next().expect("line ok").expect("one pair");
    assert_eq!(pair.name(), "user-agent");
    assert_eq!(pair.value(), &[0xe4]);
    assert_eq!(pair.value_str(), None);
    assert!(lines.next().expect("eof ok").is_none());
  }

  // Literal name ("x-obs") with H=1 multi-octet non-UTF-8 value.
  let mut sec_multi = [0u8; 64];
  sec_multi[..8].copy_from_slice(&[0x00, 0x00, 0x25, b'x', b'-', b'o', b'b', b's']);
  let val_at = encode_int(&mut sec_multi, 8, huff_multi_len as u64, 7, 0x80).expect("val len");
  let end = val_at + huff_multi_len;
  sec_multi[val_at..end].copy_from_slice(&huff_multi[..huff_multi_len]);
  {
    let mut lines = decode_field_section_into(&sec_multi[..end], &mut scratch).expect("prefix ok");
    let pair = lines.next().expect("line ok").expect("one pair");
    assert_eq!(pair.name(), "x-obs");
    assert_eq!(pair.value(), RAW_MULTI);
    assert_eq!(pair.value_str(), None);
    assert!(lines.next().expect("eof ok").is_none());
  }

  #[cfg(any(feature = "std", feature = "alloc"))]
  {
    // Dynamic field-section decoder preserves H=1 non-UTF-8 values verbatim.
    let empty_table = DynamicTable::new(0);
    let mut out = Vec::new();
    let ric0 = decode_field_section_dynamic(&sec_e4, &empty_table, &mut out).expect("dyn e4");
    assert_eq!(ric0, 0);
    assert_eq!(
      out,
      std::vec![OwnedHeaderField::new("user-agent", &[0xe4], false)]
    );
    let ric1 =
      decode_field_section_dynamic(&sec_multi[..end], &empty_table, &mut out).expect("dyn multi");
    assert_eq!(ric1, 0);
    assert_eq!(
      out,
      std::vec![OwnedHeaderField::new("x-obs", RAW_MULTI, false)]
    );

    // Encoder stream Insert With Literal Name (H=1 value) stores exact raw bytes.
    let mut dec = QpackDecoder::new(256, 0);
    let mut enc_wire = Vec::new();
    push_set_capacity(&mut enc_wire, 256).expect("set cap");
    // 01 H=0 len=5 ("x-bin"), then H=1 len=3 [0xff, 0xff, 0xa7] -> [0xe4].
    enc_wire.extend_from_slice(&[0x45, b'x', b'-', b'b', b'i', b'n', 0x83, 0xff, 0xff, 0xa7]);
    // 01 H=0 len=5 ("x-obs"), then H=1 multi-octet value.
    enc_wire.extend_from_slice(&[0x45, b'x', b'-', b'o', b'b', b's']);
    push_prefixed(&mut enc_wire, huff_multi_len as u64, 7, 0x80);
    enc_wire.extend_from_slice(&huff_multi[..huff_multi_len]);

    dec
      .feed_encoder_stream(&enc_wire, |_| {})
      .expect("encoder stream H=1 non-UTF-8 inserts succeed");
    assert_eq!(dec.table().insert_count(), 2);
    assert_eq!(
      dec.table().get_abs(0),
      Ok((b"x-bin".as_slice(), &[0xe4u8][..]))
    );
    assert_eq!(dec.table().get_abs(1), Ok((b"x-obs".as_slice(), RAW_MULTI)));
  }
}

#[test]
fn all_99_static_table_entries_roundtrip_field_section() {
  // RFC 9204 §3.1 & Appendix A / §4.5: all 99 static entries round-trip accurately.
  assert_eq!(STATIC_TABLE_LEN, 99);
  let mut scratch = [0u8; 128];

  for idx in 0..STATIC_TABLE_LEN {
    let (name, value) = static_entry(idx).expect("static entry in 0..99");

    // 1) Round-trip through encoder -> decoder.
    let mut wire = [0u8; 128];
    let n = encode_field_section(core::iter::once((name, value)), &mut wire)
      .expect("encode static entry");
    if !is_sensitive_header(name) {
      assert_eq!(
        wire[2] & 0xc0,
        0xc0,
        "non-sensitive static entry {idx} ({name}) must encode as static indexed"
      );
    }
    let mut lines = decode_field_section_into(&wire[..n], &mut scratch).expect("decode prefix");
    let pair = lines.next().expect("line ok").expect("one pair");
    assert_eq!(pair.name(), name, "name mismatch at static index {idx}");
    assert_eq!(
      pair.value(),
      value.as_bytes(),
      "value mismatch at static index {idx}"
    );
    assert_eq!(
      pair.never_index(),
      is_sensitive_header(name),
      "never_index mismatch at static index {idx}"
    );
    assert!(lines.next().expect("eof ok").is_none());

    // 2) Direct static Indexed Field Line (1 1 idx(6+)) decodes all 99 entries
    //    including sensitive names (indices 5, 14, 84).
    let mut indexed = [0u8; 8];
    let end = encode_int(&mut indexed, 2, idx as u64, 6, 0xc0).expect("encode static index");
    let mut lines =
      decode_field_section_into(&indexed[..end], &mut scratch).expect("decode indexed prefix");
    let pair = lines.next().expect("indexed line ok").expect("one pair");
    assert_eq!(
      pair.name(),
      name,
      "direct indexed name mismatch at static index {idx}"
    );
    assert_eq!(
      pair.value(),
      value.as_bytes(),
      "direct indexed value mismatch at static index {idx}"
    );
    assert!(!pair.never_index());
    assert!(lines.next().expect("indexed eof ok").is_none());
  }

  // 3) All 99 static entries in a single field section round-trip in exact order.
  let mut bulk = [0u8; 512];
  let bulk_len = encode_field_section(
    (0..STATIC_TABLE_LEN).map(|idx| static_entry(idx).expect("static entry")),
    &mut bulk,
  )
  .expect("encode all 99 static entries");
  let mut lines = decode_field_section_into(&bulk[..bulk_len], &mut scratch).expect("bulk prefix");
  for idx in 0..STATIC_TABLE_LEN {
    let (name, value) = static_entry(idx).expect("static entry");
    let pair = lines
      .next()
      .expect("bulk line ok")
      .expect("expected entry in 99-entry section");
    assert_eq!(pair.name(), name, "bulk name mismatch at {idx}");
    assert_eq!(
      pair.value(),
      value.as_bytes(),
      "bulk value mismatch at {idx}"
    );
  }
  assert!(lines.next().expect("bulk eof ok").is_none());
}

#[test]
fn string_literals_roundtrip_ascii_punctuation_tabs_and_spaces() {
  // RFC 9204 §4.1.2 / §4.5.6: preserve HTAB (0x09), SP (0x20), and all printable ASCII 0x20..=0x7E.
  const TAB_SEPARATED: &str = "alpha\tbeta\t\tgamma !#$%&'*+-.^_`|~";
  const ASCII_ALL: &str = "\t !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\t\t ";

  // Verify test fixture covers HTAB and every printable ASCII octet 0x20..=0x7E.
  assert!(ASCII_ALL.as_bytes().contains(&0x09));
  for byte in 0x20u8..=0x7eu8 {
    assert!(
      ASCII_ALL.as_bytes().contains(&byte),
      "fixture missing ASCII {byte:#04x}"
    );
  }

  let headers = [("user-agent", TAB_SEPARATED), ("x-ascii-punct", ASCII_ALL)];
  let mut wire = [0u8; 512];
  let n = encode_field_section(headers.into_iter(), &mut wire).expect("encode static literals");
  let mut scratch = [0u8; 256];
  let mut lines = decode_field_section_into(&wire[..n], &mut scratch).expect("decode prefix");
  for (want_name, want_val) in headers {
    let pair = lines.next().expect("line ok").expect("pair");
    assert_eq!(pair.name(), want_name);
    assert_eq!(pair.value(), want_val.as_bytes());
  }
  assert!(lines.next().expect("eof ok").is_none());

  #[cfg(any(feature = "std", feature = "alloc"))]
  {
    // Dynamic table round-trip: first section inserts, second references dynamically.
    let mut enc = QpackEncoder::new(4096);
    enc.configure_peer(4096, 4);
    let mut dec = QpackDecoder::new(4096, 4);
    let pairs = [
      hf("user-agent", TAB_SEPARATED),
      hf("x-ascii-punct", ASCII_ALL),
    ];
    let mut dyn_wire = [0u8; 512];
    let n0 = enc
      .encode_pairs(Some(StreamId::new(0)), &pairs, &mut dyn_wire)
      .expect("dynamic encode 1");
    let enc_bytes = drain_encoder_stream(&mut enc);
    dec
      .feed_encoder_stream(&enc_bytes, |_| {})
      .expect("decoder ingests inserts");
    let mut out = Vec::new();
    dec
      .decode_section(StreamId::new(0), &dyn_wire[..n0], &mut out)
      .expect("decode 1");
    assert_eq!(out.as_slice(), pairs.as_slice());

    // Acknowledge stream 0 and encode a second stream hitting the dynamic entries.
    let mut ack_wire = Vec::new();
    while let Some(chunk) = dec.poll_decoder_stream() {
      ack_wire.extend_from_slice(chunk);
    }
    dec.ack_decoder_stream();
    enc.feed_decoder_stream(&ack_wire).expect("feed ack");

    let n4 = enc
      .encode_pairs(Some(StreamId::new(4)), &pairs, &mut dyn_wire)
      .expect("dynamic encode 2");
    assert_ne!(dyn_wire[0], 0x00, "second stream must use dynamic entries");
    dec
      .decode_section(StreamId::new(4), &dyn_wire[..n4], &mut out)
      .expect("decode 2");
    assert_eq!(out.as_slice(), pairs.as_slice());
  }
}
