use super::*;
use crate::error::{BufferTooSmallDetail, TruncatedDetail};

#[test]
fn prefixed_integer_rfc7541_appendix_c1_and_edge_cases() {
  let mut buf = [0u8; 16];

  // RFC 7541 C.1.1: encoding 10 using a 5-bit prefix -> 0x0a (with high flag 0xe0 -> 0xea).
  assert_eq!(int::encoded_len(10, 5), Ok(1));
  assert_eq!(int::encode(10, 5, 0xe0, &mut buf), Ok(1));
  assert_eq!(&buf[..1], &[0xea]);
  assert_eq!(int::decode(&buf[..1], 5), Ok((1, 10)));

  // RFC 7541 C.1.2: encoding 1337 using a 5-bit prefix -> 0x1f 0x9a 0x0a.
  assert_eq!(int::encoded_len(1337, 5), Ok(3));
  assert_eq!(int::encode(1337, 5, 0x20, &mut buf), Ok(3));
  assert_eq!(&buf[..3], &[0x3f, 0x9a, 0x0a]);
  assert_eq!(int::decode(&buf[..3], 5), Ok((3, 1337)));

  // RFC 7541 C.1.3: encoding 42 at octet boundary (8-bit prefix) -> 0x2a.
  assert_eq!(int::encoded_len(42, 8), Ok(1));
  assert_eq!(int::encode(42, 8, 0x00, &mut buf), Ok(1));
  assert_eq!(&buf[..1], &[0x2a]);
  assert_eq!(int::decode(&buf[..1], 8), Ok((1, 42)));

  // Boundary values including 0, prefix_max, u64::MAX across all prefix widths 1..=8.
  for prefix in 1..=8u32 {
    let max = (1u64 << prefix) - 1;
    for val in [
      0u64,
      1,
      max.saturating_sub(1),
      max,
      max + 1,
      127,
      128,
      u64::MAX,
    ] {
      let n = int::encode(val, prefix, 0, &mut buf).unwrap();
      assert_eq!(n, int::encoded_len(val, prefix).unwrap());
      assert_eq!(int::decode(&buf[..n], prefix), Ok((n, val)));
    }
  }

  // Invalid prefix widths and overlapping flag bits leave destination untouched.
  let mut untouched = [0xaa; 16];
  assert_eq!(int::encoded_len(1, 0), Err(HpackError::BadInteger));
  assert_eq!(int::encoded_len(1, 9), Err(HpackError::BadInteger));
  assert_eq!(int::decode(&[0], 0), Err(HpackError::BadInteger));
  assert_eq!(int::decode(&[0], 9), Err(HpackError::BadInteger));
  assert_eq!(
    int::encode(1, 5, 0x01, &mut untouched),
    Err(HpackError::BadInteger)
  );
  assert!(untouched.iter().all(|&b| b == 0xaa));

  // Undersized buffer reports exact needed length without modifying destination.
  for have in 0..3 {
    let mut dst = [0xbb; 4];
    assert_eq!(
      int::encode(1337, 5, 0x20, &mut dst[..have]),
      Err(HpackError::Buffer(BufferTooSmallDetail::new(3, have)))
    );
    assert!(dst.iter().all(|&b| b == 0xbb));
  }

  // Truncated and overflowing inputs.
  assert_eq!(
    int::decode(&[], 5),
    Err(HpackError::Truncated(TruncatedDetail::new(1)))
  );
  assert_eq!(
    int::decode(&[0x1f], 5),
    Err(HpackError::Truncated(TruncatedDetail::new(1)))
  );
  assert_eq!(
    int::decode(&[0x1f, 0x80], 5),
    Err(HpackError::Truncated(TruncatedDetail::new(1)))
  );
  // Overflow past u64::MAX.
  assert_eq!(
    int::decode(
      &[
        0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
      ],
      5
    ),
    Err(HpackError::BadInteger)
  );
  // Overlong zero continuation chain past 64-bit shift bound.
  assert_eq!(
    int::decode(
      &[
        0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00
      ],
      5
    ),
    Err(HpackError::BadInteger)
  );
  // Non-minimal valid encoding within shift bound (31 encoded as 0x1f, 0x80, 0x00).
  assert_eq!(int::decode(&[0x1f, 0x80, 0x00], 5), Ok((3, 31)));
}

#[test]
fn huffman_roundtrips_all_256_bytes_and_rejects_eos_and_bad_padding() {
  let mut enc = [0u8; 1024];
  let mut dec = [0u8; 512];

  // Empty string.
  assert_eq!(huffman::encoded_len(&[]), 0);
  assert_eq!(huffman::encode(&[], &mut enc), Ok(0));
  assert_eq!(huffman::decode(&[], &mut dec), Ok(0));

  // Every single byte 0x00..=0xff individually.
  for byte in 0u8..=u8::MAX {
    let input = [byte];
    let n = huffman::encode(&input, &mut enc).unwrap();
    assert_eq!(n, huffman::encoded_len(&input));
    let m = huffman::decode(&enc[..n], &mut dec).unwrap();
    assert_eq!(&dec[..m], &input);
  }

  // All 256 byte values concatenated in one stream.
  let mut all = [0u8; 256];
  for (i, slot) in all.iter_mut().enumerate() {
    *slot = i as u8;
  }
  let n = huffman::encode(&all, &mut enc).unwrap();
  assert_eq!(n, huffman::encoded_len(&all));
  let m = huffman::decode(&enc[..n], &mut dec).unwrap();
  assert_eq!(&dec[..m], &all);

  // Known RFC 7541 Appendix C.4.1 vector: "www.example.com".
  let expected_www = [
    0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
  ];
  let n = huffman::encode(b"www.example.com", &mut enc).unwrap();
  assert_eq!(&enc[..n], &expected_www);
  let m = huffman::decode(&expected_www, &mut dec).unwrap();
  assert_eq!(&dec[..m], b"www.example.com");

  // Undersized encode destination reports the exact length, and nothing is written behind it.
  for have in 0..expected_www.len() {
    let mut dst = [0xcc; 16];
    assert_eq!(
      huffman::encode(b"www.example.com", &mut dst[..have]),
      Err(HpackError::Buffer(BufferTooSmallDetail::new(
        expected_www.len(),
        have
      )))
    );
    assert!(dst[have..].iter().all(|&b| b == 0xcc));
  }

  // Undersized decode destination reports exact needed length for valid Huffman.
  let mut tiny = [0u8; 4];
  assert_eq!(
    huffman::decode(&expected_www, &mut tiny),
    Err(HpackError::Buffer(BufferTooSmallDetail::new(15, 4)))
  );

  // EOS symbol (30 ones: 0xff 0xff 0xff 0xfc) MUST fail with HuffmanEos even on short buffer.
  assert_eq!(
    huffman::decode(&[0xff, 0xff, 0xff, 0xfc], &mut dec),
    Err(HpackError::HuffmanEos)
  );
  let mut with_eos = [0u8; 16];
  with_eos[..12].copy_from_slice(&expected_www);
  with_eos[12..16].copy_from_slice(&[0xff, 0xff, 0xff, 0xfc]);
  assert_eq!(
    huffman::decode(&with_eos, &mut tiny),
    Err(HpackError::HuffmanEos)
  );

  // Padding strictly longer than 7 bits (single 0xff byte = 8 ones) -> HuffmanPadding.
  assert_eq!(
    huffman::decode(&[0xff], &mut dec),
    Err(HpackError::HuffmanPadding)
  );
  // Non-all-ones trailing padding (e.g. '0' = 00000 followed by 000 instead of 111) -> HuffmanPadding.
  assert_eq!(
    huffman::decode(&[0x00], &mut dec),
    Err(HpackError::HuffmanPadding)
  );
  // Short decode buffer must NOT mask trailing bad padding behind BufferTooSmall.
  let mut bad_tail = [0u8; 13];
  bad_tail[..12].copy_from_slice(&expected_www);
  bad_tail[12] = 0xff;
  assert_eq!(
    huffman::decode(&bad_tail, &mut tiny),
    Err(HpackError::HuffmanPadding)
  );
}

#[test]
fn static_table_matches_rfc7541_appendix_a() {
  assert_eq!(static_table::STATIC_TABLE_LEN, 61);
  assert_eq!(static_table::entry(0), None);
  assert_eq!(static_table::entry(62), None);
  assert_eq!(
    static_table::entry(1),
    Some((b":authority".as_slice(), b"".as_slice()))
  );
  assert_eq!(
    static_table::entry(2),
    Some((b":method".as_slice(), b"GET".as_slice()))
  );
  assert_eq!(
    static_table::entry(8),
    Some((b":status".as_slice(), b"200".as_slice()))
  );
  assert_eq!(
    static_table::entry(16),
    Some((b"accept-encoding".as_slice(), b"gzip, deflate".as_slice()))
  );
  assert_eq!(
    static_table::entry(19),
    Some((b"accept".as_slice(), b"".as_slice()))
  );
  assert_eq!(
    static_table::entry(61),
    Some((b"www-authenticate".as_slice(), b"".as_slice()))
  );

  for idx in 1..=static_table::STATIC_TABLE_LEN {
    let (name, value) = static_table::entry(idx).unwrap();
    assert_eq!(static_table::find_name_value(name, value), Some(idx));
    let first = (1..=static_table::STATIC_TABLE_LEN)
      .find(|&candidate| static_table::entry(candidate).is_some_and(|(n, _)| n == name))
      .unwrap();
    assert_eq!(static_table::find_name(name), Some(first));
  }
}

#[test]
fn the_short_look_at_a_status_agrees_with_the_table() {
  for number in 0..1_000u16 {
    let digit = |unit: u16| b'0' + (number / unit % 10) as u8;
    let digits = [digit(100), digit(10), digit(1), b'0'];
    for len in 0..=digits.len() {
      let value = &digits[..len];
      assert_eq!(
        static_table::status(value).map(usize::from),
        static_table::find_name_value(b":status", value),
        "{value:?}"
      );
    }
  }
}

#[test]
fn an_entry_of_the_static_table_is_found_by_its_name_and_then_its_value() {
  for index in 1..=static_table::STATIC_TABLE_LEN {
    let (name, _) = static_table::entry(index).unwrap();
    let first = static_table::find_name(name).unwrap();
    let lowest = (1..).find(|&index| static_table::entry(index).unwrap().0 == name);
    assert_eq!(Some(first), lowest);
    // Another name with the same length, and one that is shorter.
    let mut other = [0u8; 32];
    let other = &mut other[..name.len()];
    other.copy_from_slice(name);
    for at in 0..other.len() {
      other[at] ^= 0x80;
      assert_eq!(static_table::find_name(other), None);
      other[at] ^= 0x80;
      let shorter = &name[..at];
      assert!(shorter == b"accept" || static_table::find_name(shorter).is_none());
    }
    for other in 1..=static_table::STATIC_TABLE_LEN {
      let (_, value) = static_table::entry(other).unwrap();
      assert_eq!(
        static_table::with_value(first, value),
        static_table::find_name_value(name, value)
      );
    }
    assert_eq!(static_table::with_value(first, b"another"), None);
  }
}

#[test]
fn bare_dynamic_table_fifo_eviction_wrap_and_capacity_checks() {
  // Insufficient backing slices rejected at construction.
  let mut small_bytes = [0u8; 63];
  let mut small_meta = [EntryMeta::default(); 2];
  assert_eq!(
    DynamicTable::from_buffers(64, &mut small_bytes, &mut small_meta).unwrap_err(),
    HpackError::TableCapacityExceeded
  );
  let mut ok_bytes = [0u8; 64];
  let mut tiny_meta = [EntryMeta::default(); 1];
  assert_eq!(
    DynamicTable::from_buffers(64, &mut ok_bytes, &mut tiny_meta).unwrap_err(),
    HpackError::TableCapacityExceeded
  );

  // Exact bare backing: 256 bytes, 8 entry slots.
  let mut bytes = [0u8; 256];
  let mut meta = [EntryMeta::default(); max_entries_for_size(256)];
  let mut table = DynamicTable::from_buffers(256, &mut bytes, &mut meta).unwrap();
  assert!(table.is_empty());
  assert_eq!(table.size(), 0);

  // Insert 200 entries to exercise arena compaction and ring wrap repeatedly.
  for i in 0u8..200 {
    let name = [b'h', b'-', b'0' + (i % 10)];
    let val = [b'v', b'-', i, i.wrapping_mul(3), b'x', b'y'];
    table.insert(&name, &val).unwrap();
    assert_eq!(table.get(0), Some((name.as_slice(), val.as_slice())));
    assert_eq!(table.get_hpack(62), Some((name.as_slice(), val.as_slice())));
    assert!(table.size() <= 256);
  }
  assert!(!table.is_empty());

  // RFC 7541 §4.4: entry larger than max_size empties table without error.
  let huge = [b'a'; 225];
  table.insert(b"k", &huge).unwrap();
  assert!(table.is_empty());
  assert_eq!(table.size(), 0);

  // Empty name and empty value (size 32) works cleanly.
  table.insert(b"", b"").unwrap();
  assert_eq!(table.len(), 1);
  assert_eq!(table.size(), 32);
  assert_eq!(table.get(0), Some((b"".as_slice(), b"".as_slice())));

  // Increasing max_size past backing slice rejected without mutating table.
  assert_eq!(
    table.set_max_size(512),
    Err(HpackError::TableCapacityExceeded)
  );
  assert_eq!(table.max_size(), 256);
  assert_eq!(table.len(), 1);

  // Disabled table allows max_size == 0 only.
  let mut disabled = DynamicTable::disabled();
  disabled.insert(b"a", b"b").unwrap();
  assert!(disabled.is_empty());
  assert_eq!(
    disabled.set_max_size(32),
    Err(HpackError::TableCapacityExceeded)
  );
}

#[test]
fn bare_encoder_and_decoder_roundtrip_and_atomic_buffer_checks() {
  let mut enc_bytes = [0u8; 512];
  let mut enc_meta = [EntryMeta::default(); max_entries_for_size(512)];
  let mut enc = Encoder::from_buffers(512, &mut enc_bytes, &mut enc_meta)
    .unwrap()
    .with_huffman_mode(HuffmanMode::Auto);

  let mut dec_bytes = [0u8; 512];
  let mut dec_meta = [EntryMeta::default(); max_entries_for_size(512)];
  let mut dec = Decoder::from_buffers(512, &mut dec_bytes, &mut dec_meta).unwrap();

  // Atomic buffer check on encode_field: undersized destinations leave both `out`
  // AND encoder dynamic table completely untouched!
  for have in 0..16 {
    let mut dst = [0xddu8; 32];
    let res = enc.encode_field(
      b"x-custom-header",
      b"some-value-123",
      IndexingPolicy::Index,
      &mut dst[..have],
    );
    if let Err(HpackError::Buffer(detail)) = res {
      assert!(detail.needed() > have);
      assert!(dst.iter().all(|&b| b == 0xdd));
      assert!(enc.dynamic_table().is_empty());
    } else {
      panic!("expected Buffer error for have={have}");
    }
  }

  let mut wire = [0u8; 128];
  let n1 = enc
    .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
    .unwrap();
  let n2 = enc
    .encode_field(
      b"x-custom-header",
      b"some-value-123",
      IndexingPolicy::Index,
      &mut wire[n1..],
    )
    .unwrap();
  let n3 = enc
    .encode_field(
      b"authorization",
      b"Bearer secret",
      IndexingPolicy::NeverIndex,
      &mut wire[n1 + n2..],
    )
    .unwrap();
  let total = n1 + n2 + n3;

  let mut scratch = [0u8; 128];
  let mut count = 0usize;
  dec
    .decode_into(&wire[..total], &mut scratch, |field| {
      match count {
        0 => {
          assert_eq!(field.name(), b":method");
          assert_eq!(field.value(), b"GET");
          assert!(!field.never_index());
        }
        1 => {
          assert_eq!(field.name(), b"x-custom-header");
          assert_eq!(field.value(), b"some-value-123");
          assert!(!field.never_index());
        }
        2 => {
          assert_eq!(field.name(), b"authorization");
          assert_eq!(field.value(), b"Bearer secret");
          assert!(field.never_index());
        }
        _ => panic!("unexpected field"),
      }
      count += 1;
    })
    .unwrap();
  assert_eq!(count, 3);
  assert_eq!(dec.dynamic_table().len(), 1);
  assert_eq!(
    dec.dynamic_table().get(0),
    Some((b"x-custom-header".as_slice(), b"some-value-123".as_slice()))
  );
}

#[cfg(any(feature = "alloc", feature = "std"))]
mod heap_tests {
  use std::vec::Vec;

  use super::*;
  use crate::{DEFAULT_HEADER_TABLE_SIZE, error::H2Error};

  type DecodedField = (Vec<u8>, Vec<u8>, bool);

  fn decode_all(dec: &mut Decoder<'_>, block: &[u8]) -> Result<Vec<DecodedField>, HpackError> {
    let mut out = Vec::new();
    let status = dec.decode(block, |f| {
      out.push((f.name().to_vec(), f.value().to_vec(), f.never_index()));
    })?;
    assert_eq!(status, DecodeStatus::Complete);
    Ok(out)
  }

  fn decode_status(
    dec: &mut Decoder<'_>,
    block: &[u8],
  ) -> Result<(DecodeStatus, Vec<DecodedField>), HpackError> {
    let mut out = Vec::new();
    let status = dec.decode(block, |f| {
      out.push((f.name().to_vec(), f.value().to_vec(), f.never_index()));
    })?;
    Ok((status, out))
  }

  fn from_hex(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, rem) = clean.as_chunks::<2>();
    assert!(rem.is_empty());
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
      let hi = (hi_b as char).to_digit(16).unwrap() as u8;
      let lo = (lo_b as char).to_digit(16).unwrap() as u8;
      out.push((hi << 4) | lo);
    }
    out
  }

  #[test]
  fn rfc7541_appendix_c2_representations() {
    // C.2.1: Literal Header Field with Indexing (custom-key: custom-header).
    let wire_c21 = from_hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    let fields = decode_all(&mut dec, &wire_c21).unwrap();
    assert_eq!(
      fields,
      std::vec![(b"custom-key".to_vec(), b"custom-header".to_vec(), false)]
    );
    assert_eq!(dec.dynamic_table().size(), 55);
    assert_eq!(
      dec.dynamic_table().get(0),
      Some((b"custom-key".as_slice(), b"custom-header".as_slice()))
    );

    let mut enc = Encoder::new(DEFAULT_HEADER_TABLE_SIZE).with_huffman_mode(HuffmanMode::Never);
    let mut encoded = Vec::new();
    enc
      .encode_field_vec(
        b"custom-key",
        b"custom-header",
        IndexingPolicy::Index,
        &mut encoded,
      )
      .unwrap();
    assert_eq!(encoded, wire_c21);

    // C.2.2: Literal Header Field without Indexing (:path: /sample/path).
    let wire_c22 = from_hex("040c 2f73 616d 706c 652f 7061 7468");
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    let fields = decode_all(&mut dec, &wire_c22).unwrap();
    assert_eq!(
      fields,
      std::vec![(b":path".to_vec(), b"/sample/path".to_vec(), false)]
    );
    assert!(dec.dynamic_table().is_empty());

    let mut enc = Encoder::new(DEFAULT_HEADER_TABLE_SIZE).with_huffman_mode(HuffmanMode::Never);
    encoded.clear();
    enc
      .encode_field_vec(
        b":path",
        b"/sample/path",
        IndexingPolicy::WithoutIndexing,
        &mut encoded,
      )
      .unwrap();
    assert_eq!(encoded, wire_c22);

    // C.2.3: Literal Header Field Never Indexed (password: secret).
    let wire_c23 = from_hex("1008 7061 7373 776f 7264 0673 6563 7265 74");
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    let fields = decode_all(&mut dec, &wire_c23).unwrap();
    assert_eq!(
      fields,
      std::vec![(b"password".to_vec(), b"secret".to_vec(), true)]
    );
    assert!(dec.dynamic_table().is_empty());

    let mut enc = Encoder::new(DEFAULT_HEADER_TABLE_SIZE).with_huffman_mode(HuffmanMode::Never);
    encoded.clear();
    enc
      .encode_field_vec(
        b"password",
        b"secret",
        IndexingPolicy::NeverIndex,
        &mut encoded,
      )
      .unwrap();
    assert_eq!(encoded, wire_c23);

    // C.2.4: Indexed Header Field (:method: GET).
    let wire_c24 = from_hex("82");
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    let fields = decode_all(&mut dec, &wire_c24).unwrap();
    assert_eq!(
      fields,
      std::vec![(b":method".to_vec(), b"GET".to_vec(), false)]
    );
  }

  #[test]
  fn rfc7541_appendix_c3_requests_without_huffman() {
    let mut enc = Encoder::new(DEFAULT_HEADER_TABLE_SIZE).with_huffman_mode(HuffmanMode::Never);
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);

    // C.3.1 First Request.
    let expected_1 = from_hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
    let req_1: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":scheme", b"http", IndexingPolicy::Index),
      (b":path", b"/", IndexingPolicy::Index),
      (b":authority", b"www.example.com", IndexingPolicy::Index),
    ];
    let mut wire = Vec::new();
    enc.encode_block(req_1.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_1);
    let got_1 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_1.len(), 4);
    assert_eq!(dec.dynamic_table().size(), 57);
    assert_eq!(enc.dynamic_table().size(), 57);

    // C.3.2 Second Request.
    let expected_2 = from_hex("8286 84be 5808 6e6f 2d63 6163 6865");
    let req_2: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":scheme", b"http", IndexingPolicy::Index),
      (b":path", b"/", IndexingPolicy::Index),
      (b":authority", b"www.example.com", IndexingPolicy::Index),
      (b"cache-control", b"no-cache", IndexingPolicy::Index),
    ];
    wire.clear();
    enc.encode_block(req_2.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_2);
    let got_2 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_2.len(), 5);
    assert_eq!(dec.dynamic_table().size(), 110);

    // C.3.3 Third Request.
    let expected_3 =
      from_hex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65");
    let req_3: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":scheme", b"https", IndexingPolicy::Index),
      (b":path", b"/index.html", IndexingPolicy::Index),
      (b":authority", b"www.example.com", IndexingPolicy::Index),
      (b"custom-key", b"custom-value", IndexingPolicy::Index),
    ];
    wire.clear();
    enc.encode_block(req_3.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_3);
    let got_3 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_3.len(), 5);
    assert_eq!(dec.dynamic_table().size(), 164);
    assert_eq!(
      dec.dynamic_table().get(0),
      Some((b"custom-key".as_slice(), b"custom-value".as_slice()))
    );
    assert_eq!(
      dec.dynamic_table().get(1),
      Some((b"cache-control".as_slice(), b"no-cache".as_slice()))
    );
    assert_eq!(
      dec.dynamic_table().get(2),
      Some((b":authority".as_slice(), b"www.example.com".as_slice()))
    );
  }

  #[test]
  fn rfc7541_appendix_c4_requests_with_huffman() {
    let mut enc = Encoder::new(DEFAULT_HEADER_TABLE_SIZE).with_huffman_mode(HuffmanMode::Always);
    let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);

    // C.4.1 First Request.
    let expected_1 = from_hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
    let req_1: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":scheme", b"http", IndexingPolicy::Index),
      (b":path", b"/", IndexingPolicy::Index),
      (b":authority", b"www.example.com", IndexingPolicy::Index),
    ];
    let mut wire = Vec::new();
    enc.encode_block(req_1.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_1);
    let got_1 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_1[3].1, b"www.example.com");
    assert_eq!(dec.dynamic_table().size(), 57);

    // C.4.2 Second Request.
    let expected_2 = from_hex("8286 84be 5886 a8eb 1064 9cbf");
    let req_2: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":scheme", b"http", IndexingPolicy::Index),
      (b":path", b"/", IndexingPolicy::Index),
      (b":authority", b"www.example.com", IndexingPolicy::Index),
      (b"cache-control", b"no-cache", IndexingPolicy::Index),
    ];
    wire.clear();
    enc.encode_block(req_2.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_2);
    let got_2 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_2[4].1, b"no-cache");
    assert_eq!(dec.dynamic_table().size(), 110);

    // C.4.3 Third Request.
    let expected_3 = from_hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
    let req_3: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":method", b"GET", IndexingPolicy::Index),
      (b":scheme", b"https", IndexingPolicy::Index),
      (b":path", b"/index.html", IndexingPolicy::Index),
      (b":authority", b"www.example.com", IndexingPolicy::Index),
      (b"custom-key", b"custom-value", IndexingPolicy::Index),
    ];
    wire.clear();
    enc.encode_block(req_3.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_3);
    let got_3 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_3[4].0, b"custom-key");
    assert_eq!(got_3[4].1, b"custom-value");
    assert_eq!(dec.dynamic_table().size(), 164);
  }

  #[test]
  fn rfc7541_appendix_c5_responses_without_huffman() {
    let mut enc = Encoder::new(256).with_huffman_mode(HuffmanMode::Never);
    let mut dec = Decoder::new(256);
    // RFC 7541 Appendix C.5 assumes both endpoints start pre-negotiated at 256 octets.
    let mut init_upd = [0u8; 4];
    let n = enc.flush_table_size_updates(&mut init_upd).unwrap();
    decode_all(&mut dec, &init_upd[..n]).unwrap();

    // C.5.1 First Response.
    let expected_1 = from_hex(
      "4803 3330 3258 0770 7269 7661 7465 611d \
       4d6f 6e2c 2032 3120 4f63 7420 3230 3133 \
       2032 303a 3133 3a32 3120 474d 546e 1768 \
       7474 7073 3a2f 2f77 7777 2e65 7861 6d70 \
       6c65 2e63 6f6d",
    );
    let resp_1: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":status", b"302", IndexingPolicy::Index),
      (b"cache-control", b"private", IndexingPolicy::Index),
      (
        b"date",
        b"Mon, 21 Oct 2013 20:13:21 GMT",
        IndexingPolicy::Index,
      ),
      (
        b"location",
        b"https://www.example.com",
        IndexingPolicy::Index,
      ),
    ];
    let mut wire = Vec::new();
    enc.encode_block(resp_1.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_1);
    let got_1 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_1.len(), 4);
    assert_eq!(dec.dynamic_table().size(), 222);

    // C.5.2 Second Response.
    let expected_2 = from_hex("4803 3330 37c1 c0bf");
    let resp_2: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":status", b"307", IndexingPolicy::Index),
      (b"cache-control", b"private", IndexingPolicy::Index),
      (
        b"date",
        b"Mon, 21 Oct 2013 20:13:21 GMT",
        IndexingPolicy::Index,
      ),
      (
        b"location",
        b"https://www.example.com",
        IndexingPolicy::Index,
      ),
    ];
    wire.clear();
    enc.encode_block(resp_2.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_2);
    let got_2 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_2[0].1, b"307");
    assert_eq!(dec.dynamic_table().size(), 222);

    // C.5.3 Third Response.
    let expected_3 = from_hex(
      "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 \
       3230 3133 2032 303a 3133 3a32 3220 474d \
       54c0 5a04 677a 6970 7738 666f 6f3d 4153 \
       444a 4b48 514b 425a 584f 5157 454f 5049 \
       5541 5851 5745 4f49 553b 206d 6178 2d61 \
       6765 3d33 3630 303b 2076 6572 7369 6f6e \
       3d31",
    );
    let resp_3: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":status", b"200", IndexingPolicy::Index),
      (b"cache-control", b"private", IndexingPolicy::Index),
      (
        b"date",
        b"Mon, 21 Oct 2013 20:13:22 GMT",
        IndexingPolicy::Index,
      ),
      (
        b"location",
        b"https://www.example.com",
        IndexingPolicy::Index,
      ),
      (b"content-encoding", b"gzip", IndexingPolicy::Index),
      (
        b"set-cookie",
        b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        IndexingPolicy::Index,
      ),
    ];
    wire.clear();
    enc.encode_block(resp_3.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_3);
    let got_3 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_3.len(), 6);
    assert_eq!(dec.dynamic_table().size(), 215);
    assert_eq!(dec.dynamic_table().len(), 3);
  }

  #[test]
  fn rfc7541_appendix_c6_responses_with_huffman() {
    let mut enc = Encoder::new(256).with_huffman_mode(HuffmanMode::Always);
    let mut dec = Decoder::new(256);
    // RFC 7541 Appendix C.6 assumes both endpoints start pre-negotiated at 256 octets.
    let mut init_upd = [0u8; 4];
    let n = enc.flush_table_size_updates(&mut init_upd).unwrap();
    decode_all(&mut dec, &init_upd[..n]).unwrap();

    // C.6.1 First Response.
    let expected_1 = from_hex(
      "4882 6402 5885 aec3 771a 4b61 96d0 7abe \
       9410 54d4 44a8 2005 9504 0b81 66e0 82a6 \
       2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 \
       e9ae 82ae 43d3",
    );
    let resp_1: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":status", b"302", IndexingPolicy::Index),
      (b"cache-control", b"private", IndexingPolicy::Index),
      (
        b"date",
        b"Mon, 21 Oct 2013 20:13:21 GMT",
        IndexingPolicy::Index,
      ),
      (
        b"location",
        b"https://www.example.com",
        IndexingPolicy::Index,
      ),
    ];
    let mut wire = Vec::new();
    enc.encode_block(resp_1.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_1);
    let got_1 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_1[2].1, b"Mon, 21 Oct 2013 20:13:21 GMT");
    assert_eq!(dec.dynamic_table().size(), 222);

    // C.6.2 Second Response.
    let expected_2 = from_hex("4883 640e ffc1 c0bf");
    let resp_2: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":status", b"307", IndexingPolicy::Index),
      (b"cache-control", b"private", IndexingPolicy::Index),
      (
        b"date",
        b"Mon, 21 Oct 2013 20:13:21 GMT",
        IndexingPolicy::Index,
      ),
      (
        b"location",
        b"https://www.example.com",
        IndexingPolicy::Index,
      ),
    ];
    wire.clear();
    enc.encode_block(resp_2.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_2);
    let got_2 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(got_2[0].1, b"307");
    assert_eq!(dec.dynamic_table().size(), 222);

    // C.6.3 Third Response.
    let expected_3 = from_hex(
      "88c1 6196 d07a be94 1054 d444 a820 0595 \
       040b 8166 e084 a62d 1bff c05a 839b d9ab \
       77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b \
       3960 d5af 2708 7f36 72c1 ab27 0fb5 291f \
       9587 3160 65c0 03ed 4ee5 b106 3d50 07",
    );
    let resp_3: &[(&[u8], &[u8], IndexingPolicy)] = &[
      (b":status", b"200", IndexingPolicy::Index),
      (b"cache-control", b"private", IndexingPolicy::Index),
      (
        b"date",
        b"Mon, 21 Oct 2013 20:13:22 GMT",
        IndexingPolicy::Index,
      ),
      (
        b"location",
        b"https://www.example.com",
        IndexingPolicy::Index,
      ),
      (b"content-encoding", b"gzip", IndexingPolicy::Index),
      (
        b"set-cookie",
        b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        IndexingPolicy::Index,
      ),
    ];
    wire.clear();
    enc.encode_block(resp_3.iter().copied(), &mut wire).unwrap();
    assert_eq!(wire, expected_3);
    let got_3 = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(
      got_3[5].1,
      b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
    );
    assert_eq!(dec.dynamic_table().size(), 215);
  }

  #[test]
  fn rfc7541_dynamic_table_size_update_rules() {
    let mut enc = Encoder::new(4096);
    let mut dec = Decoder::new(4096);

    // Seed an entry in both tables.
    let mut wire = Vec::new();
    enc
      .encode_field_vec(b"x-seed", b"value-one", IndexingPolicy::Index, &mut wire)
      .unwrap();
    decode_all(&mut dec, &wire).unwrap();
    assert_eq!(dec.dynamic_table().len(), 1);

    // Shrink 4096 -> 128 -> 256 before next block: RFC 7541 §4.2 emits BOTH 128 and 256!
    enc.set_max_table_size(128).unwrap();
    enc.set_max_table_size(256).unwrap();
    dec.set_protocol_max_size(128).unwrap();
    dec.set_protocol_max_size(256).unwrap();

    wire.clear();
    enc
      .encode_field_vec(b"x-next", b"value-two", IndexingPolicy::Index, &mut wire)
      .unwrap();
    let fields = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(
      fields,
      std::vec![(b"x-next".to_vec(), b"value-two".to_vec(), false)]
    );
    assert_eq!(dec.dynamic_table().max_size(), 256);

    // Missing required size update after protocol limit reduction -> InvalidTableSizeUpdate.
    let mut err_dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    err_dec.set_protocol_max_size(64).unwrap();
    assert_eq!(
      decode_all(&mut err_dec, &[0x82]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    assert!(err_dec.is_invalidated());
    let mut err_dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    err_dec.set_protocol_max_size(64).unwrap();
    assert_eq!(
      decode_all(&mut err_dec, &[]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    assert!(err_dec.is_invalidated());
    // Size update above protocol_max_size -> InvalidTableSizeUpdate.
    let mut bad_upd = [0u8; 4];
    let n = int::encode(65, 5, 0x20, &mut bad_upd).unwrap();
    let mut err_dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    err_dec.set_protocol_max_size(64).unwrap();
    assert_eq!(
      decode_all(&mut err_dec, &bad_upd[..n]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    assert!(err_dec.is_invalidated());
    // Valid size update to 64 clears pending requirement.
    dec.set_protocol_max_size(64).unwrap();
    let n = int::encode(64, 5, 0x20, &mut bad_upd).unwrap();
    decode_all(&mut dec, &bad_upd[..n]).unwrap();
    assert_eq!(dec.dynamic_table().max_size(), 64);

    // Size update appearing AFTER a header field -> InvalidTableSizeUpdate (RFC 7541 §6.3).
    let mut after_dec = Decoder::new(64);
    assert_eq!(
      decode_all(&mut after_dec, &[0x20, 0x82, 0x20]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    assert!(after_dec.is_invalidated());

    // Voluntary peer shrink (0) followed by local reduction (64 -> 32) needs no update.
    decode_all(&mut dec, &[0x20]).unwrap();
    assert_eq!(dec.dynamic_table().max_size(), 0);
    dec.set_protocol_max_size(32).unwrap();
    assert_eq!(
      decode_all(&mut dec, &[0x82]).unwrap(),
      std::vec![(b":method".to_vec(), b"GET".to_vec(), false)]
    );

    // RFC 9113 §4.3.1: after 4096 -> 0 -> 4096, the VERY FIRST update MUST satisfy <= 0;
    // a later `0x20` MUST NOT conceal an invalid first update `0x21` (size 1).
    let mut strict_err = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    strict_err.set_protocol_max_size(0).unwrap();
    strict_err
      .set_protocol_max_size(DEFAULT_HEADER_TABLE_SIZE)
      .unwrap();
    assert_eq!(
      decode_all(&mut strict_err, &[0x21, 0x20, 0x82]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    assert!(strict_err.is_invalidated());
    assert_eq!(
      strict_err.dynamic_table().max_size(),
      DEFAULT_HEADER_TABLE_SIZE
    );
    // Compliant first update (0x20) followed by growth back to 4096 succeeds.
    let mut strict_dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    strict_dec.set_protocol_max_size(0).unwrap();
    strict_dec
      .set_protocol_max_size(DEFAULT_HEADER_TABLE_SIZE)
      .unwrap();
    let mut compliant = std::vec![0x20u8];
    let mut grow_buf = [0u8; 4];
    let n = int::encode(u64::from(DEFAULT_HEADER_TABLE_SIZE), 5, 0x20, &mut grow_buf).unwrap();
    compliant.extend_from_slice(&grow_buf[..n]);
    compliant.push(0x82);
    assert_eq!(
      decode_all(&mut strict_dec, &compliant).unwrap(),
      std::vec![(b":method".to_vec(), b"GET".to_vec(), false)]
    );
    assert_eq!(
      strict_dec.dynamic_table().max_size(),
      DEFAULT_HEADER_TABLE_SIZE
    );

    // Zero-capacity encoders (disabled, new(0), from_buffers(0, ..)) MUST emit initial
    // 0x20 reduction when peer reduces 4096 -> 0 (RFC 9113 §4.3.1).
    let mut wire = [0u8; 16];
    let mut e_dis = Encoder::disabled();
    e_dis.set_peer_max_table_size(0).unwrap();
    let n = e_dis
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x20, 0x82]);

    let mut e_zero = Encoder::new(0);
    e_zero.set_peer_max_table_size(0).unwrap();
    let n = e_zero
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x20, 0x82]);

    let mut empty_b = [0u8; 0];
    let mut empty_m: [EntryMeta; 0] = [];
    let mut e_bare = Encoder::from_buffers(0, &mut empty_b, &mut empty_m).unwrap();
    e_bare.set_peer_max_table_size(0).unwrap();
    let n = e_bare
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x20, 0x82]);

    let mut peer_dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE);
    peer_dec.set_protocol_max_size(0).unwrap();
    assert_eq!(
      decode_all(&mut peer_dec, &wire[..n]).unwrap(),
      std::vec![(b":method".to_vec(), b"GET".to_vec(), false)]
    );

    // Zero-capacity decoders (new(0), disabled, from_buffers(0, ..)) start at HTTP/2
    // wire size 4096 and MUST reject `82` without an initial `20` reduction even after
    // explicit `set_protocol_max_size(0)` (RFC 9113 §4.3.1).
    let mut d_zero_err = Decoder::new(0);
    d_zero_err.set_protocol_max_size(0).unwrap();
    assert_eq!(
      decode_all(&mut d_zero_err, &[0x82]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    let mut d_zero = Decoder::new(0);
    d_zero.set_protocol_max_size(0).unwrap();
    assert_eq!(decode_all(&mut d_zero, &[0x20, 0x82]).unwrap().len(), 1);

    let mut d_dis_err = Decoder::disabled();
    d_dis_err.set_protocol_max_size(0).unwrap();
    assert_eq!(
      decode_all(&mut d_dis_err, &[0x82]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    let mut d_dis = Decoder::disabled();
    d_dis.set_protocol_max_size(0).unwrap();
    assert_eq!(decode_all(&mut d_dis, &[0x20, 0x82]).unwrap().len(), 1);

    let mut d_bare_err = Decoder::from_buffers(0, &mut empty_b, &mut empty_m).unwrap();
    d_bare_err.set_protocol_max_size(0).unwrap();
    assert_eq!(
      decode_all(&mut d_bare_err, &[0x82]),
      Err(HpackError::InvalidTableSizeUpdate)
    );
    let mut d_bare = Decoder::from_buffers(0, &mut empty_b, &mut empty_m).unwrap();
    d_bare.set_protocol_max_size(0).unwrap();
    assert_eq!(decode_all(&mut d_bare, &[0x20, 0x82]).unwrap().len(), 1);

    // Decoder::new(8192) MUST keep active wire size at 4096 until peer sends an update
    // raising it: two 2,049-byte entries evict the older one at 4096, so index 63 fails.
    let mut d_big_err = Decoder::new(8192);
    let mut e_default =
      Encoder::new(DEFAULT_HEADER_TABLE_SIZE).with_huffman_mode(HuffmanMode::Never);
    let big_val = std::vec![b'a'; 2048];
    let mut block_two = Vec::new();
    e_default
      .encode_field_vec(b"x", &big_val, IndexingPolicy::Index, &mut block_two)
      .unwrap();
    e_default
      .encode_field_vec(b"y", &big_val, IndexingPolicy::Index, &mut block_two)
      .unwrap();
    decode_all(&mut d_big_err, &block_two).unwrap();
    assert_eq!(d_big_err.dynamic_table().len(), 1);
    assert_eq!(
      decode_all(&mut d_big_err, &[0xbf]),
      Err(HpackError::InvalidIndex)
    );
    assert!(d_big_err.is_invalidated());

    // Encoder::new(8192) and from_buffers(8192, ..) MUST NOT emit an 8192 size update
    // before peer advertises SETTINGS_HEADER_TABLE_SIZE >= 8192 (RFC 7541 §4.2).
    let mut e_big = Encoder::new(8192);
    let n = e_big
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x82]);
    // Once peer advertises 8192, Encoder emits the deferred 8192 update.
    e_big.set_peer_max_table_size(8192).unwrap();
    let n = e_big
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x3f, 0xe1, 0x3f, 0x82]);
    // And a valid Decoder::new(8192) accepts that update and grows its active table to 8192!
    let mut d_big = Decoder::new(8192);
    decode_all(&mut d_big, &block_two).unwrap();
    decode_all(&mut d_big, &wire[..n]).unwrap();
    assert_eq!(d_big.dynamic_table().max_size(), 8192);

    let mut big_b = std::vec![0u8; 8192];
    let mut big_m = std::vec![EntryMeta::default(); max_entries_for_size(8192)];
    let mut e_big_bare = Encoder::from_buffers(8192, &mut big_b, &mut big_m).unwrap();
    let n = e_big_bare
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x82]);
  }

  #[test]
  fn rfc7541_self_evicting_dynamic_name_reference() {
    // Table max_size = 64.
    // Entry 1: "x-long-name" (11) + "a" (1) + 32 = 44 bytes (fits in 64, at index 62).
    // Entry 2: references index 62's name ("x-long-name", 11) with value "bbbbbbbbbbbbbbbbbbbb" (20)
    // -> size = 11 + 20 + 32 = 63 bytes (fits in 64, but EVICTS entry 1 before inserting!).
    let mut dec = Decoder::new(64);
    let mut enc = Encoder::new(64).with_huffman_mode(HuffmanMode::Never);

    let mut wire = Vec::new();
    enc
      .encode_field_vec(b"x-long-name", b"a", IndexingPolicy::Index, &mut wire)
      .unwrap();
    enc
      .encode_field_vec(
        b"x-long-name",
        b"bbbbbbbbbbbbbbbbbbbb",
        IndexingPolicy::Index,
        &mut wire,
      )
      .unwrap();

    let got = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(
      got,
      std::vec![
        (b"x-long-name".to_vec(), b"a".to_vec(), false),
        (
          b"x-long-name".to_vec(),
          b"bbbbbbbbbbbbbbbbbbbb".to_vec(),
          false
        ),
      ]
    );
    assert_eq!(dec.dynamic_table().len(), 1);
    assert_eq!(
      dec.dynamic_table().get(0),
      Some((
        b"x-long-name".as_slice(),
        b"bbbbbbbbbbbbbbbbbbbb".as_slice()
      ))
    );
  }

  #[test]
  fn hpack_bomb_and_invalid_index_guards() {
    // Index 0 and out-of-range dynamic index rejected with InvalidIndex -> CompressionError,
    // and each error latches the decoder as invalidated.
    let mut dec0 = Decoder::new(4096);
    assert_eq!(
      decode_all(&mut dec0, &[0x80]),
      Err(HpackError::InvalidIndex)
    );
    assert_eq!(HpackError::InvalidIndex.to_h2(), H2Error::CompressionError);
    assert!(dec0.is_invalidated());
    assert_eq!(
      decode_all(&mut dec0, &[0x82]),
      Err(HpackError::DecoderInvalidated)
    );
    let mut dec_oob = Decoder::new(4096);
    assert_eq!(
      decode_all(&mut dec_oob, &[0xbe]),
      Err(HpackError::InvalidIndex)
    );
    assert!(dec_oob.is_invalidated());

    // HPACK bomb: insert one ~4000-byte entry, then repeat 1-byte indexed ref 0xbe 32 times
    // (~128 KiB decoded from 32 wire bytes) against a 64 KiB max_header_list_size cap.
    // Returns DecodeStatus::HeaderListTooLarge without invalidating the decoder.
    let mut dec = Decoder::new(4096).with_max_header_list_size(Some(65_536));
    let mut enc = Encoder::new(4096).with_huffman_mode(HuffmanMode::Never);
    let big_val = std::vec![b'a'; 3900];
    let mut seed = Vec::new();
    enc
      .encode_field_vec(b"x-bomb", &big_val, IndexingPolicy::Index, &mut seed)
      .unwrap();
    decode_all(&mut dec, &seed).unwrap();

    let bomb_block = std::vec![0xbeu8; 32];
    let (status, delivered) = decode_status(&mut dec, &bomb_block).unwrap();
    assert!(status.is_header_list_too_large());
    assert!(!dec.is_invalidated());
    assert!(delivered.len() < 32);
    // Subsequent valid block decodes cleanly because the table stayed in sync.
    assert_eq!(decode_all(&mut dec, &[0xbe]).unwrap().len(), 1);

    // Oversized Huffman literal reports HeaderListTooLarge without unbounded scratch,
    // while malformed Huffman EOS inside an oversized field still reports HuffmanEos!
    let mut dec = Decoder::new(4096).with_max_header_list_size(Some(64));
    let mut huff_big = std::vec![0x00u8, 0x01, b'k']; // literal name "k"
    // Encode 40 bytes of 'a' with Huffman -> 25 bytes encoded, decoded 40 + 1 + 32 = 73 > 64.
    let mut val_enc = [0u8; 64];
    let n = huffman::encode(&[b'a'; 40], &mut val_enc).unwrap();
    huff_big.push(0x80 | (n as u8));
    huff_big.extend_from_slice(&val_enc[..n]);
    let (st, got) = decode_status(&mut dec, &huff_big).unwrap();
    assert_eq!(st, DecodeStatus::HeaderListTooLarge(73));
    assert!(got.is_empty());
    assert!(!dec.is_invalidated());

    // Append EOS inside value past the 64-byte limit -> wire HuffmanEos MUST still win!
    let mut huff_eos = std::vec![0x00u8, 0x01, b'k'];
    huff_eos.push(0x80 | ((n + 4) as u8));
    huff_eos.extend_from_slice(&val_enc[..n]);
    huff_eos.extend_from_slice(&[0xff, 0xff, 0xff, 0xfc]);
    assert_eq!(
      decode_status(&mut dec, &huff_eos),
      Err(HpackError::HuffmanEos)
    );
    assert!(dec.is_invalidated());

    // Oversized Huffman name MUST still validate trailing value framing and Huffman
    // padding consistently across both heap decode and bare decode_into!
    let mut d = Decoder::new(4096).with_max_header_list_size(Some(32));
    assert_eq!(
      decode_status(&mut d, &[0x00, 0x81, 0x1f, 0x81, 0xff]),
      Err(HpackError::HuffmanPadding)
    );
    let mut d = Decoder::new(4096).with_max_header_list_size(Some(32));
    assert_eq!(
      decode_status(&mut d, &[0x00, 0x81, 0x1f]),
      Err(HpackError::Truncated(TruncatedDetail::new(1)))
    );
    let mut d = Decoder::new(4096).with_max_header_list_size(Some(32));
    assert_eq!(
      decode_status(&mut d, &[0x00, 0x81, 0x1f, 0x01, b'x']),
      Ok((DecodeStatus::HeaderListTooLarge(34), Vec::new()))
    );
    let mut fixed_scratch = [0u8; 0];
    let make_bare_32 = || {
      let mut b = Decoder::disabled().with_max_header_list_size(Some(32));
      b.decode_into(&[0x20], &mut [], |_| {}).unwrap();
      b
    };
    assert_eq!(
      make_bare_32().decode_into(&[0x00, 0x81, 0x1f, 0x81, 0xff], &mut fixed_scratch, |_| {}),
      Err(HpackError::HuffmanPadding)
    );
    assert_eq!(
      make_bare_32().decode_into(&[0x00, 0x81, 0x1f], &mut fixed_scratch, |_| {}),
      Err(HpackError::Truncated(TruncatedDetail::new(1)))
    );
    assert_eq!(
      make_bare_32().decode_into(&[0x00, 0x81, 0x1f, 0x01, b'x'], &mut fixed_scratch, |_| {}),
      Ok(DecodeStatus::HeaderListTooLarge(34))
    );

    // Default 64 KiB cap with empty fixed scratch: malformed/truncated values MUST
    // still win over BufferTooSmall, and valid pairs report exact combined scratch needed!
    let make_bare_def = || {
      let mut b = Decoder::disabled();
      b.decode_into(&[0x20], &mut [], |_| {}).unwrap();
      b
    };
    assert_eq!(
      make_bare_def().decode_into(&[0x00, 0x81, 0x1f, 0x81, 0xff], &mut fixed_scratch, |_| {}),
      Err(HpackError::HuffmanPadding)
    );
    assert_eq!(
      make_bare_def().decode_into(&[0x00, 0x81, 0x1f], &mut fixed_scratch, |_| {}),
      Err(HpackError::Truncated(TruncatedDetail::new(1)))
    );
    let mut bare_buf_err = make_bare_def();
    assert_eq!(
      bare_buf_err.decode_into(&[0x00, 0x81, 0x1f, 0x81, 0x1f], &mut fixed_scratch, |_| {}),
      Err(HpackError::Buffer(BufferTooSmallDetail::new(2, 0)))
    );
    assert!(bare_buf_err.is_invalidated());
    let mut ok_scratch = [0u8; 2];
    assert_eq!(
      bare_buf_err.decode_into(&[0x82], &mut ok_scratch, |_| {}),
      Err(HpackError::DecoderInvalidated)
    );
    let mut bare_ok = make_bare_def();
    assert_eq!(
      bare_ok
        .decode_into(&[0x00, 0x81, 0x1f, 0x81, 0x1f], &mut ok_scratch, |f| {
          assert_eq!(f.name(), b"a");
          assert_eq!(f.value(), b"a");
        })
        .unwrap(),
      DecodeStatus::Complete
    );

    // Dynamic-name copy on empty fixed scratch MUST also validate malformed/truncated values first.
    let make_dyn_dec = || {
      let mut d = Decoder::new(4096);
      d.decode_into(&[0x40, 0x01, b'a', 0x01, b'b'], &mut [], |_| {})
        .unwrap();
      d
    };
    assert_eq!(
      make_dyn_dec().decode_into(&[0x7e, 0x81, 0xff], &mut fixed_scratch, |_| {}),
      Err(HpackError::HuffmanPadding)
    );
    assert_eq!(
      make_dyn_dec().decode_into(&[0x7e], &mut fixed_scratch, |_| {}),
      Err(HpackError::Truncated(TruncatedDetail::new(1)))
    );
  }

  #[test]
  fn decoder_latches_invalidated_after_any_error() {
    // After any Err from decode or decode_into, later calls fail with
    // DecoderInvalidated instead of returning Ok with a desynchronized table.
    let mut dec = Decoder::new(4096);
    assert!(!dec.is_invalidated());
    assert_eq!(
      decode_status(&mut dec, &[0x40, 0x01, b'a', 0x01, b'b', 0x80]),
      Err(HpackError::InvalidIndex)
    );
    assert!(dec.is_invalidated());
    assert_eq!(
      decode_status(&mut dec, &[0xbe]),
      Err(HpackError::DecoderInvalidated)
    );
    assert_eq!(
      dec.set_protocol_max_size(2048),
      Err(HpackError::DecoderInvalidated)
    );

    let mut bare = Decoder::new(4096);
    let mut tiny = [0u8; 0];
    assert_eq!(
      bare.decode_into(&[0x40, 0x01, b'a', 0x81, 0x1f], &mut tiny, |_| {}),
      Err(HpackError::Buffer(BufferTooSmallDetail::new(1, 0)))
    );
    assert!(bare.is_invalidated());
    let mut big = [0u8; 64];
    assert_eq!(
      bare.decode_into(&[0x82], &mut big, |_| {}),
      Err(HpackError::DecoderInvalidated)
    );
  }

  #[test]
  fn header_list_over_limit_keeps_dynamic_table_synced_for_next_block() {
    // Stream 1 inserts `x-user: alice` (43B) then `x-big: <80B>` (117B ->
    // total 160 > 150). Decoding finishes without delivering `x-big`, inserts
    // `x-big` at index 62, does not invalidate the decoder, and block 2 reads
    // index 62 cleanly.
    let mut enc = Encoder::new(4096);
    let mut dec = Decoder::new(4096).with_max_header_list_size(Some(150));
    let big_val = std::vec![b'z'; 80];
    let mut block1 = Vec::new();
    enc
      .encode_field_vec(b"x-user", b"alice", IndexingPolicy::Index, &mut block1)
      .unwrap();
    enc
      .encode_field_vec(b"x-big", &big_val, IndexingPolicy::Index, &mut block1)
      .unwrap();
    let (status, delivered) = decode_status(&mut dec, &block1).unwrap();
    assert_eq!(status, DecodeStatus::HeaderListTooLarge(160));
    assert!(!dec.is_invalidated());
    assert_eq!(
      delivered,
      std::vec![(b"x-user".to_vec(), b"alice".to_vec(), false)]
    );

    // Block 2 references index 62 (`x-big`), proving the dynamic table stayed synchronized.
    let fields2 = decode_all(&mut dec, &[0xbe]).unwrap();
    assert_eq!(fields2, std::vec![(b"x-big".to_vec(), big_val, false)]);

    // Oversized incremental-indexing entry larger than table max_size (158 > 128)
    // clears the table per RFC 7541 §4.4 even when already past max_header_list_size
    // (total 194, within the 4x overrun cap 256).
    let mut dec_small = Decoder::new(128).with_max_header_list_size(Some(64));
    dec_small.decode(&[0x3f, 0x61], |_| {}).unwrap(); // size update -> 128
    let mut clear_block = Vec::new();
    let mut enc_small = Encoder::new(4096).with_huffman_mode(HuffmanMode::Never);
    enc_small
      .encode_field_vec(b"x-a", b"1", IndexingPolicy::Index, &mut clear_block)
      .unwrap();
    enc_small
      .encode_field_vec(
        b"x-huge",
        &[b'q'; 120],
        IndexingPolicy::Index,
        &mut clear_block,
      )
      .unwrap();
    let (st, _) = decode_status(&mut dec_small, &clear_block).unwrap();
    assert_eq!(st, DecodeStatus::HeaderListTooLarge(194));
    assert!(!dec_small.is_invalidated());
    assert!(dec_small.dynamic_table().is_empty());

    // Beyond 4x max_header_list_size (274 > 4 * 64), decoding stops immediately
    // with HeaderListOverrun (-> ENHANCE_YOUR_CALM) and latches invalidated.
    let mut dec_overrun = Decoder::new(128).with_max_header_list_size(Some(64));
    dec_overrun.decode(&[0x3f, 0x61], |_| {}).unwrap();
    let mut overrun_block = Vec::new();
    let mut enc_overrun = Encoder::new(4096).with_huffman_mode(HuffmanMode::Never);
    enc_overrun
      .encode_field_vec(b"x-a", b"1", IndexingPolicy::Index, &mut overrun_block)
      .unwrap();
    enc_overrun
      .encode_field_vec(
        b"x-huge",
        &[b'q'; 200],
        IndexingPolicy::Index,
        &mut overrun_block,
      )
      .unwrap();
    assert_eq!(
      decode_status(&mut dec_overrun, &overrun_block),
      Err(HpackError::HeaderListOverrun)
    );
    assert_eq!(
      HpackError::HeaderListOverrun.to_h2(),
      H2Error::EnhanceYourCalm
    );
    assert!(dec_overrun.is_invalidated());
  }

  #[test]
  fn heap_dynamic_table_capacity_bounds_and_gradual_shrink() {
    // Exact growth bound: at max_size = 300, six 100-byte insertions must never allocate > 600 bytes.
    let mut small = DynamicTable::new(300);
    let payload = [b'x'; 50];
    for _ in 0..6 {
      small.insert(&payload, &payload).unwrap();
    }
    let (bytes_cap, meta_cap) = small.capacities();
    assert!(
      bytes_cap <= 600,
      "bytes_cap={bytes_cap} exceeded 2*max_size=600"
    );
    assert!(meta_cap <= max_entries_for_size(300));
    // Going to 0 gives both allocations back.
    small.set_max_size(0).unwrap();
    assert_eq!(small.capacities(), (0, 0));

    // Steady-state amortized FIFO replacement at 4096.
    let mut table = DynamicTable::new(DEFAULT_HEADER_TABLE_SIZE);
    for i in 0u32..1000 {
      let [b0, b1, b2, b3] = i.to_be_bytes();
      let name = [b'x', b'-', b'h', b'0' + (b3 % 10), b'0' + (b2 % 10)];
      let val = [b'v', b'a', b'l', b'-', b0, b1, b2, b3];
      table.insert(&name, &val).unwrap();
      assert!(table.size() <= DEFAULT_HEADER_TABLE_SIZE as usize);
      assert_eq!(table.get(0), Some((name.as_slice(), val.as_slice())));
    }
    assert_eq!(table.len(), 91);
    assert_eq!(table.size(), 91 * (5 + 8 + 32));
    let (bcap, mcap) = table.capacities();
    assert!(bcap <= (DEFAULT_HEADER_TABLE_SIZE as usize) * 2);
    assert!(mcap <= max_entries_for_size(DEFAULT_HEADER_TABLE_SIZE as usize));

    // Gradual drain: 65536 -> 0 in steps of 64 stays fast, valid, and releases at 0.
    let mut drain = DynamicTable::new(16_384);
    for i in 0u32..520 {
      let [b0, b1, b2, b3] = i.to_be_bytes();
      let name = [b'k'; 16];
      let val = [
        b0, b1, b2, b3, b'v', b'v', b'v', b'v', b'v', b'v', b'v', b'v', b'v', b'v', b'v', b'v',
      ];
      drain.insert(&name, &val).unwrap();
    }
    let mut cur = 16_384u32;
    while cur > 0 {
      cur = cur.saturating_sub(64);
      drain.set_max_size(cur).unwrap();
      assert!(drain.size() <= cur as usize);
    }
    assert!(drain.is_empty());
    assert_eq!(drain.capacities(), (0, 0));

    // Reduction from 4096 -> 64 -> 16: a table with entries keeps its memory and
    // them, and one that is empty gives it back.
    let mut small_reduce = DynamicTable::new(DEFAULT_HEADER_TABLE_SIZE);
    small_reduce.insert(b"x-key", b"x-val").unwrap();
    small_reduce.set_max_size(64).unwrap();
    assert_eq!(small_reduce.len(), 1);
    assert_eq!(
      small_reduce.get(0),
      Some((b"x-key".as_slice(), b"x-val".as_slice()))
    );
    small_reduce.set_max_size(16).unwrap();
    assert!(small_reduce.is_empty());
    assert_eq!(small_reduce.capacities(), (0, 0));
  }

  #[test]
  fn rejected_settings_and_invalidated_encoder_behavior() {
    // Rejected growth on disabled encoder MUST NOT poison subsequent valid peer settings.
    let mut dis = Encoder::disabled();
    assert_eq!(
      dis.set_max_table_size(1),
      Err(HpackError::TableCapacityExceeded)
    );
    assert_eq!(dis.target_table_size(), 0);
    dis.set_peer_max_table_size(1024).unwrap();
    assert_eq!(dis.peer_max_table_size(), 1024);
    let mut wire = [0u8; 16];
    let n = dis
      .encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire)
      .unwrap();
    assert_eq!(&wire[..n], &[0x20, 0x82]);

    // Same for fixed-buffer bare encoder: rejected growth above backing buffer leaves
    // desired_table_size intact so subsequent peer settings transitions succeed.
    let mut b = [0u8; 64];
    let mut m = [EntryMeta::default(); max_entries_for_size(64)];
    let mut bare = Encoder::from_buffers(64, &mut b, &mut m).unwrap();
    assert_eq!(
      bare.set_max_table_size(128),
      Err(HpackError::TableCapacityExceeded)
    );
    bare.set_peer_max_table_size(1024).unwrap();
    assert_eq!(bare.target_table_size(), 64);
    bare.set_peer_max_table_size(32).unwrap();
    assert_eq!(bare.target_table_size(), 32);
    bare.set_peer_max_table_size(1024).unwrap();
    assert_eq!(bare.target_table_size(), 64);

    // Verify state-change tracking for encode_block retryability:
    // static-only prefix without pending updates leaves compression state unchanged.
    let mut track = Encoder::new(DEFAULT_HEADER_TABLE_SIZE);
    let mut tmp = Vec::new();
    let (n, changed) = track
      .encode_field_vec_tracked(b":method", b"GET", IndexingPolicy::Index, &mut tmp)
      .unwrap();
    assert_eq!(n, 1);
    assert!(!changed);
    let (_, changed_ins) = track
      .encode_field_vec_tracked(b"x-new", b"1", IndexingPolicy::Index, &mut tmp)
      .unwrap();
    assert!(changed_ins);
    let mut pending_enc = Encoder::new(256);
    let (_, changed_upd) = pending_enc
      .encode_field_vec_tracked(b":method", b"GET", IndexingPolicy::Index, &mut tmp)
      .unwrap();
    assert!(changed_upd);

    // Once invalidated, every mutating or wire-emitting Encoder method fails with
    // EncoderInvalidated (mapped to INTERNAL_ERROR) rather than emitting desynced state.
    let mut inv = Encoder::new(DEFAULT_HEADER_TABLE_SIZE);
    assert!(!inv.is_invalidated());
    inv.invalidate();
    assert!(inv.is_invalidated());
    assert_eq!(
      HpackError::EncoderInvalidated.to_h2(),
      H2Error::InternalError
    );
    let mut out_vec = Vec::new();
    assert_eq!(
      inv.encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire),
      Err(HpackError::EncoderInvalidated)
    );
    assert_eq!(
      inv.encode_field_vec(b":method", b"GET", IndexingPolicy::Index, &mut out_vec),
      Err(HpackError::EncoderInvalidated)
    );
    assert_eq!(
      inv.encode_block(
        [(
          b":method".as_slice(),
          b"GET".as_slice(),
          IndexingPolicy::Index
        )],
        &mut out_vec,
      ),
      Err(HpackError::EncoderInvalidated)
    );
    assert_eq!(
      inv.flush_table_size_updates(&mut wire),
      Err(HpackError::EncoderInvalidated)
    );
    assert_eq!(
      inv.set_peer_max_table_size(512),
      Err(HpackError::EncoderInvalidated)
    );
    assert_eq!(
      inv.set_max_table_size(512),
      Err(HpackError::EncoderInvalidated)
    );
  }
}

#[test]
fn bare_rejected_settings_and_invalidated_encoder_guards() {
  let mut dis = Encoder::disabled();
  assert_eq!(
    dis.set_max_table_size(1),
    Err(HpackError::TableCapacityExceeded)
  );
  assert_eq!(dis.target_table_size(), 0);
  dis.set_peer_max_table_size(1024).unwrap();
  assert_eq!(dis.peer_max_table_size(), 1024);

  let mut wire = [0u8; 16];
  dis.invalidate();
  assert!(dis.is_invalidated());
  assert_eq!(
    dis.encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire),
    Err(HpackError::EncoderInvalidated)
  );
  assert_eq!(
    dis.flush_table_size_updates(&mut wire),
    Err(HpackError::EncoderInvalidated)
  );
  assert_eq!(
    dis.set_peer_max_table_size(512),
    Err(HpackError::EncoderInvalidated)
  );
  assert_eq!(
    dis.set_max_table_size(0),
    Err(HpackError::EncoderInvalidated)
  );
}

#[test]
fn abandoning_partial_encode_field_block_via_public_invalidate() {
  // A caller can explicitly invalidate an Encoder after abandoning a
  // partially encoded field-by-field block so unsent dynamic-table entries
  // cannot desynchronize the peer.
  let mut tbl_b = [0u8; 256];
  let mut tbl_m = [EntryMeta::default(); 8];
  let mut enc = Encoder::from_buffers(256, &mut tbl_b, &mut tbl_m).expect("enc");
  let mut wire = [0u8; 64];
  let n = enc
    .encode_field(b"x-partial", b"value", IndexingPolicy::Index, &mut wire)
    .expect("first field");
  assert!(n > 0);
  assert_eq!(enc.dynamic_table().len(), 1);
  // Caller runs out of space on field 2 and abandons the block -> invalidate().
  enc.invalidate();
  assert!(enc.is_invalidated());
  assert_eq!(
    enc.encode_field(b":method", b"GET", IndexingPolicy::Index, &mut wire),
    Err(HpackError::EncoderInvalidated)
  );
}

#[test]
fn bare_scratch_failure_latches_decoder_invalidated() {
  // When scratch cannot hold a Huffman literal within max_header_list_size,
  // decode_into returns Buffer and latches DecoderInvalidated on subsequent calls.
  let mut enc_b = [0u8; 512];
  let mut enc_m = [EntryMeta::default(); 16];
  let mut enc = Encoder::from_buffers(512, &mut enc_b, &mut enc_m)
    .expect("enc")
    .with_huffman_mode(HuffmanMode::Always);
  let mut block = [0u8; 256];
  let n = enc
    .encode_field(
      b"x-huff-name",
      b"0123456789abcdef0123456789abcdef",
      IndexingPolicy::Index,
      &mut block,
    )
    .expect("encode");

  let mut dec_b = [0u8; 4096];
  let mut dec_m = [EntryMeta::default(); 128];
  let mut dec = Decoder::from_buffers(4096, &mut dec_b, &mut dec_m).expect("dec");
  let mut tiny_scratch = [0u8; 16];
  let err = dec
    .decode_into(&block[..n], &mut tiny_scratch, |_| {})
    .unwrap_err();
  assert!(err.is_buffer());
  assert!(dec.is_invalidated());
  let mut big_scratch = [0u8; 256];
  assert_eq!(
    dec.decode_into(&[0x82], &mut big_scratch, |_| {}),
    Err(HpackError::DecoderInvalidated)
  );
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn heap_decoder_shrinks_scratch_to_4kib_after_large_huffman_block() {
  // Decoding a large Huffman literal grows scratch, then shrinks
  // it back to <= 4 KiB once the block completes.
  let mut enc = Encoder::new(4096).with_huffman_mode(HuffmanMode::Always);
  let big_val = std::vec![b'a'; 16_384];
  let mut block = std::vec::Vec::new();
  enc
    .encode_field_vec(
      b"x-large-huffman",
      &big_val,
      IndexingPolicy::WithoutIndexing,
      &mut block,
    )
    .expect("encode");

  let mut dec = Decoder::new(4096);
  let mut got = std::vec::Vec::new();
  let st = dec
    .decode(&block, |f| {
      got.push((f.name().to_vec(), f.value().to_vec()));
    })
    .expect("decode");
  assert_eq!(st, DecodeStatus::Complete);
  assert_eq!(got.len(), 1);
  assert_eq!(got[0].0, b"x-large-huffman");
  assert_eq!(got[0].1, big_val);
  assert!(
    dec.scratch_len() <= crate::block::MOST_IDLE,
    "expected decoder scratch capacity <= 4 KiB after block completion, got {}",
    dec.scratch_len()
  );
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn an_encoder_without_memory_sends_without_indexing() {
  // The table may have 4,096 octets, and there is memory for one of 256. What finds
  // no place there goes out as a literal that the peer does not keep either, so
  // both tables stay in step.
  let mut enc = OwnedEncoder::starved(4_096, 256);
  let mut dec = Decoder::new(4_096);
  let mut wire = [0u8; 256];
  let mut kept = 0usize;
  let mut not_kept = 0usize;
  for i in 0..200u32 {
    // Every third field comes back later, and is an index if it was kept.
    let name = std::format!("x-name-{}", i % 40);
    let value = std::format!("value {}", i % 3);
    let before = enc.table_len();
    let n = enc
      .encode_field(
        name.as_bytes(),
        value.as_bytes(),
        IndexingPolicy::Index,
        &mut wire,
        |tag| tag,
      )
      .expect("no memory is no error");
    match wire[0] {
      0x80.. => {}
      0x40..0x80 => kept += 1,
      0x00..0x10 => {
        not_kept += 1;
        assert_eq!(enc.table_len(), before);
      }
      other => panic!("{other:#x}"),
    }
    let mut fields = 0;
    dec
      .decode(&wire[..n], |field| {
        assert_eq!(field.name(), name.as_bytes());
        assert_eq!(field.value(), value.as_bytes());
        fields += 1;
      })
      .expect("the tables are in step");
    assert_eq!(fields, 1);
    assert_eq!(enc.table_len(), dec.dynamic_table().len());
  }
  assert!(kept > 0 && not_kept > 0, "{kept} {not_kept}");
  assert!(!enc.is_invalidated());
}

#[test]
fn huffman_budget_overflow_at_usize_max_matches_across_scratch_sizes() {
  // Exact checked-overflow precedence when `max_header_list_size == Some(usize::MAX)`
  // and adding the next field overflows `usize`: both 0-byte and 1-byte scratch
  // must classify the Huffman value as OverBudget (not ScratchTooSmall / Buffer).
  assert!(decode::check_huffman_overflow_precedence_for_test(
    &[0x1f],
    usize::MAX,
    7,
    Some(usize::MAX)
  ));
  assert!(decode::check_huffman_overflow_precedence_for_test(
    &[0x1f],
    usize::MAX,
    7,
    None
  ));
}

#[cfg(feature = "std")]
mod prop_tests {
  use proptest::prelude::*;
  use std::{collections::VecDeque, vec::Vec};

  use super::*;
  use crate::DEFAULT_HEADER_TABLE_SIZE;

  #[derive(Debug, Clone)]
  enum Step {
    /// The lengths of name and value, and the octet that they are made of.
    Insert(usize, usize, u8),
    SetMaxSize(u32),
    Clear,
  }

  /// RFC 7541 §4.1.
  fn size_of(entries: &VecDeque<(Vec<u8>, Vec<u8>)>) -> usize {
    entries
      .iter()
      .map(|(name, value)| name.len() + value.len() + ENTRY_OVERHEAD)
      .sum()
  }

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 8 } else { 128 },
      ..ProptestConfig::default()
    })]

    #[test]
    fn prefixed_int_roundtrips(
      prefix in 1u32..=8u32,
      value in any::<u64>(),
    ) {
      let mut buf = [0u8; 16];
      let n = int::encode(value, prefix, 0, &mut buf).unwrap();
      prop_assert_eq!(n, int::encoded_len(value, prefix).unwrap());
      let (consumed, decoded) = int::decode(&buf[..n], prefix).unwrap();
      prop_assert_eq!(consumed, n);
      prop_assert_eq!(decoded, value);
    }

    #[test]
    fn huffman_roundtrips_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..=128)) {
      let needed = huffman::encoded_len(&data);
      let mut enc = std::vec![0u8; needed];
      let written = huffman::encode(&data, &mut enc).unwrap();
      prop_assert_eq!(written, needed);
      let mut dec = std::vec![0u8; data.len()];
      let decoded = huffman::decode(&enc[..written], &mut dec).unwrap();
      prop_assert_eq!(&dec[..decoded], data.as_slice());
    }

    // A table over blocks that grow, one over slices that are just large enough, and
    // a list that does what RFC 7541 §4 says: they have the same entries after each
    // step.
    #[test]
    fn tables_do_what_the_rfc_says(
      first_max in 0u32..=600,
      steps in prop::collection::vec(
        prop_oneof![
          12 => (0usize..=60, 0usize..=200, any::<u8>()).prop_map(|(n, v, b)| Step::Insert(n, v, b)),
          2 => (0u32..=600).prop_map(Step::SetMaxSize),
          1 => Just(Step::Clear),
        ],
        1..=60,
      ),
    ) {
      let mut octets = [0u8; 600];
      let mut entries = [EntryMeta::default(); max_entries_for_size(600)];
      let mut slices = DynamicTable::from_buffers(600, &mut octets, &mut entries).unwrap();
      slices.set_max_size(first_max).unwrap();
      let mut blocks = DynamicTable::new(first_max);
      let mut model: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();
      let mut max = first_max as usize;
      for step in steps {
        match step {
          Step::Insert(name, value, octet) => {
            let name = std::vec![octet; name];
            let value = std::vec![!octet; value];
            slices.insert(&name, &value).unwrap();
            blocks.insert(&name, &value).unwrap();
            // §4.4: evict until there is room, and an entry that is larger than the
            // table leaves an empty one.
            let size = name.len() + value.len() + ENTRY_OVERHEAD;
            while !model.is_empty() && size_of(&model) + size > max {
              model.pop_back();
            }
            if size <= max {
              model.push_front((name, value));
            }
          }
          Step::SetMaxSize(new) => {
            slices.set_max_size(new).unwrap();
            blocks.set_max_size(new).unwrap();
            max = new as usize;
            while size_of(&model) > max {
              model.pop_back();
            }
          }
          Step::Clear => {
            slices.clear();
            blocks.clear();
            model.clear();
          }
        }
        for table in [&slices, &blocks] {
          prop_assert_eq!(table.len(), model.len());
          prop_assert_eq!(table.size(), size_of(&model));
          for (i, (name, value)) in model.iter().enumerate() {
            prop_assert_eq!(table.get(i), Some((name.as_slice(), value.as_slice())));
          }
          prop_assert_eq!(table.get(model.len()), None);
        }
        // Never more memory than the largest size so far could need.
        let (octets, places) = blocks.capacities();
        prop_assert!(octets <= 1_200 && places <= max_entries_for_size(600));
      }
    }

    #[test]
    fn encoder_decoder_multi_block_roundtrip(
      table_size in prop_oneof![Just(0u32), Just(64u32), Just(256u32), Just(4096u32)],
      mode_idx in 0u8..3u8,
      blocks in prop::collection::vec(
        prop::collection::vec(
          (
            prop::collection::vec(any::<u8>(), 0..=32),
            prop::collection::vec(any::<u8>(), 0..=64),
            0u8..3u8,
          ),
          0..=12,
        ),
        1..=4,
      ),
    ) {
      let mode = match mode_idx {
        0 => HuffmanMode::Auto,
        1 => HuffmanMode::Never,
        _ => HuffmanMode::Always,
      };
      let mut enc = Encoder::new(table_size).with_huffman_mode(mode);
      let mut dec = Decoder::new(table_size).with_max_header_list_size(Some(65_536));

      for block in blocks {
        let mut wire = Vec::new();
        enc
          .encode_block(
            block.iter().map(|(name, val, pol_idx)| {
              let policy = match pol_idx {
                0 => IndexingPolicy::Index,
                1 => IndexingPolicy::WithoutIndexing,
                _ => IndexingPolicy::NeverIndex,
              };
              (name.as_slice(), val.as_slice(), policy)
            }),
            &mut wire,
          )
          .unwrap();
        let mut decoded = Vec::new();
        dec.decode(&wire, |f| {
          decoded.push((f.name().to_vec(), f.value().to_vec(), f.never_index()));
        }).unwrap();
        prop_assert_eq!(decoded.len(), block.len());
        for ((got_n, got_v, got_never), (exp_n, exp_v, pol_idx)) in decoded.iter().zip(block.iter()) {
          prop_assert_eq!(got_n, exp_n);
          prop_assert_eq!(got_v, exp_v);
          prop_assert_eq!(*got_never, *pol_idx == 2);
        }
        prop_assert_eq!(enc.dynamic_table().size(), dec.dynamic_table().size());
        prop_assert_eq!(enc.dynamic_table().len(), dec.dynamic_table().len());
      }
    }

    #[test]
    fn decoder_never_panics_on_arbitrary_bytes(
      bytes in prop::collection::vec(any::<u8>(), 0..=128),
    ) {
      let mut dec = Decoder::new(DEFAULT_HEADER_TABLE_SIZE).with_max_header_list_size(Some(4096));
      let _ = dec.decode(&bytes, |_| {});
    }
  }
}
