use super::static_table::{STATIC_TABLE_LEN, entry, find_name, find_name_value};

#[test]
fn static_table_has_99_entries() {
  assert_eq!(STATIC_TABLE_LEN, 99);
  assert!(entry(98).is_some());
  assert_eq!(entry(99), None);
}

#[test]
fn known_static_indices() {
  // Spot-check entries the CONNECT handshake uses + transcription anchors (RFC 9204 App. A).
  assert_eq!(entry(0), Some((":authority", "")));
  assert_eq!(entry(1), Some((":path", "/")));
  assert_eq!(entry(15), Some((":method", "CONNECT")));
  assert_eq!(entry(17), Some((":method", "GET")));
  assert_eq!(entry(22), Some((":scheme", "http")));
  assert_eq!(entry(23), Some((":scheme", "https")));
  assert_eq!(entry(25), Some((":status", "200")));
  // End + tricky-value anchors to lock the full transcription.
  assert_eq!(
    entry(73),
    Some(("access-control-allow-credentials", "FALSE"))
  );
  assert_eq!(
    entry(85),
    Some((
      "content-security-policy",
      "script-src 'none'; object-src 'none'; base-uri 'none'"
    ))
  );
  assert_eq!(entry(98), Some(("x-frame-options", "sameorigin")));
  // RFC 9204 App. A values verified against quic-go's production table and the
  // RFC 9204 HTML: indices 52, 57, 58 DO contain a space after each semicolon.
  // Index 54 ("text/plain;charset=utf-8") has NO space — that is also correct.
  assert_eq!(
    entry(52),
    Some(("content-type", "text/html; charset=utf-8"))
  );
  assert_eq!(
    entry(54),
    Some(("content-type", "text/plain;charset=utf-8"))
  );
  assert_eq!(
    entry(57),
    Some((
      "strict-transport-security",
      "max-age=31536000; includesubdomains"
    ))
  );
  assert_eq!(
    entry(58),
    Some((
      "strict-transport-security",
      "max-age=31536000; includesubdomains; preload"
    ))
  );
  assert_eq!(entry(31), Some(("accept-encoding", "gzip, deflate, br")));
}

#[test]
fn lookups() {
  assert_eq!(find_name_value(":method", "CONNECT"), Some(15));
  assert_eq!(find_name(":authority"), Some(0));
  assert_eq!(find_name_value(":protocol", "websocket"), None); // not in static table
}

mod huffman_tests {
  use crate::{
    error::BufferTooSmallDetail,
    qpack::{
      QpackError,
      huffman::{decode as huff_decode, encoded_len},
    },
  };

  /// RFC 7541 Appendix B code lengths for symbols 0..=255 (EOS = 256 has length 30).
  #[rustfmt::skip]
  const RFC7541_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
  ];

  /// Reconstructs all 257 canonical RFC 7541 Appendix B `(code, bit_len)` pairs.
  fn canonical_codes() -> [(u32, u8); 257] {
    let mut table = [(0u32, 0u8); 257];
    let mut cur: u32 = 0;
    let mut prev_len: u8 = 0;
    for len in 5u8..=30 {
      for (sym, slot) in table.iter_mut().enumerate() {
        let sym_len = if sym == 256 { 30 } else { RFC7541_LENGTHS[sym] };
        if sym_len == len {
          cur <<= len - prev_len;
          *slot = (cur, len);
          cur = cur.wrapping_add(1);
          prev_len = len;
        }
      }
    }
    table
  }

  /// Huffman-encodes `raw` into `out` using canonical RFC 7541 Appendix B codes.
  fn huff_encode_into(codes: &[(u32, u8); 257], raw: &[u8], out: &mut [u8]) -> usize {
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut pos = 0usize;
    for &b in raw {
      let (code, len) = codes[usize::from(b)];
      acc = (acc << u32::from(len)) | u64::from(code);
      nbits += u32::from(len);
      while nbits >= 8 {
        nbits -= 8;
        out[pos] = ((acc >> nbits) & 0xff) as u8;
        pos += 1;
        acc &= (1u64 << nbits) - 1;
      }
    }
    if nbits > 0 {
      let pad = 8 - nbits;
      out[pos] = (((acc << pad) | ((1u64 << pad) - 1)) & 0xff) as u8;
      pos += 1;
    }
    pos
  }

  /// Packs `k` copies of `'0'` (code `00000`, 5 bits each) followed by `tail_len` bits
  /// from `tail_bits` into `out`. Requires `(5 * k + tail_len) % 8 == 0`.
  fn pack_zeros_and_tail(k: usize, tail_bits: u64, tail_len: u32, out: &mut [u8]) -> usize {
    let total_bits = (k as u32) * 5 + tail_len;
    assert_eq!(total_bits % 8, 0);
    let total_bytes = (total_bits / 8) as usize;
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut pos = 0usize;
    for _ in 0..k {
      acc <<= 5;
      nbits += 5;
      while nbits >= 8 {
        nbits -= 8;
        out[pos] = ((acc >> nbits) & 0xff) as u8;
        pos += 1;
        acc &= (1u64 << nbits) - 1;
      }
    }
    for shift in (0..tail_len).rev() {
      acc = (acc << 1) | ((tail_bits >> shift) & 1);
      nbits += 1;
      if nbits == 8 {
        out[pos] = (acc & 0xff) as u8;
        pos += 1;
        acc = 0;
        nbits = 0;
      }
    }
    assert_eq!(nbits, 0);
    assert_eq!(pos, total_bytes);
    pos
  }

  #[test]
  fn decode_rfc7541_example() {
    // RFC 7541 §C.4.1: "www.example.com" Huffman-encoded.
    let encoded = [
      0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    let mut out = [0u8; 32];
    let n = huff_decode(&encoded, &mut out).unwrap();
    assert_eq!(&out[..n], b"www.example.com");
  }

  #[test]
  fn decode_valid_short_with_padding() {
    // '0' is code 00000 (5 bits); 0x07 = 00000_111 → '0' then 3 all-ones pad bits.
    let mut out = [0u8; 4];
    let n = huff_decode(&[0x07], &mut out).unwrap();
    assert_eq!(&out[..n], b"0");
  }

  #[test]
  fn decode_rejects_bad_padding() {
    // Trailing 000 padding is not all-ones (RFC 7541 §5.2).
    assert_eq!(
      huff_decode(&[0x00], &mut [0u8; 8]),
      Err(QpackError::HuffmanPadding)
    );
  }

  #[test]
  fn decode_rejects_too_small_output() {
    let encoded = [
      0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    assert_eq!(
      huff_decode(&encoded, &mut [0u8; 4]),
      Err(QpackError::Buffer(BufferTooSmallDetail::new(15, 4)))
    );
  }

  #[test]
  fn decode_empty_is_empty() {
    assert_eq!(huff_decode(&[], &mut [0u8; 4]).unwrap(), 0);
  }

  #[test]
  fn encoded_len_known() {
    assert_eq!(encoded_len(b"www.example.com"), 12);
  }

  #[test]
  fn decode_rejects_eos_symbol() {
    // 30 one-bits form the EOS code (0x3fffffff); an explicit EOS symbol in the
    // input is a decoding error (RFC 7541 §5.2).
    assert!(matches!(
      huff_decode(&[0xff, 0xff, 0xff, 0xff], &mut [0u8; 8]),
      Err(QpackError::HuffmanEos)
    ));
  }

  #[test]
  fn decode_rejects_overlong_padding() {
    // '0' (00000) followed by 11 one-bits of trailing padding (> 7 bits) is an
    // error (RFC 7541 §5.2).
    assert!(matches!(
      huff_decode(&[0x07, 0xff], &mut [0u8; 8]),
      Err(QpackError::HuffmanPadding)
    ));
  }

  #[test]
  fn decode_all_256_symbols_individually_and_concatenated() {
    let codes = canonical_codes();
    // Anchor RFC 7541 Appendix B entries so the test encoder cannot drift silently.
    assert_eq!(codes[0x00], (0x1ff8, 13));
    assert_eq!(codes[0x0a], (0x3fff_fffc, 30));
    assert_eq!(codes[0x30], (0x0, 5));
    assert_eq!(codes[0xff], (0x03ff_ffee, 26));
    assert_eq!(codes[256], (0x3fff_ffff, 30));

    let mut enc_ref = [0u8; 32];
    let n_ref = huff_encode_into(&codes, b"www.example.com", &mut enc_ref);
    assert_eq!(
      &enc_ref[..n_ref],
      &[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
      ]
    );

    // Every single symbol 0..=255 round-trips individually and matches `encoded_len`.
    for sym in 0u8..=255 {
      let mut enc = [0u8; 8];
      let enc_n = huff_encode_into(&codes, &[sym], &mut enc);
      assert_eq!(encoded_len(&[sym]), enc_n, "encoded_len for {sym:#04x}");
      let mut out = [0u8; 4];
      let dec_n = huff_decode(&enc[..enc_n], &mut out).expect("single symbol decodes");
      assert_eq!(&out[..dec_n], &[sym], "decoded symbol {sym:#04x}");
    }

    // All 256 symbols concatenated in one stream (583 encoded bytes -> 256 decoded bytes).
    let mut all_raw = [0u8; 256];
    for (i, slot) in all_raw.iter_mut().enumerate() {
      *slot = i as u8;
    }
    let mut enc_all = [0u8; 640];
    let enc_n = huff_encode_into(&codes, &all_raw, &mut enc_all);
    assert_eq!(encoded_len(&all_raw), enc_n);
    let mut dec_all = [0u8; 256];
    let dec_n = huff_decode(&enc_all[..enc_n], &mut dec_all).expect("all 256 symbols decode");
    assert_eq!(dec_n, 256);
    assert_eq!(dec_all, all_raw);
  }

  #[test]
  fn decode_rejects_eos_at_every_bit_offset() {
    // '0' has 5-bit code 00000; since gcd(5, 8) = 1, k = (offset * 5) % 8 places
    // the 30-bit EOS code at every bit offset 0..=7 within a byte.
    for offset in 0u32..8 {
      let k = ((offset * 5) % 8) as usize;
      let rem = (8 - ((offset + 30) % 8)) % 8;
      for trailing_ones in [false, true] {
        let trail = if trailing_ones { (1u64 << rem) - 1 } else { 0 };
        let tail_bits = (((1u64 << 30) - 1) << rem) | trail;
        let mut wire = [0u8; 16];
        let n = pack_zeros_and_tail(k, tail_bits, 30 + rem, &mut wire);
        assert_eq!(
          huff_decode(&wire[..n], &mut [0u8; 16]),
          Err(QpackError::HuffmanEos),
          "EOS at bit offset {offset} (trailing_ones={trailing_ones})"
        );
      }
    }
  }

  #[test]
  fn decode_validates_all_ones_padding_lengths_0_through_30() {
    // Trailing all-ones padding of 0..=7 bits is valid; 8..=29 bits is HuffmanPadding;
    // 30 bits is the EOS symbol (HuffmanEos).
    for pad_len in 0u32..=30 {
      let offset = (8 - (pad_len % 8)) % 8;
      let k = ((offset * 5) % 8) as usize;
      let tail_bits = if pad_len == 0 {
        0
      } else {
        (1u64 << pad_len) - 1
      };
      let mut wire = [0u8; 16];
      let n = pack_zeros_and_tail(k, tail_bits, pad_len, &mut wire);
      let mut out = [0u8; 16];
      let res = huff_decode(&wire[..n], &mut out);
      match pad_len {
        0..=7 => {
          let written = res.expect("0..=7 one-bits padding must succeed");
          assert_eq!(written, k, "pad_len={pad_len}");
          assert!(out[..written].iter().all(|&b| b == b'0'));
        }
        8..=29 => {
          assert_eq!(
            res,
            Err(QpackError::HuffmanPadding),
            "pad_len={pad_len} (>7 ones) must be HuffmanPadding"
          );
        }
        _ => {
          assert_eq!(
            res,
            Err(QpackError::HuffmanEos),
            "30 ones must be HuffmanEos"
          );
        }
      }
    }
  }

  #[test]
  fn decode_rejects_non_ones_padding_and_incomplete_codes() {
    // For pad_len 1..=4, no symbol can complete (min code len = 5), so every
    // non-all-ones pattern is invalid padding.
    for pad_len in 1u32..=4 {
      let offset = (8 - pad_len) % 8;
      let k = ((offset * 5) % 8) as usize;
      for pat in 0u64..((1u64 << pad_len) - 1) {
        let mut wire = [0u8; 16];
        let n = pack_zeros_and_tail(k, pat, pad_len, &mut wire);
        assert_eq!(
          huff_decode(&wire[..n], &mut [0u8; 16]),
          Err(QpackError::HuffmanPadding),
          "pad_len={pad_len} pat={pat:#b}"
        );
      }
    }
    // For pad_len 1..=7, `(pad_len - 1)` ones followed by a 0 never completes any code
    // (every 5..=7-bit code begins with 0 or at most three 1s) and is not all-ones.
    for pad_len in 1u32..=7 {
      let offset = (8 - pad_len) % 8;
      let k = ((offset * 5) % 8) as usize;
      let pat = (1u64 << pad_len) - 2;
      let mut wire = [0u8; 16];
      let n = pack_zeros_and_tail(k, pat, pad_len, &mut wire);
      assert_eq!(
        huff_decode(&wire[..n], &mut [0u8; 16]),
        Err(QpackError::HuffmanPadding),
        "pad_len={pad_len} trailing-zero pattern"
      );
    }
    // Incomplete 30-bit symbol 0x0a (0x3ffffffc): 4 bytes with valid 2-bit pad decodes,
    // while 1-, 2-, and 3-byte prefixes are rejected as incomplete/overlong padding.
    let mut out = [0u8; 4];
    assert_eq!(huff_decode(&[0xff, 0xff, 0xff, 0xf3], &mut out), Ok(1));
    assert_eq!(out[0], b'\n');
    for prefix_len in 1usize..=3 {
      assert_eq!(
        huff_decode(&[0xff; 3][..prefix_len], &mut out),
        Err(QpackError::HuffmanPadding),
        "truncated 30-bit code prefix_len={prefix_len}"
      );
    }
  }

  #[test]
  fn decode_overflow_never_masks_eos_or_bad_padding() {
    // Output buffer of length 0 overflows on the first emitted byte `'0'`,
    // yet trailing wire errors MUST still take precedence over QpackError::Buffer.
    assert_eq!(
      huff_decode(&[0x00], &mut []),
      Err(QpackError::HuffmanPadding),
      "bad non-ones padding on same byte must win over Buffer"
    );
    assert_eq!(
      huff_decode(&[0x07, 0xff], &mut []),
      Err(QpackError::HuffmanPadding),
      ">7-bit all-ones padding after overflow must win over Buffer"
    );
    assert_eq!(
      huff_decode(&[0x07, 0xff, 0xff, 0xff, 0xff], &mut []),
      Err(QpackError::HuffmanEos),
      "EOS after overflow must win over Buffer"
    );
  }
}

mod int_tests {
  use crate::qpack::{
    QpackError,
    int::{decode_int, encode_int},
  };

  /// The prefix widths the field-section decoder reads: the literal name length (3),
  /// the name reference (4), the indexed field line (6), a string length or the Delta
  /// Base (7), and the Required Insert Count (8).
  const PREFIXES: [u32; 5] = [3, 4, 6, 7, 8];

  /// `u64::MAX` with a `prefix`-bit prefix, as the crate's own encoder writes it.
  fn encoded_u64_max(prefix: u32) -> ([u8; 16], usize) {
    let mut buf = [0u8; 16];
    let n = encode_int(&mut buf, 0, u64::MAX, prefix, 0x00).unwrap();
    (buf, n)
  }

  #[test]
  fn rfc7541_5_1_1_example() {
    // 1337 with a 5-bit prefix, zero flags → [0x1f, 0x9a, 0x0a].
    let mut buf = [0u8; 8];
    let n = encode_int(&mut buf, 0, 1337, 5, 0x00).unwrap();
    assert_eq!(&buf[..n], &[0x1f, 0x9a, 0x0a]);
  }

  #[test]
  fn small_value_fits_prefix() {
    let mut buf = [0u8; 8];
    let n = encode_int(&mut buf, 0, 10, 5, 0x00).unwrap();
    assert_eq!(&buf[..n], &[0x0a]);
  }

  #[test]
  fn flags_preserved() {
    // index 15, 6-bit prefix, indexed-static flags 0b11 → 0xcf.
    let mut buf = [0u8; 8];
    let n = encode_int(&mut buf, 0, 15, 6, 0b1100_0000).unwrap();
    assert_eq!(&buf[..n], &[0xcf]);
  }

  #[test]
  fn value_equal_to_max_spills() {
    // 31 == 2^5-1 is NOT < max, so it spills: first byte 0x1f, final byte 0x00.
    let mut buf = [0u8; 8];
    let n = encode_int(&mut buf, 0, 31, 5, 0x00).unwrap();
    assert_eq!(&buf[..n], &[0x1f, 0x00]);
  }

  #[test]
  fn writes_at_offset() {
    let mut buf = [0xaau8; 8];
    let end = encode_int(&mut buf, 2, 10, 5, 0x00).unwrap();
    assert_eq!(end, 3);
    assert_eq!(buf[2], 0x0a);
    assert_eq!(buf[0], 0xaa); // untouched
  }

  #[test]
  fn rejects_small_buffer() {
    assert!(matches!(
      encode_int(&mut [0u8; 1], 0, 1337, 5, 0),
      Err(QpackError::Buffer(_))
    ));
  }

  #[test]
  fn u64_max_round_trips_with_every_prefix_width() {
    for prefix in PREFIXES {
      let (buf, n) = encoded_u64_max(prefix);
      // The prefix byte, nine continuation bytes for shifts 0 to 56, and a last chunk
      // of 1 at shift 63: the top bit of `u64::MAX`.
      assert_eq!(n, 11, "prefix {prefix}");
      assert_eq!(buf[n - 1], 0x01, "prefix {prefix}");
      assert_eq!(
        decode_int(&buf[..n], prefix),
        Ok((n, u64::MAX)),
        "prefix {prefix}"
      );
    }
  }

  #[test]
  fn an_encoding_past_u64_max_is_bad_integer() {
    for prefix in PREFIXES {
      // The last chunk raised by one: 2 at shift 63 needs a 65th bit. A shift that keeps
      // only bit 0 of the chunk decoded this as `u64::MAX - 2^63` instead.
      let (mut buf, n) = encoded_u64_max(prefix);
      buf[n - 1] = 0x02;
      assert_eq!(
        decode_int(&buf[..n], prefix),
        Err(QpackError::BadInteger),
        "prefix {prefix}: last chunk raised by one"
      );
      // One more continuation unit after the last chunk.
      let (mut buf, n) = encoded_u64_max(prefix);
      buf[n - 1] |= 0x80;
      buf[n] = 0x00;
      assert_eq!(
        decode_int(&buf[..=n], prefix),
        Err(QpackError::BadInteger),
        "prefix {prefix}: one more continuation unit"
      );
    }
  }

  #[test]
  fn a_chunk_at_shift_63_must_fit_u64() {
    for prefix in PREFIXES {
      let max = (1u64 << prefix) - 1;
      let mut input = [0u8; 11];
      input[0] = u8::try_from(max).unwrap();
      // Zero chunks at shifts 0 to 56, then a last chunk at shift 63, where only bit 0
      // fits `u64`. Any higher bit is an integer past `u64`, so it is `BadInteger`, never
      // the smaller value a lossy shift leaves: for 0x7e, the prefix value itself, which
      // for the 6-bit indexed field line is static index 63.
      input[1..10].fill(0x80);
      for last in [0x02u8, 0x40, 0x7e, 0x7f] {
        input[10] = last;
        assert_eq!(
          decode_int(&input, prefix),
          Err(QpackError::BadInteger),
          "prefix {prefix}, last chunk {last:#04x}"
        );
      }
      input[10] = 0x01;
      assert_eq!(
        decode_int(&input, prefix),
        Ok((11, max + (1 << 63))),
        "prefix {prefix}: bit 0 alone fits"
      );
      // Full chunks at shifts 0 to 56 make the value `max + 2^63 - 1`, so at shift 63 even
      // bit 0 would carry past `u64::MAX`, while a zero chunk still fits.
      input[1..10].fill(0xff);
      input[10] = 0x01;
      assert_eq!(
        decode_int(&input, prefix),
        Err(QpackError::BadInteger),
        "prefix {prefix}: the carry"
      );
      input[10] = 0x00;
      assert_eq!(
        decode_int(&input, prefix),
        Ok((11, max + ((1 << 63) - 1))),
        "prefix {prefix}: no carry"
      );
    }
  }
}

mod encode_tests {
  use crate::qpack::encode_field_section;

  #[test]
  fn encodes_indexed_static_line() {
    let mut buf = [0u8; 16];
    let n = encode_field_section(core::iter::once((":method", "CONNECT")), &mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x00, 0x00, 0xcf]); // prefix + indexed static #15
  }

  #[test]
  fn encodes_literal_with_name_ref() {
    // :path has static name index 1; "/chat" is a literal (raw) value.
    let mut buf = [0u8; 32];
    let n = encode_field_section(core::iter::once((":path", "/chat")), &mut buf).unwrap();
    assert_eq!(
      &buf[..n],
      &[0x00, 0x00, 0x51, 0x05, b'/', b'c', b'h', b'a', b't']
    );
  }

  #[test]
  fn encodes_literal_with_literal_name() {
    // "x" is not in the static table → literal name (raw); "yz" literal value.
    let mut buf = [0u8; 32];
    let n = encode_field_section(core::iter::once(("x", "yz")), &mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x00, 0x00, 0x21, b'x', 0x02, b'y', b'z']);
  }

  #[test]
  fn encodes_value_length_continuation() {
    // 130-byte value → 7-bit length prefix spills: 0x7f, 0x03.
    let value = [b'a'; 130];
    let value_str = core::str::from_utf8(&value).unwrap();
    let mut buf = [0u8; 160];
    let n = encode_field_section(core::iter::once((":authority", value_str)), &mut buf).unwrap();
    assert_eq!(&buf[..4], &[0x00, 0x00, 0x50, 0x7f]); // prefix + name-ref idx0 + len hi
    assert_eq!(buf[4], 0x03); // len continuation
    assert_eq!(&buf[5..n], &value); // the 130 bytes
    assert_eq!(n, 135);
  }

  #[test]
  fn rejects_small_buffer() {
    let mut buf = [0u8; 2]; // only the prefix fits
    assert!(encode_field_section(core::iter::once((":method", "CONNECT")), &mut buf).is_err());
  }

  #[test]
  fn encodes_indexed_line_with_prefix_spill() {
    // ":status" "100" is static index 63 → the 6-bit indexed prefix spills:
    // first byte 0b1100_0000 | 63 = 0xff, then the 0x00 continuation.
    let mut buf = [0u8; 16];
    let n = encode_field_section(core::iter::once((":status", "100")), &mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x00, 0x00, 0xff, 0x00]);
  }

  #[test]
  fn encodes_name_ref_with_prefix_spill() {
    // ":scheme" name is static index 22; "ftp" is a literal value. The 4-bit
    // name-ref prefix spills: 0b0101_0000 | 15 = 0x5f, then 22-15 = 0x07.
    let mut buf = [0u8; 16];
    let n = encode_field_section(core::iter::once((":scheme", "ftp")), &mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x00, 0x00, 0x5f, 0x07, 0x03, b'f', b't', b'p']);
  }
}

mod decode_tests {
  use crate::qpack::{QpackError, decode_field_section_into, encode_field_section};

  #[test]
  fn errors_map_to_qpack_decompression_failed() {
    // Every QPACK error collapses to QPACK_DECOMPRESSION_FAILED (0x0200).
    assert_eq!(QpackError::DynamicReference.to_h3().code(), 0x0200);
    assert_eq!(QpackError::BadStaticIndex.to_h3().code(), 0x0200);
    assert_eq!(QpackError::InvalidString.to_h3().code(), 0x0200);
  }

  #[test]
  fn decodes_indexed_static() {
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x00, 0xcf], &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), (":method", b"CONNECT".as_slice()));
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn decodes_static_section_with_nonzero_positive_base() {
    // RFC 9204 §4.5.1.2 permits any Base when the section has no dynamic-table
    // references. RIC=0, Sign=0, Delta Base=5, then indexed static #15.
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x05, 0xcf], &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), (":method", b"CONNECT".as_slice()));
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn decodes_literal_name_ref_raw_value() {
    let bytes = [0x00, 0x00, 0x51, 0x05, b'/', b'c', b'h', b'a', b't'];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), (":path", b"/chat".as_slice()));
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn decodes_literal_literal_name_raw() {
    let bytes = [0x00, 0x00, 0x21, b'x', 0x02, b'y', b'z'];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), ("x", b"yz".as_slice()));
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn decodes_huffman_value() {
    // name-ref :authority (idx 0) + value Huffman("www.example.com") (H=1, len 12).
    let bytes = [
      0x00, 0x00, 0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
      0xff,
    ];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!(
      (p.name(), p.value()),
      (":authority", b"www.example.com".as_slice())
    );
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn rejects_nonzero_required_insert_count() {
    assert!(matches!(
      decode_field_section_into(&[0x01, 0x00], &mut [0u8; 8]),
      Err(QpackError::DynamicReference)
    ));
  }

  #[test]
  fn rejects_dynamic_indexed_reference() {
    // Indexed with T=0 (dynamic) → reject.
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x00, 0x80], &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::DynamicReference)));
  }

  #[test]
  fn rejects_post_base_representation() {
    // 0x00 field line = 0000_0000 → literal post-base name ref → dynamic.
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x00, 0x00], &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::DynamicReference)));
  }

  #[test]
  fn decodes_huffman_name_literal() {
    // Literal-literal-name with H=1: name Huffman("custom-key") + raw value "v".
    // namelen=8 spills the 3-bit prefix (max 7): first byte 0b0010_1111 = 0x2f
    // (type 001, H, prefix all-ones) then continuation 8-7 = 0x01; the 8 Huffman
    // bytes encode "custom-key" (RFC 7541 §C.3.1).
    let bytes = [
      0x00, 0x00, // prefix
      0x2f, 0x01, // 0 0 1 N=0 H=1 namelen=8 (spilled)
      0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, // Huffman("custom-key")
      0x01, b'v', // value: H=0 len=1 "v"
    ];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), ("custom-key", b"v".as_slice()));
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn decodes_huffman_name_and_value() {
    // Both name and value Huffman → exercises the two-disjoint-scratch path.
    // name Huffman("custom-key") (8 bytes, namelen spills to 0x2f,0x01), value
    // Huffman("custom-value") (9 bytes, H=1 len=9 → 0b1000_1001 = 0x89).
    let bytes = [
      0x00, 0x00, // prefix
      0x2f, 0x01, // name: H=1 namelen=8 (spilled)
      0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, // Huffman("custom-key")
      0x89, // value: H=1 len=9
      0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf, // Huffman("custom-value")
    ];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!(
      (p.name(), p.value()),
      ("custom-key", b"custom-value".as_slice())
    );
    assert!(d.next().unwrap().is_none());
  }

  #[test]
  fn rejects_truncated_value() {
    // name-ref :authority idx0, value claims len 5 but only 2 bytes follow.
    let bytes = [0x00, 0x00, 0x50, 0x05, b'a', b'b'];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::Truncated(_))));
  }

  #[test]
  fn rejects_static_index_out_of_range() {
    // Indexed static with index 99 (one past the table): 0b1100_0000 | 63 = 0xff
    // spills, then 99-63 = 36 = 0x24.
    let bytes = [0x00, 0x00, 0xff, 0x24];
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::BadStaticIndex)));
  }

  #[test]
  fn huffman_value_scratch_too_small() {
    // Same as decodes_huffman_value but a 4-byte scratch cannot hold the 15-byte
    // decoded "www.example.com" → the huffman::decode buffer error propagates.
    let bytes = [
      0x00, 0x00, 0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
      0xff,
    ];
    let mut sc = [0u8; 4];
    let mut d = decode_field_section_into(&bytes, &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::Buffer(_))));
  }

  #[test]
  fn empty_section_yields_nothing() {
    let mut sc = [0u8; 8];
    let mut d = decode_field_section_into(&[0x00, 0x00], &mut sc).unwrap();
    assert!(d.next().unwrap().is_none());
  }

  // Uses `Vec`/`String`, so it only compiles on the std / alloc tiers; the
  // stack-only `roundtrip_connect_request_no_alloc` below covers the bare tier.
  #[cfg(any(feature = "std", feature = "alloc"))]
  #[test]
  fn roundtrip_connect_request() {
    let headers = [
      (":method", "CONNECT"),
      (":scheme", "https"),
      (":path", "/chat"),
      (":authority", "example.com"),
      (":protocol", "websocket"),
      ("sec-websocket-protocol", "chat"),
    ];
    let mut buf = [0u8; 256];
    let n = encode_field_section(headers.iter().copied(), &mut buf).unwrap();
    let mut sc = [0u8; 256];
    let mut d = decode_field_section_into(&buf[..n], &mut sc).unwrap();
    let mut got: std::vec::Vec<(std::string::String, std::vec::Vec<u8>)> = std::vec::Vec::new();
    while let Some(p) = d.next().unwrap() {
      got.push((p.name().into(), p.value().to_vec()));
    }
    let want: std::vec::Vec<(std::string::String, std::vec::Vec<u8>)> = headers
      .iter()
      .map(|&(k, v)| (k.into(), v.as_bytes().to_vec()))
      .collect();
    assert_eq!(got, want);
  }

  // Same oracle as `roundtrip_connect_request`, but stack-only so it runs on the
  // bare `no_std` tier (no `Vec`/`String`).
  #[test]
  fn roundtrip_connect_request_no_alloc() {
    let headers = [
      (":method", "CONNECT"),
      (":scheme", "https"),
      (":path", "/chat"),
      (":authority", "example.com"),
      (":protocol", "websocket"),
      ("sec-websocket-protocol", "chat"),
    ];
    let mut buf = [0u8; 256];
    let n = encode_field_section(headers.iter().copied(), &mut buf).unwrap();
    let mut sc = [0u8; 256];
    let mut d = decode_field_section_into(&buf[..n], &mut sc).unwrap();
    let mut i = 0;
    while let Some(p) = d.next().unwrap() {
      assert_eq!(
        (p.name(), p.value()),
        (headers[i].0, headers[i].1.as_bytes())
      );
      i += 1;
    }
    assert_eq!(i, headers.len());
  }

  #[test]
  fn rejects_dynamic_name_ref() {
    // Literal-name-ref with T=0 (0x40) references the dynamic table → reject.
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x00, 0x40], &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::DynamicReference)));
  }

  #[test]
  fn rejects_indexed_post_base() {
    // Indexed Post-Base (0001xxxx, here 0x10) is a dynamic representation → reject.
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x00, 0x10], &mut sc).unwrap();
    assert!(matches!(d.next(), Err(QpackError::DynamicReference)));
  }

  #[test]
  fn rejects_nonzero_base_sign() {
    // RIC=0, then Sign=1/DeltaBase=0 (0x80) → negative Base → reject.
    assert!(matches!(
      decode_field_section_into(&[0x00, 0x80], &mut [0u8; 8]),
      Err(QpackError::DynamicReference)
    ));
  }

  #[test]
  fn decodes_static_section_with_multibyte_positive_base() {
    // Exclusion: nonnegative Base is accepted even with a multi-byte 7-bit prefixed
    // Delta Base (RIC=0, Sign=0, Delta Base=128 -> [0x00, 0x7f, 0x01]), whereas a
    // negative multi-byte Base (Sign=1 -> [0x00, 0xff, 0x01]) is rejected.
    let mut sc = [0u8; 64];
    let mut d = decode_field_section_into(&[0x00, 0x7f, 0x01, 0xcf], &mut sc).unwrap();
    let p = d.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), (":method", b"CONNECT".as_slice()));
    assert!(d.next().unwrap().is_none());

    assert!(matches!(
      decode_field_section_into(&[0x00, 0xff, 0x01, 0xcf], &mut [0u8; 8]),
      Err(QpackError::DynamicReference)
    ));
  }

  #[test]
  fn to_connection_h3_excludes_buffer_and_invalid_string_from_decompression_failed() {
    use crate::error::{BufferTooSmallDetail, H3Error, TruncatedDetail};
    // Local scratch exhaustion maps to H3_EXCESSIVE_LOAD, non-UTF-8 field name
    // (`InvalidString`) maps to H3_MESSAGE_ERROR, and every wire decompression
    // violation maps to QPACK_DECOMPRESSION_FAILED.
    assert_eq!(
      QpackError::Buffer(BufferTooSmallDetail::new(16, 4)).to_connection_h3(),
      H3Error::ExcessiveLoad
    );
    assert_eq!(
      QpackError::InvalidString.to_connection_h3(),
      H3Error::MessageError
    );
    for wire in [
      QpackError::HuffmanPadding,
      QpackError::HuffmanEos,
      QpackError::HuffmanInvalid,
      QpackError::BadInteger,
      QpackError::Truncated(TruncatedDetail::new(1)),
      QpackError::DynamicReference,
      QpackError::BadStaticIndex,
    ] {
      assert_eq!(
        wire.to_connection_h3(),
        H3Error::QpackDecompressionFailed,
        "{wire:?} must remain QPACK_DECOMPRESSION_FAILED"
      );
    }
  }

  #[test]
  fn section_cache_matches_streaming_for_static_raw_and_huffman() {
    use crate::qpack::{
      DecodeSectionError, SectionCache, decode_and_cache, field_lines_from_cache,
    };

    // Mixed field section exercising every CachedStr source:
    // 1. Indexed static (`:method: CONNECT`)
    // 2. Static name ref (`:authority`) + Huffman value (`www.example.com`)
    // 3. Huffman literal name (`aaaaaa`) + Huffman value (`aaaaaa`)
    // 4. Raw literal name (`x-raw`) + raw value (`val`)
    // 5. Empty Huffman literal name + empty raw value
    let section: &[u8] = &[
      0x00, 0x00, // prefix: RIC=0, Base=0
      0xcf, // :method: CONNECT
      0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff, 0x2c,
      0x18, 0xc6, 0x31, 0x8f, 0x84, 0x18, 0xc6, 0x31, 0x8f, 0x25, b'x', b'-', b'r', b'a', b'w',
      0x03, b'v', b'a', b'l', 0x28, 0x00,
    ];
    let expected: [(&str, &str); 5] = [
      (":method", "CONNECT"),
      (":authority", "www.example.com"),
      ("aaaaaa", "aaaaaa"),
      ("x-raw", "val"),
      ("", ""),
    ];

    let mut cache = SectionCache::empty();
    assert!(cache.is_empty());
    let mut scratch = [0u8; 64];
    assert!(
      decode_and_cache(
        section,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      )
      .is_ok()
    );
    assert!(!cache.is_empty());
    assert!(cache.has_lines_for(section.len()));

    // Two independent cached passes over the same `scratch` yield identical pairs.
    for _ in 0..2 {
      let lines = cache.lines_for(section.len()).expect("cached lines");
      let mut cached_iter = field_lines_from_cache(section, &scratch, lines);
      for &(want_name, want_val) in &expected {
        let pair = cached_iter.next().unwrap().unwrap();
        assert_eq!(
          (pair.name(), pair.value()),
          (want_name, want_val.as_bytes())
        );
      }
      assert!(cached_iter.next().unwrap().is_none());
    }

    // Streaming pass yields identical pairs.
    let mut stream_scratch = [0u8; 64];
    let mut stream_iter = decode_field_section_into(section, &mut stream_scratch).unwrap();
    for &(want_name, want_val) in &expected {
      let pair = stream_iter.next().unwrap().unwrap();
      assert_eq!(
        (pair.name(), pair.value()),
        (want_name, want_val.as_bytes())
      );
    }
    assert!(stream_iter.next().unwrap().is_none());

    // Empty field section caches 0 lines cleanly.
    let empty = [0x00, 0x00];
    assert!(
      decode_and_cache(
        &empty,
        &mut [],
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      )
      .is_ok()
    );
    assert!(cache.has_lines_for(empty.len()));
    let lines = cache.lines_for(empty.len()).unwrap();
    assert!(lines.is_empty());
    let mut empty_iter = field_lines_from_cache(&empty, &[], lines);
    assert!(empty_iter.next().unwrap().is_none());
    // Malformed prefix clears any prior cache entry and leaves the cache empty.
    assert!(matches!(
      decode_and_cache(
        &[0x01, 0x00],
        &mut [],
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::Protocol(QpackError::DynamicReference))
    ));
    assert!(cache.is_empty());
    assert!(!cache.has_lines_for(2));
  }

  #[test]
  fn section_cache_falls_back_when_cumulative_scratch_exhausted() {
    use crate::qpack::{DecodeSectionError, SectionCache, decode_and_cache};

    // Three lines each with a 6-byte Huffman value (`aaaaaa`): single-line max = 6 B,
    // cumulative = 18 B.
    let section: &[u8] = &[
      0x00, 0x00, // prefix
      0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // :authority: aaaaaa
      0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // :authority: aaaaaa
      0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // :authority: aaaaaa
    ];

    // 8-byte scratch fits each individual line, not 3 cumulatively -> valid streaming fallback.
    let mut cache = SectionCache::empty();
    let mut scratch_8 = [0u8; 8];
    assert!(
      decode_and_cache(
        section,
        &mut scratch_8,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      )
      .is_ok()
    );
    assert!(cache.is_empty());
    assert!(!cache.has_lines_for(section.len()));

    let mut iter = decode_field_section_into(section, &mut scratch_8).unwrap();
    for _ in 0..3 {
      let pair = iter.next().unwrap().unwrap();
      assert_eq!(
        (pair.name(), pair.value()),
        (":authority", b"aaaaaa".as_slice())
      );
    }
    assert!(iter.next().unwrap().is_none());

    // 5-byte scratch cannot fit even a single 6-byte line -> LocalLimit, cache cleared.
    let mut scratch_5 = [0u8; 5];
    assert!(matches!(
      decode_and_cache(
        section,
        &mut scratch_5,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::LocalLimit)
    ));
    assert!(cache.is_empty());
    assert!(!cache.has_lines_for(section.len()));
  }

  #[test]
  fn section_cache_falls_back_above_section_cache_cap() {
    use crate::qpack::{SECTION_CACHE_CAP, SectionCache, decode_and_cache, field_lines_from_cache};

    let mut at_cap = [0xcfu8; SECTION_CACHE_CAP + 2];
    at_cap[0] = 0x00;
    at_cap[1] = 0x00;

    let mut cache = SectionCache::empty();
    let mut scratch = [0u8; 16];
    assert!(
      decode_and_cache(
        &at_cap,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      )
      .is_ok()
    );
    assert!(cache.has_lines_for(at_cap.len()));
    let lines = cache.lines_for(at_cap.len()).unwrap();
    assert_eq!(lines.len(), SECTION_CACHE_CAP);
    let mut iter = field_lines_from_cache(&at_cap, &scratch, lines);
    for _ in 0..SECTION_CACHE_CAP {
      let pair = iter.next().unwrap().unwrap();
      assert_eq!(
        (pair.name(), pair.value()),
        (":method", b"CONNECT".as_slice())
      );
    }
    assert!(iter.next().unwrap().is_none());

    let mut over_cap = [0xcfu8; SECTION_CACHE_CAP + 3];
    over_cap[0] = 0x00;
    over_cap[1] = 0x00;
    assert!(
      decode_and_cache(
        &over_cap,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      )
      .is_ok()
    );
    assert!(!cache.has_lines_for(over_cap.len()));
  }

  #[test]
  fn section_cache_wire_error_overrides_local_limit_and_cumulative_overflow() {
    use crate::qpack::{DecodeSectionError, SectionCache, decode_and_cache};

    // Line 1 uses 6 bytes of 8-byte scratch; line 2 overflows remaining 2 bytes with a
    // valid Huffman name and a bad-padding Huffman value -> wire error must win.
    let bad_huff_after_fill: &[u8] = &[
      0x00, 0x00, // prefix
      0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // :authority: aaaaaa (fills 6/8 bytes)
      0x2c, 0x18, 0xc6, 0x31, 0x8f, // Huffman name `aaaaaa`
      0x84, 0x18, 0xc6, 0x31, 0x8e, // Huffman value with bad trailing padding
    ];
    let mut cache = SectionCache::empty();
    let mut scratch = [0u8; 8];
    assert!(matches!(
      decode_and_cache(
        bad_huff_after_fill,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::Protocol(QpackError::HuffmanPadding))
    ));
    assert!(!cache.has_lines_for(bad_huff_after_fill.len()));

    // Line 1 uses 6/8 scratch; line 2 has a non-UTF-8 field name; line 3 is static index 99.
    let local_then_bad_idx: &[u8] = &[
      0x00, 0x00, // prefix
      0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // :authority: aaaaaa
      0x22, 0x80, 0xff, 0x01, b'1', // non-UTF-8 field name -> InvalidString
      0xff, 0x24, // static index 99 (out of range)
    ];
    assert!(matches!(
      decode_and_cache(
        local_then_bad_idx,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::Protocol(QpackError::BadStaticIndex))
    ));
    assert!(!cache.has_lines_for(local_then_bad_idx.len()));
  }

  #[test]
  fn decode_and_cache_handles_tight_1025_scratch_without_speculative_overflow() {
    use crate::qpack::{DecodeSectionError, SectionCache, decode_and_cache};

    // Two valid fields fitting individually in 1,025 B scratch, but not cumulatively:
    // line 1 consumes 2 B (`00`), leaving 1,023 B for a 640-byte Huffman value (1,024 B).
    let mut section = [0u8; 12 + 640];
    section[..12].copy_from_slice(&[
      0x00, 0x00, // prefix
      0x21, b'x', 0x82, 0x00, 0x3f, // x: "00" (2 decoded bytes)
      0x21, b'y', 0xff, 0x81, 0x04, // y: 640-byte Huffman value (1,024 '0's)
    ]);

    let mut cache = SectionCache::empty();
    let mut scratch = [0xAAu8; 1025];
    assert!(
      decode_and_cache(
        &section,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      )
      .is_ok()
    );
    assert!(!cache.has_lines_for(section.len()));
    // Line 2 streamed directly into scratch[0..1024], leaving scratch[1024] untouched.
    assert!(scratch[..1024].iter().all(|&b| b == b'0'));
    assert_eq!(scratch[1024], 0xAA);

    // Malformed final padding (641 zero bytes) still returns HuffmanPadding at 1,024 B scratch.
    let mut bad = [0u8; 12 + 641];
    bad[..12].copy_from_slice(&[
      0x00, 0x00, // prefix
      0x21, b'x', 0x82, 0x00, 0x3f, // x: "00"
      0x21, b'y', 0xff, 0x82, 0x04, // y: 641-byte Huffman value (bad trailing padding)
    ]);
    assert!(matches!(
      decode_and_cache(
        &bad,
        &mut scratch[..1024],
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::Protocol(QpackError::HuffmanPadding))
    ));
    assert!(!cache.has_lines_for(bad.len()));
  }

  #[test]
  fn field_lines_latches_wire_error_while_keeping_buffer_and_invalid_string_resumable() {
    use crate::qpack::{QpackError, decode_field_section_into};

    // `00 00 5f 54 d1` -> static name index 99 (BadStaticIndex)
    // followed by 0xd1 (`:method: GET`). Second next() MUST repeat BadStaticIndex.
    let mut scratch = [0u8; 64];
    let mut lines =
      decode_field_section_into(&[0x00, 0x00, 0x5f, 0x54, 0xd1], &mut scratch).expect("prefix ok");
    assert_eq!(lines.next().err(), Some(QpackError::BadStaticIndex));
    assert_eq!(lines.next().err(), Some(QpackError::BadStaticIndex));

    // Local limits (`InvalidString` on non-UTF-8 field names and `Buffer`) remain
    // resumable so callers can keep scanning for a later wire error; obs-text
    // field values (`0x80..=0xFF`) decode cleanly as raw bytes (RFC 9110 §5.5).
    let invalid_utf8_name_then_get: &[u8] = &[
      0x00, 0x00, // prefix
      0x22, 0x80, 0xff, 0x01, b'1', // non-UTF-8 field name -> InvalidString
      0xd1, // :method: GET
    ];
    let mut lines2 = decode_field_section_into(invalid_utf8_name_then_get, &mut scratch).unwrap();
    assert_eq!(lines2.next().err(), Some(QpackError::InvalidString));
    let p = lines2.next().unwrap().expect("resumed after InvalidString");
    assert_eq!((p.name(), p.value()), (":method", b"GET".as_slice()));
    assert!(lines2.next().unwrap().is_none());

    // Obs-text raw value bytes decode cleanly (never InvalidString).
    let obs_text_val: &[u8] = &[
      0x00, 0x00, // prefix
      0x24, b'e', b't', b'a', b'g', 0x02, 0x80, 0xff, // etag: <obs-text>
    ];
    let mut lines_obs = decode_field_section_into(obs_text_val, &mut scratch).unwrap();
    let p_obs = lines_obs.next().unwrap().expect("obs-text value ok");
    assert_eq!(
      (p_obs.name(), p_obs.value()),
      ("etag", [0x80u8, 0xff].as_slice())
    );
    assert_eq!(p_obs.value_str(), None);

    // Buffer error (too-small Huffman scratch) also remains resumable.
    let huff_then_get: &[u8] = &[
      0x00, 0x00, // prefix
      0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // :authority: aaaaaa (6B > 2B scratch)
      0xd1, // :method: GET
    ];
    let mut tiny = [0u8; 2];
    let mut lines3 = decode_field_section_into(huff_then_get, &mut tiny).unwrap();
    assert!(matches!(lines3.next(), Err(QpackError::Buffer(_))));
    let p = lines3.next().unwrap().expect("resumed after Buffer");
    assert_eq!((p.name(), p.value()), (":method", b"GET".as_slice()));
  }

  #[test]
  fn static_codec_preserves_never_index_and_marks_four_sensitive_names() {
    use crate::{
      headers::HeaderField,
      qpack::{
        SectionCache, decode_and_cache, decode_field_section_into, encode_field_section_from,
        field_lines_from_cache,
      },
    };

    let fields = [
      HeaderField::new(":method", b"GET"),
      HeaderField::never_indexed("x-api-key", b"secret-1"),
      HeaderField::never_indexed(":path", b"/private"),
      HeaderField::new("authorization", b"Bearer tok"),
      HeaderField::new("proxy-authorization", b"Basic abc"),
      HeaderField::new("cookie", b"sid=1"),
      HeaderField::new("set-cookie", b"sid=2"),
      HeaderField::new("x-obs", &[0x80, 0xfe, 0xff]),
    ];
    let mut wire = [0u8; 256];
    let (n, _) = encode_field_section_from(&fields[..], &mut wire, None).unwrap();

    // Streaming decode preserves never_index == true on the explicit N=1 fields
    // and all four built-in sensitive names, and preserves obs-text bytes verbatim.
    let mut scratch = [0u8; 256];
    let mut it = decode_field_section_into(&wire[..n], &mut scratch).unwrap();
    let expected: &[(&str, &[u8], bool)] = &[
      (":method", b"GET", false),
      ("x-api-key", b"secret-1", true),
      (":path", b"/private", true),
      ("authorization", b"Bearer tok", true),
      ("proxy-authorization", b"Basic abc", true),
      ("cookie", b"sid=1", true),
      ("set-cookie", b"sid=2", true),
      ("x-obs", &[0x80, 0xfe, 0xff], false),
    ];
    for &(en, ev, eni) in expected {
      let p = it.next().unwrap().expect("field");
      assert_eq!((p.name(), p.value(), p.never_index()), (en, ev, eni));
    }
    assert!(it.next().unwrap().is_none());

    // Cached decode path (`decode_and_cache` -> `field_lines_from_cache`)
    // preserves `never_index()` and obs-text bytes identically.
    let mut cache = SectionCache::empty();
    decode_and_cache(
      &wire[..n],
      &mut scratch,
      &mut cache,
      crate::qpack::SectionLimits::DEFAULT,
    )
    .unwrap();
    let lines = cache.lines_for(n).expect("cached");
    let mut cached_it = field_lines_from_cache(&wire[..n], &scratch, lines);
    for &(en, ev, eni) in expected {
      let p = cached_it.next().unwrap().expect("cached field");
      assert_eq!((p.name(), p.value(), p.never_index()), (en, ev, eni));
    }
    assert!(cached_it.next().unwrap().is_none());
  }

  #[test]
  fn static_decode_and_cache_enforces_line_and_byte_limits_with_wire_precedence() {
    use crate::qpack::{
      DecodeSectionError, MAX_DECODED_FIELD_LINES, QpackError, SectionCache, decode_and_cache,
    };

    // 513 static indexed lines (`:method: GET` = 0xd1) -> LocalLimit.
    let mut over_lines = [0xd1u8; 2 + MAX_DECODED_FIELD_LINES + 1];
    over_lines[0] = 0x00;
    over_lines[1] = 0x00;
    let mut scratch = [0u8; 64];
    let mut cache = SectionCache::empty();
    assert!(matches!(
      decode_and_cache(
        &over_lines,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::LocalLimit)
    ));
    assert!(!cache.has_lines_for(over_lines.len()));

    // Trailing wire error (static index 99 = 0xff, 0x24) after exceeding line
    // limit still surfaces Protocol(BadStaticIndex).
    let mut over_then_wire = [0xd1u8; 2 + MAX_DECODED_FIELD_LINES + 3];
    over_then_wire[0] = 0x00;
    over_then_wire[1] = 0x00;
    let tail = over_then_wire.len() - 2;
    over_then_wire[tail] = 0xff;
    over_then_wire[tail + 1] = 0x24;
    assert!(matches!(
      decode_and_cache(
        &over_then_wire,
        &mut scratch,
        &mut cache,
        crate::qpack::SectionLimits::DEFAULT
      ),
      Err(DecodeSectionError::Protocol(QpackError::BadStaticIndex))
    ));
  }
}
