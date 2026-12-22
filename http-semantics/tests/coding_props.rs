//! Property-based tests for `http-semantics::coding`:
//! - `Content-Encoding` header parsing and `ResponseCodingPlan` invariants;
//! - Chunk-split and output-buffer-size invariance for `Decompressor` across
//!   `gzip`, multi-member `gzip`, `zlib`, raw `deflate` (`ZlibOrRaw`), and
//!   `identity`;
//! - Arbitrary malformed input resilience under tight bomb limits.

use http_semantics::coding::{
  Coding, DecompressLimits, MAX_CODING_STACK_CAPACITY, PartialContentPolicy, ResponseAction,
  ResponseCodingPlan, parse_content_encoding,
};
use proptest::prelude::*;

proptest! {
  #[test]
  fn arbitrary_content_encoding_never_panics(
    lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=48), 0..=4),
    max_stack in 0usize..=20,
  ) {
    let slices: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    if let Ok(stack) = parse_content_encoding(slices.iter().copied(), max_stack) {
      prop_assert!(stack.len() <= MAX_CODING_STACK_CAPACITY);
      let transforms = stack
        .decode_order()
        .iter()
        .filter(|&&c| c != Coding::Identity)
        .count();
      prop_assert!(transforms <= max_stack);
      let applied: Vec<Coding> = stack.applied_order().collect();
      let mut rev = stack.decode_order().to_vec();
      rev.reverse();
      prop_assert_eq!(applied, rev);
    }
  }

  #[test]
  fn valid_coding_stacks_reverse_into_decode_order(
    codings in prop::collection::vec(
      prop_oneof![
        Just((b"gzip".as_slice(), Coding::Gzip)),
        Just((b"X-GZIP".as_slice(), Coding::Gzip)),
        Just((b"deflate".as_slice(), Coding::Deflate)),
        Just((b"identity".as_slice(), Coding::Identity)),
      ],
      0..=4usize,
    ),
  ) {
    let mut header = Vec::new();
    let mut expected_applied = Vec::new();
    for (idx, (tok, coding)) in codings.iter().enumerate() {
      if idx > 0 {
        header.extend_from_slice(b", ");
      }
      header.extend_from_slice(tok);
      expected_applied.push(*coding);
    }

    let limits = DecompressLimits::new().with_max_coding_stack(4);
    let stack = parse_content_encoding([header.as_slice()], limits.max_coding_stack())
      .expect("valid stack");
    let applied: Vec<Coding> = stack.applied_order().collect();
    prop_assert_eq!(applied, expected_applied);

    let plan = ResponseCodingPlan::plan(
      "GET",
      200,
      [header.as_slice()],
      PartialContentPolicy::PreserveEncoded,
      &limits,
    )
    .expect("valid plan");
    let expected_effective: Vec<Coding> = codings
      .iter()
      .rev()
      .map(|&(_, c)| c)
      .filter(|&c| c != Coding::Identity)
      .collect();
    if expected_effective.is_empty() {
      prop_assert_eq!(plan.action(), ResponseAction::PassThrough);
      prop_assert!(!plan.should_strip_content_length());
    } else {
      match plan.action() {
        ResponseAction::Decode(decoded) => {
          prop_assert_eq!(decoded.decode_order(), expected_effective.as_slice());
          prop_assert!(plan.should_strip_content_length());
          prop_assert!(plan.should_strip_content_encoding());
        }
        other => prop_assert!(false, "unexpected action: {other:?}"),
      }
    }
  }
}

#[cfg(feature = "decompress")]
mod decompress_props {
  use http_semantics::coding::{
    Coding, DecompressError, DecompressLimits, Decompressor, DeflateMode, StepStatus, WINDOW_SIZE,
  };
  use proptest::prelude::*;

  const GZIP_ALL_OPT_HDR: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x1F, 0x00, 0x21, 0x43, 0x65, 0x00, 0xFF, 0x08, 0x00, 0x45, 0x58, 0x04, 0x00,
    0x41, 0x42, 0x43, 0x44, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2D, 0x66, 0x69, 0x6C, 0x65, 0x2E,
    0x74, 0x78, 0x74, 0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2D, 0x63, 0x6F, 0x6D, 0x6D, 0x65,
    0x6E, 0x74, 0x2D, 0x74, 0x6F, 0x6B, 0x65, 0x6E, 0x00, 0xBB, 0x3C, 0xCB, 0x2F, 0x28, 0xC9, 0xCC,
    0xCF, 0x4B, 0xCC, 0x51, 0xC8, 0x48, 0x4D, 0x4C, 0x49, 0x2D, 0x52, 0x48, 0xCB, 0x4C, 0xCD, 0x49,
    0x29, 0x56, 0x28, 0x4B, 0x2D, 0xCA, 0x04, 0x32, 0x53, 0x00, 0xB2, 0x07, 0xF3, 0x61, 0x1F, 0x00,
    0x00, 0x00,
  ];
  const GZIP_MULTI_A: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x4B, 0xCB, 0x2C, 0x2A, 0x2E, 0x51,
    0xC8, 0x4D, 0xCD, 0x4D, 0x4A, 0x2D, 0x52, 0x00, 0x00, 0x71, 0x3D, 0x3E, 0xD1, 0x0D, 0x00, 0x00,
    0x00,
  ];
  const GZIP_MULTI_B: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x2B, 0x4E, 0x4D, 0xCE, 0xCF, 0x4B,
    0x51, 0xC8, 0x4D, 0xCD, 0x4D, 0x4A, 0x2D, 0x52, 0x04, 0x00, 0x76, 0xE1, 0xF7, 0xA2, 0x0E, 0x00,
    0x00, 0x00,
  ];
  const ZLIB_HELLO: &[u8] = &[
    0x78, 0xDA, 0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0xD7, 0x51, 0x08, 0x72, 0x73, 0x56, 0x30, 0xB4, 0x34,
    0x35, 0x50, 0xA8, 0xCA, 0xC9, 0x4C, 0x52, 0x04, 0x00, 0x43, 0xDF, 0x05, 0xFD,
  ];
  const RAW_HELLO: &[u8] = &[
    0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0xD7, 0x51, 0x28, 0x4A, 0x2C, 0x57, 0x08, 0x72, 0x73, 0x56, 0x30,
    0xB4, 0x34, 0x35, 0x54, 0x48, 0x49, 0x4D, 0xCB, 0x49, 0x2C, 0x49, 0x55, 0x04, 0x00,
  ];

  fn decode_chunked(
    coding: Coding,
    mode: DeflateMode,
    limits: DecompressLimits,
    wire: &[u8],
    chunk_sizes: &[usize],
    out_buf_len: usize,
  ) -> Result<(Vec<u8>, u64, u64), DecompressError> {
    let mut window = [0u8; WINDOW_SIZE];
    let mut decomp = Decompressor::with_window_and_mode(coding, mode, &mut window, limits);
    let mut out_buf = vec![0u8; out_buf_len];
    let mut decoded = Vec::new();

    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < wire.len() {
      let step_size = chunk_sizes.get(idx).copied().unwrap_or(wire.len() - pos);
      idx += 1;
      let end = pos.saturating_add(step_size).min(wire.len());
      let mut rem = &wire[pos..end];
      pos = end;

      loop {
        let step = decomp.feed(rem, &mut out_buf)?;
        decoded.extend_from_slice(&out_buf[..step.written()]);
        rem = &rem[step.consumed()..];
        match step.status() {
          StepStatus::OutputFull => continue,
          StepStatus::NeedsInput | StepStatus::Done => break,
          _ => unreachable!("unexpected StepStatus"),
        }
      }
    }

    loop {
      let step = decomp.finish(&mut out_buf)?;
      decoded.extend_from_slice(&out_buf[..step.written()]);
      match step.status() {
        StepStatus::OutputFull => continue,
        StepStatus::Done => break,
        StepStatus::NeedsInput => panic!("finish must not return NeedsInput"),
        _ => unreachable!("unexpected StepStatus"),
      }
    }

    Ok((decoded, decomp.total_input(), decomp.total_output()))
  }

  proptest! {
    #[test]
    fn valid_streams_are_chunk_and_output_size_invariant(
      chunk_sizes in prop::collection::vec(0usize..=19, 1..=24),
      out_buf_len in 1usize..=64,
    ) {
      let limits = DecompressLimits::new();

      let (out, tin, tout) = decode_chunked(
        Coding::Gzip,
        DeflateMode::Zlib,
        limits,
        GZIP_ALL_OPT_HDR,
        &chunk_sizes,
        out_buf_len,
      )
      .expect("gzip opt hdr");
      prop_assert_eq!(out.as_slice(), b"optional header fields verified");
      prop_assert_eq!(tin, GZIP_ALL_OPT_HDR.len() as u64);
      prop_assert_eq!(tout, out.len() as u64);

      let mut multi = Vec::with_capacity(GZIP_MULTI_A.len() + GZIP_MULTI_B.len());
      multi.extend_from_slice(GZIP_MULTI_A);
      multi.extend_from_slice(GZIP_MULTI_B);
      let (out, tin, tout) = decode_chunked(
        Coding::Gzip,
        DeflateMode::Zlib,
        limits,
        &multi,
        &chunk_sizes,
        out_buf_len,
      )
      .expect("multi gzip");
      prop_assert_eq!(out.as_slice(), b"first member second member!");
      prop_assert_eq!(tin, multi.len() as u64);
      prop_assert_eq!(tout, out.len() as u64);

      let (out, tin, tout) = decode_chunked(
        Coding::Deflate,
        DeflateMode::Zlib,
        limits,
        ZLIB_HELLO,
        &chunk_sizes,
        out_buf_len,
      )
      .expect("zlib");
      prop_assert_eq!(out.as_slice(), b"Hello, RFC 1950 zlib!");
      prop_assert_eq!(tin, ZLIB_HELLO.len() as u64);
      prop_assert_eq!(tout, out.len() as u64);

      let (out, tin, tout) = decode_chunked(
        Coding::Deflate,
        DeflateMode::ZlibOrRaw,
        limits,
        RAW_HELLO,
        &chunk_sizes,
        out_buf_len,
      )
      .expect("raw deflate");
      prop_assert_eq!(out.as_slice(), b"Hello, raw RFC 1951 deflate!");
      prop_assert_eq!(tin, RAW_HELLO.len() as u64);
      prop_assert_eq!(tout, out.len() as u64);

      let plain = b"identity stream invariant across arbitrary chunking";
      let (out, tin, tout) = decode_chunked(
        Coding::Identity,
        DeflateMode::Zlib,
        limits,
        plain,
        &chunk_sizes,
        out_buf_len,
      )
      .expect("identity");
      prop_assert_eq!(out.as_slice(), plain.as_slice());
      prop_assert_eq!(tin, plain.len() as u64);
      prop_assert_eq!(tout, plain.len() as u64);
    }

    #[test]
    fn arbitrary_input_respects_bounds_and_never_panics(
      wire in prop::collection::vec(any::<u8>(), 0..=128),
      chunk_sizes in prop::collection::vec(1usize..=23, 1..=12),
      out_buf_len in 1usize..=64,
      mode_idx in 0u8..=3u8,
    ) {
      let (coding, mode) = match mode_idx {
        0 => (Coding::Gzip, DeflateMode::Zlib),
        1 => (Coding::Deflate, DeflateMode::Zlib),
        2 => (Coding::Deflate, DeflateMode::ZlibOrRaw),
        _ => (Coding::Identity, DeflateMode::Zlib),
      };
      let limits = DecompressLimits::new()
        .with_max_output_bytes(2048)
        .with_max_header_bytes(64);
      if let Ok((decoded, _tin, tout)) =
        decode_chunked(coding, mode, limits, &wire, &chunk_sizes, out_buf_len)
      {
        prop_assert!(decoded.len() <= 2048);
        prop_assert_eq!(tout, decoded.len() as u64);
      }
    }
  }

  /// Simple bitwise IEEE CRC-32 for constructing gzip test streams.
  fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
      crc ^= u32::from(b);
      for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
      }
    }
    !crc
  }

  /// Builds a >64 KiB (73,788-byte) gzip stream and its raw RFC 1951 DEFLATE
  /// payload exercising the production `MAX_MINIZ_INPUT_CHUNK` (64 MiB),
  /// `miniz_oxide`'s fast inflate loop (>= 14 input bytes, >= 259 output room),
  /// the non-wrapping to wrapping transition at 32 KiB, and exact
  /// distance-32,768 LZ77 back-references across multiple window wraps.
  fn build_distance_32768_stream() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut base = Vec::with_capacity(WINDOW_SIZE);
    for i in 0..WINDOW_SIZE {
      let b = ((i
        .wrapping_mul(251)
        .wrapping_add((i >> 8).wrapping_mul(17))
        .wrapping_add(13))
        & 0xFF) as u8;
      base.push(b);
    }

    let mut expected = Vec::with_capacity(74_000);
    expected.extend_from_slice(&base);

    let mut raw = Vec::with_capacity(39_000);
    // Block 1: non-final 32,768-byte stored block filling the sliding window.
    raw.extend_from_slice(&[0x00, 0x00, 0x80, 0xFF, 0x7F]);
    raw.extend_from_slice(&base);

    // Block 2: final fixed-Huffman block mixing 258-byte and 3-byte matches at
    // exact distance 32,768 with freshly written literals across >2 window wraps.
    struct BitWriter<'a> {
      out: &'a mut Vec<u8>,
      buf: u64,
      bits: u32,
    }
    impl BitWriter<'_> {
      fn put(&mut self, val: u32, width: u32) {
        self.buf |= u64::from(val) << self.bits;
        self.bits += width;
        while self.bits >= 8 {
          self.out.push((self.buf & 0xFF) as u8);
          self.buf >>= 8;
          self.bits -= 8;
        }
      }
      fn put_rev(&mut self, val: u32, width: u32) {
        let rev = val.reverse_bits() >> (32 - width);
        self.put(rev, width);
      }
      fn finish(self) {
        if self.bits > 0 {
          self.out.push((self.buf & 0xFF) as u8);
        }
      }
    }

    let mut bw = BitWriter {
      out: &mut raw,
      buf: 0,
      bits: 0,
    };
    // BFINAL = 1, BTYPE = 01 (fixed Huffman).
    bw.put(0b011, 3);
    for round_i in 0..140usize {
      // Length 258 (symbol 285 -> 8-bit fixed code 0xC5), distance 32,768
      // (code 29, base 24,577, 13 extra bits = 8,191).
      bw.put_rev(0xC5, 8);
      bw.put_rev(29, 5);
      bw.put(32_768 - 24_577, 13);
      let start = expected.len() - WINDOW_SIZE;
      expected.extend_from_within(start..start + 258);

      // Length 3 (symbol 257 -> 7-bit fixed code 1), distance 32,768.
      bw.put_rev(1, 7);
      bw.put_rev(29, 5);
      bw.put(32_768 - 24_577, 13);
      let start = expected.len() - WINDOW_SIZE;
      expected.extend_from_within(start..start + 3);

      // 32 distinct literals so subsequent distance-32,768 matches also copy
      // freshly wrapped window bytes.
      for j in 0..32usize {
        let lit = ((round_i * 41 + j * 19 + 5) & 0xFF) as u8;
        if lit <= 143 {
          bw.put_rev(0x30 + u32::from(lit), 8);
        } else {
          bw.put_rev(0x190 + u32::from(lit - 144), 9);
        }
        expected.push(lit);
      }
    }
    // End-of-block symbol 256 (7-bit code 0).
    bw.put(0, 7);
    bw.finish();

    let crc = crc32_ieee(&expected);
    let mut gzip = Vec::with_capacity(10 + raw.len() + 8);
    gzip.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF]);
    gzip.extend_from_slice(&raw);
    gzip.extend_from_slice(&crc.to_le_bytes());
    gzip.extend_from_slice(&(expected.len() as u32).to_le_bytes());

    (gzip, raw, expected)
  }

  fn cached_distance_32768_stream() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static STREAM: std::sync::OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    STREAM.get_or_init(build_distance_32768_stream)
  }

  fn cached_empty_stored_limit_wire() -> &'static Vec<u8> {
    static WIRE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    WIRE.get_or_init(|| {
      // 13,108 empty stored blocks (65,540 payload bytes) + 10 header + 2 final + 8 trailer = 65,560 bytes.
      let mut wire = Vec::with_capacity(65_560);
      wire.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF]);
      for _ in 0..13_108usize {
        wire.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
      }
      wire.extend_from_slice(&[0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]);
      wire
    })
  }

  #[test]
  fn production_config_distance_32768_fast_loop_and_wrap() {
    let (gzip, raw, expected) = cached_distance_32768_stream();
    assert!(expected.len() > 65_536);

    let limits = DecompressLimits::new();
    let out_sizes: &[usize] = if cfg!(miri) {
      &[512]
    } else {
      &[259, 1024, 65_536]
    };
    for &out_buf_len in out_sizes {
      let (out, tin, tout) = decode_chunked(
        Coding::Gzip,
        DeflateMode::Zlib,
        limits,
        gzip,
        &[gzip.len()],
        out_buf_len,
      )
      .expect("gzip >64 KiB distance-32768");
      assert_eq!(out, *expected);
      assert_eq!(tin, gzip.len() as u64);
      assert_eq!(tout, expected.len() as u64);
    }

    if !cfg!(miri) {
      let (out, tin, tout) = decode_chunked(
        Coding::Deflate,
        DeflateMode::ZlibOrRaw,
        limits,
        raw,
        &[raw.len()],
        4096,
      )
      .expect("raw >64 KiB distance-32768");
      assert_eq!(out, *expected);
      assert_eq!(tin, raw.len() as u64);
      assert_eq!(tout, expected.len() as u64);
    }
  }

  proptest! {
    #[test]
    #[cfg_attr(miri, ignore = "decodes >64 KiB stream across proptest splits")]
    fn production_config_distance_32768_random_splits(
      chunk_sizes in prop::collection::vec(1usize..=8192, 1..=32),
      out_buf_len in 259usize..=65_536,
    ) {
      let (gzip, _raw, expected) = cached_distance_32768_stream();
      let (out, tin, tout) = decode_chunked(
        Coding::Gzip,
        DeflateMode::Zlib,
        DecompressLimits::new(),
        gzip,
        &chunk_sizes,
        out_buf_len,
      )
      .expect("gzip >64 KiB random splits");
      prop_assert_eq!(out.as_slice(), expected.as_slice());
      prop_assert_eq!(tin, gzip.len() as u64);
      prop_assert_eq!(tout, out.len() as u64);
    }

    #[test]
    #[cfg_attr(miri, ignore = "exercises >64 KiB input-limit streams across proptest splits")]
    fn input_limit_exceeded_is_split_invariant(
      chunk_sizes in prop::collection::vec(0usize..=4096, 1..=32),
      out_buf_len in 1usize..=4096,
    ) {
      let wire = cached_empty_stored_limit_wire();
      // With `max_header_bytes = 16`, input budget at 0 output is `16 + 65_536 = 65_552` bytes,
      // so the 65,560-byte zero-output stream exceeds the input limit identically across all splits.
      let limits = DecompressLimits::new().with_max_header_bytes(16);
      let res = decode_chunked(
        Coding::Gzip,
        DeflateMode::Zlib,
        limits,
        wire,
        &chunk_sizes,
        out_buf_len,
      );
      prop_assert_eq!(res, Err(DecompressError::InputLimitExceeded));
    }
  }
}
