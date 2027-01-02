//! Link-time panic-freedom verification for `h2-proto` leaf codecs.
//!
//! Static panic-freedom is enforced by the clippy lint wall in `lib.rs`; this
//! test adds the link-time proof by wrapping leaf entry points in
//! [`no_panic::no_panic`] shims compiled in release with fat LTO.
//!
//! Every argument at every call site passes through [`core::hint::black_box`]
//! (with slices passed as slices, never fixed-length arrays) and every return
//! value is consumed so LLVM cannot constant-fold branches away.
//!
//! Under `test-no-panic-lie`, `shim_lie` introduces a reachable panic that MUST
//! fail to link; CI verifies that failure so the proof cannot go vacuous.
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p h2-proto --release --features test-no-panic --test no_panic
//!
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p h2-proto --release --features test-no-panic-lie --test no_panic
//! ```
#![cfg(feature = "test-no-panic")]

macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::hint::black_box;

use h2_proto::{
  __no_panic_internals::{
    continuation_bare_roundtrip, flow_window_ops, frame_decode, frame_decode_header,
    frame_encode_header, frame_encode_variants, hpack_decode_into_bare, hpack_dynamic_table_bare,
    hpack_encode_field_bare, hpack_huffman_roundtrip, hpack_int_roundtrip, hpack_static_lookup,
    priority_ops, settings_roundtrip, stream_fsm_ops, stream_id_ops, validate_fields_roundtrip,
  },
  DEFAULT_MAX_FRAME_SIZE, Flags, FrameHeader, FrameType, StreamId,
  hpack::EntryMeta,
};

no_panic_shim! {
  /// Shim over [`StreamId`] validation, parity, and stepping helpers.
  fn shim_stream_id_ops(raw: u32) -> u32 {
    stream_id_ops(raw)
  }
}

no_panic_shim! {
  /// Shim over [`h2_proto::frame::decode_header`].
  fn shim_decode_header(input: &[u8]) -> bool {
    frame_decode_header(input).is_ok()
  }
}

no_panic_shim! {
  /// Shim over [`h2_proto::frame::encode_header`].
  fn shim_encode_header(header: FrameHeader, out: &mut [u8]) -> bool {
    frame_encode_header(header, out).is_ok()
  }
}

no_panic_shim! {
  /// Shim over [`h2_proto::frame::decode_frame`] covering all frame payload decoders.
  fn shim_decode_frame(input: &[u8], max_frame_size: u32) -> bool {
    frame_decode(input, max_frame_size).is_ok()
  }
}

no_panic_shim! {
  /// Shim over [`h2_proto::frame::Settings`] decode and encode.
  fn shim_settings_roundtrip(payload: &[u8], out: &mut [u8]) -> usize {
    settings_roundtrip(payload, out).unwrap_or(0)
  }
}

no_panic_shim! {
  /// Shim over all outbound HTTP/2 frame encoders.
  fn shim_encode_variants(
    stream_id: StreamId,
    payload: &[u8],
    opaque: &[u8; 8],
    increment: u32,
    code: u32,
    out: &mut [u8],
  ) -> usize {
    frame_encode_variants(stream_id, payload, opaque, increment, code, out)
  }
}

no_panic_shim! {
  /// Shim over HPACK prefixed-integer encode, decode, and length sizing.
  fn shim_hpack_int(
    input: &[u8],
    prefix_bits: u32,
    value: u64,
    flags: u8,
    out: &mut [u8],
  ) -> usize {
    hpack_int_roundtrip(input, prefix_bits, value, flags, out)
  }
}

no_panic_shim! {
  /// Shim over the Huffman code in both directions.
  fn shim_hpack_huffman(input: &[u8], encoded: &[u8], out: &mut [u8]) -> usize {
    hpack_huffman_roundtrip(input, encoded, out)
  }
}

no_panic_shim! {
  /// Shim over HPACK static-table index, name-value, and name lookups.
  fn shim_hpack_static(index: usize, name: &[u8], value: &[u8]) -> usize {
    hpack_static_lookup(index, name, value)
  }
}

no_panic_shim! {
  /// Shim over bare HPACK `DynamicTable::from_buffers`, `insert`, `get_hpack`, and `set_max_size`.
  fn shim_hpack_dynamic_table_bare(
    max_size: u32,
    name: &[u8],
    value: &[u8],
    table_bytes: &mut [u8],
    table_meta: &mut [EntryMeta],
  ) -> usize {
    hpack_dynamic_table_bare(max_size, name, value, table_bytes, table_meta)
  }
}

no_panic_shim! {
  /// Shim over bare HPACK `Encoder::from_buffers` and `encode_field`, at any position of a head.
  fn shim_hpack_encode_field_bare(
    max_size: u32,
    position: u8,
    name: &[u8],
    value: &[u8],
    table_bytes: &mut [u8],
    table_meta: &mut [EntryMeta],
    out: &mut [u8],
  ) -> usize {
    hpack_encode_field_bare(max_size, position, name, value, table_bytes, table_meta, out)
  }
}

no_panic_shim! {
  /// Shim over bare HPACK `Decoder::from_buffers` and `decode_into`.
  fn shim_hpack_decode_into_bare(
    max_size: u32,
    block: &[u8],
    table_bytes: &mut [u8],
    table_meta: &mut [EntryMeta],
    scratch: &mut [u8],
  ) -> usize {
    hpack_decode_into_bare(max_size, block, table_bytes, table_meta, scratch)
  }
}

no_panic_shim! {
  /// Shim over bare `CONTINUATION` frame reassembly.
  fn shim_continuation_bare(
    stream_id_raw: u32,
    frag1: &[u8],
    frag2: &[u8],
    buf: &mut [u8],
  ) -> usize {
    continuation_bare_roundtrip(stream_id_raw, frag1, frag2, buf)
  }
}

no_panic_shim! {
  /// Shim over RFC 9113 §8 and RFC 8441 HTTP/2 header semantic validation.
  fn shim_validate_fields(
    kind_code: u8,
    enable_connect: bool,
    fields: &[(&[u8], &[u8])],
  ) -> usize {
    validate_fields_roundtrip(kind_code, enable_connect, fields)
  }
}

no_panic_shim! {
  /// Shim over RFC 9113 §6.9 send/receive flow-control windows.
  fn shim_flow_window_ops(initial: u32, consume: u32, update: u32, new_initial: u32) -> i64 {
    flow_window_ops(initial, consume, update, new_initial)
  }
}

no_panic_shim! {
  /// Shim over RFC 9113 §5.1 stream FSM, ID tracker, concurrency, and the places of a stream store.
  fn shim_stream_fsm_ops(is_client: bool, peer_id_raw: u32, data_len: u32, wu_inc: u32) -> u32 {
    stream_fsm_ops(is_client, peer_id_raw, data_len, wu_inc)
  }
}

no_panic_shim! {
  /// Shim over RFC 9218 `Priority` and `PriorityOverride` parse/format helpers.
  fn shim_priority_ops(input: &[u8], urgency: u8, incremental: bool) -> usize {
    priority_ops(input, urgency, incremental)
  }
}

#[test]
fn stream_id_is_panic_free() {
  for raw in [0u32, 1, 2, 0x7fff_fffe, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
    black_box(shim_stream_id_ops(black_box(raw)));
  }
}

#[test]
fn frame_header_codec_is_panic_free() {
  let valid = [0x00u8, 0x00, 0x05, 0x00, 0x01, 0x80, 0x00, 0x00, 0x01];
  assert!(shim_decode_header(black_box(valid.as_slice())));
  assert!(!shim_decode_header(black_box([0u8; 4].as_slice())));
  assert!(!shim_decode_header(black_box([].as_slice())));

  let hdr = FrameHeader::new(5, FrameType::Data, Flags::EMPTY, StreamId::from_wire(1)).unwrap();
  let mut out = [0u8; 9];
  assert!(shim_encode_header(
    black_box(hdr),
    black_box(out.as_mut_slice())
  ));
  let mut short = [0u8; 4];
  assert!(!shim_encode_header(
    black_box(hdr),
    black_box(short.as_mut_slice())
  ));
  let invalid_ping = FrameHeader::new(0, FrameType::Ping, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert!(!shim_encode_header(
    black_box(invalid_ping),
    black_box(out.as_mut_slice())
  ));
}

#[test]
fn frame_decode_is_panic_free() {
  // Valid DATA, HEADERS, SETTINGS ACK, PING, GOAWAY, WINDOW_UPDATE, PRIORITY_UPDATE, UNKNOWN.
  let data = [0u8, 0, 2, 0x00, 0x01, 0, 0, 0, 1, b'o', b'k'];
  assert!(shim_decode_frame(
    black_box(data.as_slice()),
    black_box(DEFAULT_MAX_FRAME_SIZE)
  ));
  let settings_ack = [0u8, 0, 0, 0x04, 0x01, 0, 0, 0, 0];
  assert!(shim_decode_frame(
    black_box(settings_ack.as_slice()),
    black_box(DEFAULT_MAX_FRAME_SIZE)
  ));
  let prio_update = [
    0u8, 0, 7, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 1, b'u', b'=', b'0',
  ];
  assert!(shim_decode_frame(
    black_box(prio_update.as_slice()),
    black_box(DEFAULT_MAX_FRAME_SIZE)
  ));
  let unknown = [0u8, 0, 1, 0xfe, 0x00, 0, 0, 0, 0, 0x42];
  assert!(shim_decode_frame(
    black_box(unknown.as_slice()),
    black_box(DEFAULT_MAX_FRAME_SIZE)
  ));
  // Malformed / truncated / oversize inputs.
  let bad_pad = [0u8, 0, 2, 0x00, 0x08, 0, 0, 0, 1, 5, 0];
  assert!(!shim_decode_frame(
    black_box(bad_pad.as_slice()),
    black_box(DEFAULT_MAX_FRAME_SIZE)
  ));
  assert!(!shim_decode_frame(
    black_box([].as_slice()),
    black_box(DEFAULT_MAX_FRAME_SIZE)
  ));
}

#[test]
fn settings_and_encoders_are_panic_free() {
  let raw_settings = [0x00u8, 0x03, 0x00, 0x00, 0x00, 0x64];
  let mut out = [0u8; 64];
  assert_eq!(
    shim_settings_roundtrip(
      black_box(raw_settings.as_slice()),
      black_box(out.as_mut_slice())
    ),
    57
  );
  assert_eq!(
    shim_settings_roundtrip(
      black_box([0u8; 5].as_slice()),
      black_box(out.as_mut_slice())
    ),
    0
  );

  let opaque = *b"12345678";
  assert!(
    shim_encode_variants(
      black_box(StreamId::from_wire(1)),
      black_box(b"hi".as_slice()),
      black_box(&opaque),
      black_box(1024u32),
      black_box(0x01u32),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  let mut tiny = [0u8; 4];
  assert_eq!(
    shim_encode_variants(
      black_box(StreamId::from_wire(1)),
      black_box(b"hi".as_slice()),
      black_box(&opaque),
      black_box(1024u32),
      black_box(0x01u32),
      black_box(tiny.as_mut_slice()),
    ),
    0
  );
}

#[test]
fn hpack_leaf_codecs_are_panic_free() {
  let mut out = [0u8; 64];
  let int_wire = [0x1fu8, 0x9a, 0x0a];
  assert!(
    shim_hpack_int(
      black_box(int_wire.as_slice()),
      black_box(5u32),
      black_box(1337u64),
      black_box(0x20u8),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert_eq!(
    shim_hpack_int(
      black_box([0xffu8; 12].as_slice()),
      black_box(0u32),
      black_box(u64::MAX),
      black_box(0u8),
      black_box(out.as_mut_slice()),
    ),
    0
  );

  let huff_wire = [
    0xf1u8, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
  ];
  assert!(
    shim_hpack_huffman(
      black_box(b"www.example.com".as_slice()),
      black_box(huff_wire.as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  let mut short = [0u8; 4];
  assert!(
    shim_hpack_huffman(
      black_box(b"www.example.com".as_slice()),
      black_box([0xffu8, 0xff, 0xff, 0xfc].as_slice()),
      black_box(short.as_mut_slice()),
    ) > 0
  );

  assert!(
    shim_hpack_static(
      black_box(2usize),
      black_box(b":method".as_slice()),
      black_box(b"GET".as_slice()),
    ) > 0
  );
  assert_eq!(
    shim_hpack_static(
      black_box(0usize),
      black_box(b"x-missing".as_slice()),
      black_box(b"".as_slice()),
    ),
    0
  );
}

#[test]
fn hpack_bare_table_encoder_decoder_are_panic_free() {
  let mut table_bytes = [0u8; 4096];
  let mut table_meta = [EntryMeta::default(); 128];
  assert!(
    shim_hpack_dynamic_table_bare(
      black_box(256u32),
      black_box(b"x-custom".as_slice()),
      black_box(b"value-123".as_slice()),
      black_box(table_bytes.as_mut_slice()),
      black_box(table_meta.as_mut_slice()),
    ) > 0
  );
  let mut tiny_bytes = [0u8; 8];
  let mut tiny_meta = [EntryMeta::default(); 1];
  assert_eq!(
    shim_hpack_dynamic_table_bare(
      black_box(256u32),
      black_box(b"x-custom".as_slice()),
      black_box(b"value-123".as_slice()),
      black_box(tiny_bytes.as_mut_slice()),
      black_box(tiny_meta.as_mut_slice()),
    ),
    0
  );

  let mut out = [0u8; 128];
  let mut encoded_len = 0;
  for position in 0..=9 {
    encoded_len = black_box(shim_hpack_encode_field_bare(
      black_box(256u32),
      black_box(position),
      black_box(b"x-custom".as_slice()),
      black_box(b"value-123".as_slice()),
      black_box(table_bytes.as_mut_slice()),
      black_box(table_meta.as_mut_slice()),
      black_box(out.as_mut_slice()),
    ));
    assert!(encoded_len > 0);
  }
  let mut tiny_out = [0u8; 2];
  assert_eq!(
    shim_hpack_encode_field_bare(
      black_box(256u32),
      black_box(0),
      black_box(b"x-custom".as_slice()),
      black_box(b"value-123".as_slice()),
      black_box(table_bytes.as_mut_slice()),
      black_box(table_meta.as_mut_slice()),
      black_box(tiny_out.as_mut_slice()),
    ),
    0
  );

  let mut scratch = [0u8; 128];
  assert!(
    shim_hpack_decode_into_bare(
      black_box(4096u32),
      black_box(&out[..encoded_len]),
      black_box(table_bytes.as_mut_slice()),
      black_box(table_meta.as_mut_slice()),
      black_box(scratch.as_mut_slice()),
    ) > 0
  );
  black_box(shim_hpack_decode_into_bare(
    black_box(4096u32),
    black_box([0x40u8, 0x81, 0xff].as_slice()),
    black_box(table_bytes.as_mut_slice()),
    black_box(table_meta.as_mut_slice()),
    black_box(tiny_out.as_mut_slice()),
  ));
}

#[test]
fn continuation_and_validate_are_panic_free() {
  let mut buf = [0u8; 32];
  assert_eq!(
    shim_continuation_bare(
      black_box(1u32),
      black_box(b"hello ".as_slice()),
      black_box(b"world".as_slice()),
      black_box(buf.as_mut_slice()),
    ),
    11
  );
  let mut small = [0u8; 2];
  assert_eq!(
    shim_continuation_bare(
      black_box(1u32),
      black_box(b"hello".as_slice()),
      black_box(b"world".as_slice()),
      black_box(small.as_mut_slice()),
    ),
    0
  );

  let req: &[(&[u8], &[u8])] = &[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.com:443"),
    (b":path", b"/test?x=1"),
    (b"host", b"EXAMPLE.COM"),
    (b"te", b"trailers"),
  ];
  assert!(shim_validate_fields(black_box(0u8), black_box(false), black_box(req)) > 0);
  let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-length", b"42")];
  assert!(shim_validate_fields(black_box(1u8), black_box(false), black_box(resp)) > 0);
  let ext: &[(&[u8], &[u8])] = &[
    (b":method", b"CONNECT"),
    (b":protocol", b"websocket"),
    (b":scheme", b"https"),
    (b":path", b"/ws"),
    (b":authority", b"example.com"),
  ];
  assert!(shim_validate_fields(black_box(0u8), black_box(true), black_box(ext)) > 0);
  let bad: &[(&[u8], &[u8])] = &[(b"Connection", b"close")];
  assert_eq!(
    shim_validate_fields(black_box(4u8), black_box(false), black_box(bad)),
    0
  );
}

#[test]
fn flow_and_stream_fsm_are_panic_free() {
  black_box(shim_flow_window_ops(
    black_box(65_535u32),
    black_box(16_384u32),
    black_box(32_768u32),
    black_box(4_096u32),
  ));
  black_box(shim_flow_window_ops(
    black_box(u32::MAX),
    black_box(u32::MAX),
    black_box(0u32),
    black_box(u32::MAX),
  ));
  assert!(
    shim_stream_fsm_ops(
      black_box(true),
      black_box(2u32),
      black_box(128u32),
      black_box(1024u32),
    ) > 0
  );
  black_box(shim_stream_fsm_ops(
    black_box(false),
    black_box(0u32),
    black_box(u32::MAX),
    black_box(0u32),
  ));
}

#[test]
fn priority_codec_is_panic_free() {
  assert!(
    shim_priority_ops(
      black_box(b"u=1, i".as_slice()),
      black_box(2u8),
      black_box(false),
    ) > 0
  );
  black_box(shim_priority_ops(
    black_box(b"u=99, bad=".as_slice()),
    black_box(9u8),
    black_box(true),
  ));
}

#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a reachable panic, fed through `black_box` like the real ones.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x".as_slice())), b'x');
}
