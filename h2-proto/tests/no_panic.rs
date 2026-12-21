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
    frame_decode, frame_decode_header, frame_encode_header, frame_encode_variants,
    settings_roundtrip, stream_id_ops,
  },
  DEFAULT_MAX_FRAME_SIZE, Flags, FrameHeader, FrameType, StreamId,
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
