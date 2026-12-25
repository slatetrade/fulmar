//! What a build without an allocator has: the frames and HPACK, over memory of
//! the caller. A `Connection` needs a heap.
//!
//! ```sh
//! cargo test -p h2-proto --no-default-features --test without_alloc
//! ```

use h2_proto::{
  DEFAULT_MAX_FRAME_SIZE, Limits, Priority, RawFrame, StreamId,
  frame::{decode_frame, encode_data, encode_headers, encode_priority_update, encode_settings},
  hpack::{DecodeStatus, Decoder, Encoder, EntryMeta, IndexingPolicy},
};

const FIELDS: [(&[u8], &[u8]); 5] = [
  (b":method", b"POST"),
  (b":scheme", b"https"),
  (b":authority", b"slices.example"),
  (b":path", b"/echo"),
  (b"x-kept", b"in the table of the caller"),
];

#[test]
fn frames_and_hpack_round_trip_over_slices() {
  let sid = StreamId::new(1).expect("sid");
  let mut wire = [0u8; 512];

  let mut enc_bytes = [0u8; 512];
  let mut enc_meta = [EntryMeta::default(); 16];
  let mut enc = Encoder::from_buffers(512, &mut enc_bytes, &mut enc_meta).expect("encoder");
  let mut dec_bytes = [0u8; 4096];
  let mut dec_meta = [EntryMeta::default(); 128];
  let mut dec = Decoder::from_buffers(4096, &mut dec_bytes, &mut dec_meta).expect("decoder");
  let mut scratch = [0u8; 64];

  // The second block takes from the tables what the first one put there.
  let mut block_lens = [0usize; 2];
  for block_len in &mut block_lens {
    let mut block = [0u8; 256];
    let mut at = 0usize;
    for (name, value) in FIELDS {
      at += enc
        .encode_field(name, value, IndexingPolicy::Index, &mut block[at..])
        .expect("encode_field");
    }
    let n = encode_headers(sid, &block[..at], false, true, None, &mut wire).expect("HEADERS");
    let (consumed, raw) = decode_frame(&wire[..n], DEFAULT_MAX_FRAME_SIZE).expect("frame");
    assert_eq!(consumed, n);
    let RawFrame::Headers(headers) = raw else {
      panic!("expected HEADERS, got {raw:?}");
    };
    let mut seen = 0usize;
    let status = dec
      .decode_into(headers.fragment(), &mut scratch, |field| {
        assert_eq!((field.name(), field.value()), FIELDS[seen]);
        seen += 1;
      })
      .expect("decode_into");
    assert_eq!(status, DecodeStatus::Complete);
    assert_eq!(seen, FIELDS.len());
    *block_len = at;
  }
  assert!(block_lens[1] < block_lens[0]);

  let n = encode_data(sid, b"no heap", true, &mut wire).expect("DATA");
  let (_, raw) = decode_frame(&wire[..n], DEFAULT_MAX_FRAME_SIZE).expect("frame");
  assert!(matches!(raw, RawFrame::Data(d) if d.payload() == b"no heap" && d.end_stream()));

  let settings = Limits::for_client().to_settings(true);
  let n = encode_settings(&settings, &mut wire).expect("SETTINGS");
  let (_, raw) = decode_frame(&wire[..n], DEFAULT_MAX_FRAME_SIZE).expect("frame");
  assert!(matches!(raw, RawFrame::Settings(s) if !s.is_ack() && s.param_count() > 0));

  let n = encode_priority_update(sid, b"u=1, i", &mut wire).expect("PRIORITY_UPDATE");
  let (_, raw) = decode_frame(&wire[..n], DEFAULT_MAX_FRAME_SIZE).expect("frame");
  let RawFrame::PriorityUpdate(update) = raw else {
    panic!("expected PRIORITY_UPDATE, got {raw:?}");
  };
  assert_eq!(update.prioritized_element_id(), sid);
  assert_eq!(
    Priority::parse(update.priority_field_value()),
    Priority::new(1, true)
  );
}
