//! Fuzz target: QUIC packet payload frame iteration, ACK range traversal, and
//! canonical re-encoding of every decoded frame.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quic_proto::{
  Frame, PacketType,
  frame::{decode_frame, decode_payload},
};

fuzz_target!(|data: &[u8]| {
  let Ok(iter) = decode_payload(data) else {
    return;
  };
  let mut buf = Vec::new();
  for item in iter {
    let Ok(frame) = item else {
      break;
    };
    let _ = frame.allowed_in(PacketType::Initial);
    let _ = frame.allowed_in(PacketType::ZeroRtt);
    let _ = frame.allowed_in(PacketType::Handshake);
    let _ = frame.allowed_in(PacketType::OneRtt);
    let _ = frame.is_ack_eliciting();
    let _ = frame.is_probing();

    if let Frame::Ack(ack) = frame {
      let mut count = 0usize;
      let mut prev_smallest: Option<u64> = None;
      for range in ack.ranges() {
        assert!(range.smallest() <= range.largest());
        if let Some(prev) = prev_smallest {
          assert!(range.largest() + 2 <= prev);
        }
        prev_smallest = Some(range.smallest());
        count += 1;
      }
      assert_eq!(count, ack.range_count());
    }

    let needed = frame
      .encoded_len()
      .expect("decoded frame must be encodable");
    buf.resize(needed, 0);
    let written = frame.encode(&mut buf).expect("re-encode decoded frame");
    assert_eq!(written, needed);

    let (re_consumed, re_decoded) = decode_frame(&buf[..written]).expect("re-decode frame");
    assert_eq!(re_consumed, written);
    assert_eq!(re_decoded, frame);
  }
});
