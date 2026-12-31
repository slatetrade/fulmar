//! W12: quic-proto's wire-format hot paths.
//!
//! Each row executes `n` operations inside the measured region with zero heap
//! allocations and pre-encoded wire inputs built outside the region:
//!
//! - `quic_short_header`: Step-1 `decode_packet` + Step-2 `decode_unprotected`
//!   + `packet_number::decode` over an 8-byte-CID 1-RTT short header.
//! - `quic_stream_frame`: `frame::decode_frame` over a `STREAM` frame with
//!   offset, explicit length, and 64-byte payload.
//! - `quic_ack_1`, `quic_ack_8`, `quic_ack_64`: `frame::decode_frame` plus full
//!   infallible traversal of `AckFrame::ranges()` for 1, 8, and 64 ranges.
//! - `quic_recovery_ack_1000`: `n` packets placed in flight (500 at `lo`, 1,000
//!   at `hi`) and one `ACK` acknowledging every second packet.
//! - `quic_received_in_order`: `n` pairs of in-order eliciting packets received,
//!   each followed by encoding an `ACK` for two and pruning the range.

use std::hint::black_box;

use quic_proto::{
  __bench::{BenchReceived, BenchRecovery},
  AckRange, ConnectionId, EncodedPacketNumber, Frame, PacketNumberLen, ShortHeader, StreamFrame,
  frame::{decode_frame, encode_ack},
  packet::decode_packet,
  packet_number,
};

use super::Region;

pub(super) fn short_header(n: usize, region: &mut Region<'_>) {
  let cid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte CID");
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234);
  let hdr = ShortHeader::new(cid, true, false, pn);
  let mut wire = [0u8; 64];
  let written = hdr.encode(&mut wire).expect("encode short header");
  let pkt_len = written.len() + 32;
  let pkt = &wire[..pkt_len];

  let check = || -> u64 {
    let (_, parsed) = decode_packet(pkt, 8).expect("step 1");
    let unprot = parsed.decode_unprotected(pkt).expect("step 2");
    packet_number::decode(Some(0x1230), unprot.truncated_pn(), unprot.pn_len())
  };
  assert_eq!(check(), 0x1234);

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let slice = black_box(pkt);
      let (_, parsed) = decode_packet(slice, 8).expect("step 1");
      let unprot = parsed.decode_unprotected(slice).expect("step 2");
      let full = packet_number::decode(Some(0x1230), unprot.truncated_pn(), unprot.pn_len());
      acc = acc
        .wrapping_add(full)
        .wrapping_add(unprot.payload().len() as u64);
    }
    black_box(acc);
  });
}

pub(super) fn stream_frame(n: usize, region: &mut Region<'_>) {
  let payload = [0x5au8; 64];
  let frame = Frame::Stream(StreamFrame::new(4, 16_384, &payload, false).expect("stream frame"));
  let mut wire = [0u8; 128];
  let len = frame.encode(&mut wire).expect("encode stream frame");
  let encoded = &wire[..len];

  let (consumed, decoded) = decode_frame(encoded).expect("decode stream frame");
  assert_eq!(consumed, len);
  assert_eq!(decoded, frame);

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      let (_, f) = decode_frame(black_box(encoded)).expect("decode stream frame");
      if let Frame::Stream(s) = f {
        acc = acc
          .wrapping_add(s.stream_id() as usize)
          .wrapping_add(s.offset() as usize)
          .wrapping_add(s.data().len());
      }
    }
    black_box(acc);
  });
}

fn ack_ranges_workload(range_count: usize, n: usize, region: &mut Region<'_>) {
  let mut ranges = Vec::with_capacity(range_count);
  let mut cursor = 10u64;
  for _ in 0..range_count {
    let smallest = cursor;
    let largest = smallest + 3;
    ranges.push(AckRange::new(smallest, largest).expect("ack range"));
    cursor = largest + 3;
  }
  ranges.reverse();

  let mut wire = vec![0u8; 16 + range_count * 8];
  let len = encode_ack(25, &ranges, None, &mut wire).expect("encode ack");
  let encoded = &wire[..len];

  let (consumed, decoded) = decode_frame(encoded).expect("decode ack");
  assert_eq!(consumed, len);
  let Frame::Ack(ack) = decoded else {
    panic!("expected ACK frame");
  };
  assert_eq!(ack.ranges().count(), range_count);

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let (_, f) = decode_frame(black_box(encoded)).expect("decode ack");
      if let Frame::Ack(a) = f {
        for r in a.ranges() {
          acc = acc.wrapping_add(r.smallest()).wrapping_add(r.largest());
        }
      }
    }
    black_box(acc);
  });
}

pub(super) fn ack_1(n: usize, region: &mut Region<'_>) {
  ack_ranges_workload(1, n, region);
}

pub(super) fn ack_8(n: usize, region: &mut Region<'_>) {
  ack_ranges_workload(8, n, region);
}

pub(super) fn ack_64(n: usize, region: &mut Region<'_>) {
  ack_ranges_workload(64, n, region);
}

pub(super) fn recovery_ack_1000(n: usize, region: &mut Region<'_>) {
  // Acknowledge every second packet: 0, 2, 4, ..., n-2 (descending).
  let mut ranges = Vec::with_capacity(n / 2);
  let mut pn = 0u64;
  while (pn as usize) < n {
    ranges.push(AckRange::new(pn, pn).expect("ack range"));
    pn += 2;
  }
  ranges.reverse();

  let mut wire = vec![0u8; 16 + ranges.len() * 8];
  let len = encode_ack(8, &ranges, None, &mut wire).expect("encode ack");
  let (_, Frame::Ack(ack)) = decode_frame(&wire[..len]).expect("decode ack") else {
    panic!("expected ACK frame");
  };

  let mut bench = BenchRecovery::new(n).expect("reserve bench recovery");
  assert!(bench.run_ack_every_second(&ack) > 0);

  region(&mut || {
    black_box(bench.run_ack_every_second(black_box(&ack)));
  });
}

pub(super) fn received_in_order(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchReceived::new();
  let mut out = [0u8; 64];
  assert!(bench.run_in_order_pair(1_000_000, &mut out) > 0);

  let mut now_ns = 2_000_000u64;
  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      now_ns = now_ns.wrapping_add(1_000_000);
      acc = acc.wrapping_add(bench.run_in_order_pair(black_box(now_ns), black_box(&mut out)));
    }
    black_box(acc);
  });
}
