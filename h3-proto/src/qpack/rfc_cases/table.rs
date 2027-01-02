use std::vec::Vec;

use super::{
  super::{
    DynamicDecodeError, DynamicTable, QpackDecoder, QpackEncoder, QpackError,
    decode_field_section_dynamic, push_insert_literal, push_set_capacity,
  },
  drain_encoder_stream, feed_insert_inc, hf, push_prefixed,
};
use crate::{error::H3Error, event::StreamId};

#[test]
fn new_dynamic_table_starts_zero_capacity_and_rejects_inserts() {
  // RFC 9204 §3.2.3: active capacity starts at 0 even when max_capacity > 0.
  let mut dec_table = DynamicTable::new(4096);
  assert_eq!(dec_table.max_capacity(), 4096);
  assert_eq!(dec_table.capacity(), 0);
  assert_eq!(dec_table.insert(b"", b""), Err(QpackError::EntryTooLarge));
  assert_eq!(
    dec_table.insert(b"x-k", b"v"),
    Err(QpackError::EntryTooLarge)
  );
  assert_eq!(dec_table.insert_count(), 0);
  dec_table.set_capacity(64).expect("set capacity 64");
  assert_eq!(dec_table.capacity(), 64);
  assert_eq!(dec_table.insert(b"x-k", b"v"), Ok(0));

  let mut enc_table = DynamicTable::new_encoder(4096);
  assert_eq!(enc_table.max_capacity(), 4096);
  assert_eq!(enc_table.capacity(), 0);
  assert_eq!(
    enc_table.insert(b"x-k", b"v"),
    Err(QpackError::EntryTooLarge)
  );
  assert_eq!(enc_table.insert_count(), 0);

  // QpackDecoder rejects encoder-stream insertions before Set Dynamic Table Capacity.
  let mut dec_reject = QpackDecoder::new(4096, 4);
  assert_eq!(dec_reject.table().max_capacity(), 4096);
  assert_eq!(dec_reject.table().capacity(), 0);
  let mut insert_only = Vec::new();
  push_insert_literal(&mut insert_only, b"x-k", b"v").expect("encode insert");
  assert_eq!(
    dec_reject.feed_encoder_stream(&insert_only, |_| {}),
    Err(H3Error::QpackEncoderStreamError)
  );
  assert_eq!(dec_reject.table().insert_count(), 0);

  // After Set Dynamic Table Capacity sets a non-zero capacity, insertion succeeds.
  let mut dec_ok = QpackDecoder::new(4096, 4);
  let mut cap_then_insert = Vec::new();
  push_set_capacity(&mut cap_then_insert, 128).expect("encode set capacity");
  push_insert_literal(&mut cap_then_insert, b"x-k", b"v").expect("encode insert");
  dec_ok
    .feed_encoder_stream(&cap_then_insert, |_| {})
    .expect("set capacity enables insertion");
  assert_eq!(dec_ok.table().capacity(), 128);
  assert_eq!(dec_ok.table().insert_count(), 1);
  assert_eq!(
    dec_ok.table().get_abs(0),
    Ok((b"x-k".as_slice(), b"v".as_slice()))
  );
}

#[test]
fn encoder_eviction_stops_at_first_unacknowledged_entry() {
  // RFC 9204 §2.1.1 / §3.2.2: populate [abs=0 (acked, 40B), abs=1 (unacked, 40B)]
  // inside capacity 100 (total 80B, free 20B).
  let mut table = DynamicTable::new_encoder(100);
  table.set_capacity(100).expect("set capacity 100");
  assert_eq!(table.insert(b"a0", b"000000"), Ok(0)); // 2 + 6 + 32 = 40B
  assert_eq!(table.insert(b"a1", b"111111"), Ok(1)); // 2 + 6 + 32 = 40B
  assert_eq!(table.size(), 80);

  // Acknowledge only entry 0 (known_received_count = 1); entry 1 stays unacknowledged.
  table
    .increment_known_received_up_to(1, 2)
    .expect("ack entry 0");
  assert_eq!(table.known_received_count(), 1);

  // A 70B insert requires target size 30: evicting only acked entry 0 leaves 40B > 30B,
  // and eviction must stop before unacked entry 1 without disturbing entry 0.
  assert_eq!(
    table.insert(b"big", &[b'x'; 35]),
    Err(QpackError::EvictionBlocked)
  );
  assert_eq!(table.dropped_count(), 0);
  assert_eq!(table.insert_count(), 2);
  assert_eq!(table.len(), 2);
  assert_eq!(table.size(), 80);
  assert_eq!(
    table.get_abs(0),
    Ok((b"a0".as_slice(), b"000000".as_slice()))
  );
  assert_eq!(
    table.get_abs(1),
    Ok((b"a1".as_slice(), b"111111".as_slice()))
  );

  // Shrinking capacity to 30B also requires evicting unacked entry 1 and must fail cleanly.
  assert_eq!(table.set_capacity(30), Err(QpackError::EvictionBlocked));
  assert_eq!(table.capacity(), 100);
  assert_eq!(table.dropped_count(), 0);
  assert_eq!(table.len(), 2);

  // A 60B insert requires target size 40: evicting only acked entry 0 suffices while
  // preserving unacked entry 1 intact.
  assert_eq!(table.insert(b"mid", &[b'y'; 25]), Ok(2)); // 3 + 25 + 32 = 60B
  assert_eq!(table.dropped_count(), 1);
  assert_eq!(table.insert_count(), 3);
  assert_eq!(table.size(), 100);
  assert_eq!(table.get_abs(0), Err(QpackError::BadDynamicIndex));
  assert_eq!(
    table.get_abs(1),
    Ok((b"a1".as_slice(), b"111111".as_slice()))
  );
  assert_eq!(
    table.get_abs(2),
    Ok((b"mid".as_slice(), [b'y'; 25].as_slice()))
  );
}

#[test]
fn insert_count_increment_u64_overflow_rejected() {
  // RFC 9204 §4.4.3: Known Received Count + Increment overflowing u64::MAX must fail.
  let mut table = DynamicTable::new_encoder(256);
  table.set_capacity(256).expect("set capacity");
  table.insert(b"x-k", b"v").expect("insert");
  table
    .increment_known_received_up_to(1, 1)
    .expect("krc -> 1");
  assert_eq!(
    table.increment_known_received_up_to(u64::MAX, u64::MAX),
    Err(QpackError::BadInteger)
  );
  assert_eq!(table.known_received_count(), 1);

  // Direct QpackEncoder decoder-stream path: krc = 1, then valid u64::MAX increment.
  let mut enc = QpackEncoder::new(256);
  enc.configure_peer(256, 4);
  let pairs = [hf("x-ovf", "val")];
  let mut wire = [0u8; 128];
  let _ = enc
    .encode_pairs(Some(StreamId::new(0)), &pairs, &mut wire)
    .expect("encode");
  let _ = drain_encoder_stream(&mut enc);
  feed_insert_inc(&mut enc, 1).expect("krc -> 1");
  assert_eq!(enc.table().known_received_count(), 1);

  assert_eq!(
    feed_insert_inc(&mut enc, u64::MAX),
    Err(H3Error::QpackDecoderStreamError)
  );
  assert_eq!(enc.table().known_received_count(), 1);

  // Deferred decoder-stream path (in-flight encoder poll with pending increment 1).
  let mut enc_def = QpackEncoder::new(256);
  enc_def.configure_peer(256, 4);
  let _ = enc_def
    .encode_pairs(Some(StreamId::new(0)), &pairs, &mut wire)
    .expect("encode deferred");
  assert!(enc_def.poll_encoder_stream().is_some());
  feed_insert_inc(&mut enc_def, 1).expect("defer inc 1 while in flight");
  assert_eq!(
    feed_insert_inc(&mut enc_def, u64::MAX),
    Err(H3Error::QpackDecoderStreamError)
  );
  assert_eq!(enc_def.table().known_received_count(), 0);
}

#[test]
fn dynamic_index_resolution_extreme_u64_max_returns_error() {
  // RFC 9204 §3.2.5 / §3.2.6: populate abs=0 so wrapping arithmetic to 0 would falsely succeed.
  let mut table = DynamicTable::with_capacity(256, 256).expect("table");
  assert_eq!(table.insert(b"x-entry", b"zero"), Ok(0));

  for (base, ric, rel) in [
    (u64::MAX, 1, u64::MAX),
    (0, 1, u64::MAX),
    (u64::MAX, u64::MAX, u64::MAX),
    (u64::MAX, u64::MAX, 0),
  ] {
    assert_eq!(
      table.get_pre_base_tagged(base, ric, rel),
      Err(QpackError::BadDynamicIndex),
      "pre-base base={base} ric={ric} rel={rel}"
    );
  }

  for (base, ric, post_base) in [
    (u64::MAX, 1, 1),
    (u64::MAX, 1, u64::MAX),
    (1, 1, u64::MAX),
    (u64::MAX, u64::MAX, u64::MAX),
  ] {
    assert_eq!(
      table.get_post_base_tagged(base, ric, post_base),
      Err(QpackError::BadDynamicIndex),
      "post-base base={base} ric={ric} post_base={post_base}"
    );
  }

  // Wire-level verification: prefix RIC=1, Sign=0, DeltaBase=u64::MAX-1 -> Base=u64::MAX.
  let mut base_max_prefix = Vec::new();
  push_prefixed(&mut base_max_prefix, 2, 8, 0x00); // EncRIC=2 -> RIC=1 (cap 256)
  push_prefixed(&mut base_max_prefix, u64::MAX - 1, 7, 0x00); // Base = 1 + (u64::MAX - 1)

  let mut out = Vec::new();
  // Pre-base dynamic indexed rel=u64::MAX.
  let mut pre_wire = base_max_prefix.clone();
  push_prefixed(&mut pre_wire, u64::MAX, 6, 0x80);
  assert_eq!(
    decode_field_section_dynamic(&pre_wire, &table, &mut out),
    Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
  );

  // Post-base indexed idx=1 (would wrap u64::MAX + 1 to 0) and idx=u64::MAX.
  for post_idx in [1u64, u64::MAX] {
    let mut post_wire = base_max_prefix.clone();
    push_prefixed(&mut post_wire, post_idx, 4, 0x10);
    assert_eq!(
      decode_field_section_dynamic(&post_wire, &table, &mut out),
      Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex))
    );
  }
}
