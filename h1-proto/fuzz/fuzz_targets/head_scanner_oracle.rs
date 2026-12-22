//! Differential fuzz target comparing the SWAR / `memspan` single-pass head
//! scanners against the frozen `ea08a85` scalar reference scanner on verdict,
//! error kind, byte offset, parsed fields, key-field folding, and head end.
#![no_main]

use h1_proto::{__fuzz_oracle::assert_scanner_matches_oracle, MAX_HEAD_BYTES, MAX_HEADERS};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

fuzz_target!(|data: &[u8]| {
  // Raw input under default caps so direct libFuzzer byte mutations hit HTTP
  // heads without an Unstructured prefix shift.
  assert_scanner_matches_oracle(data, &[], MAX_HEAD_BYTES, MAX_HEADERS, 4);

  // Structured caps and incremental watermark split points.
  let mut u = Unstructured::new(data);
  let Ok(max_head_bytes) = u.int_in_range(0usize..=MAX_HEAD_BYTES + 64) else {
    return;
  };
  let Ok(max_headers) = u.int_in_range(0usize..=MAX_HEADERS + 8) else {
    return;
  };
  let Ok(leading_empty) = u.int_in_range(0usize..=8) else {
    return;
  };
  let Ok(split_count) = u.int_in_range(0usize..=16) else {
    return;
  };
  let mut splits = Vec::with_capacity(split_count);
  for _ in 0..split_count {
    let Ok(cut) = u.int_in_range(0usize..=MAX_HEAD_BYTES + 64) else {
      return;
    };
    splits.push(cut);
  }
  splits.sort_unstable();
  let payload = u.take_rest();
  assert_scanner_matches_oracle(payload, &splits, max_head_bytes, max_headers, leading_empty);
});
