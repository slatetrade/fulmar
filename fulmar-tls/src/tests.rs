use super::*;

#[test]
fn the_constants_are_those_of_the_records() {
  assert_eq!(MAX_RECORD_WIRE, 18_437);
  assert_eq!(MAX_TLS_PENDING_CLIENT, 98_304);
  assert_eq!(MAX_TLS_PENDING_SERVER, 65_535);
  assert_eq!(RECORD_PLAINTEXT_TLS13, 16_367);
}

#[test]
fn the_capacity_of_a_seal() {
  assert_eq!(sealed_capacity(0), 0);
  assert_eq!(sealed_capacity(1), 30);
  assert_eq!(sealed_capacity(16_360), 16_389);
  assert_eq!(sealed_capacity(16_361), 2 * 16_389);
  assert_eq!(sealed_capacity(65_536), 5 * 16_389);
  assert_eq!(sealed_capacity(usize::MAX), usize::MAX);
}

/// What rustls reserves is the number of records times the size of the first, for
/// a suite that adds `overhead` bytes to each payload.
#[test]
fn the_capacity_covers_every_suite() {
  for overhead in [16, 17, 24] {
    let full = 16_384 - overhead;
    for len in (0..100_000).step_by(7).chain(16_300..16_400) {
      let len: usize = len;
      let reserved = len.div_ceil(full) * (5 + overhead + len.min(full));
      assert!(sealed_capacity(len) >= reserved, "{len} with {overhead}");
      if overhead == 24 {
        assert_eq!(sealed_capacity(len), reserved);
      }
    }
  }
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn a_connection_can_move_between_threads() {
  fn is_send_and_sync<T: Send + Sync>() {}
  is_send_and_sync::<RecordIo>();
  is_send_and_sync::<VecRx>();
  is_send_and_sync::<RecordIoError>();
}
