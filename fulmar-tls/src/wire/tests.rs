use super::*;
use proptest::prelude::*;
use std::{vec, vec::Vec};

/// A record of `payload` bytes, each of them `fill`.
fn record(kind: u8, payload: usize, fill: u8) -> Vec<u8> {
  let mut record = vec![kind, 3, 3];
  record.extend_from_slice(&(payload as u16).to_be_bytes());
  record.resize(HEADER + payload, fill);
  record
}

/// The two numbers of an answer.
fn numbers(records: WholeRecords) -> (usize, usize) {
  (records.plaintext(), records.wire_len())
}

#[test]
fn a_front_is_whole_partial_or_foreign() {
  let bytes = record(23, 3, 9);
  let whole = Front::Whole(Record {
    kind: 23,
    payload: 3,
    rest: &[],
  });
  assert_eq!(front(&bytes), whole);

  // Until the header is complete, only the header is known to be missing.
  for len in 0..HEADER {
    assert_eq!(front(&bytes[..len]), Front::Partial(HEADER));
  }
  for len in HEADER..bytes.len() {
    assert_eq!(front(&bytes[..len]), Front::Partial(HEADER + 3));
  }

  // The largest payload, and one byte more.
  assert_eq!(front(&[23, 3, 3, 0x48, 0x00]), Front::Partial(18_437));
  assert_eq!(front(&[23, 3, 3, 0x48, 0x01]), Front::Foreign);
}

#[test]
fn what_is_no_header_shows_as_early_as_it_can() {
  for kind in 0..=255 {
    let expected = if (20..=24).contains(&kind) {
      Front::Partial(HEADER)
    } else {
      Front::Foreign
    };
    assert_eq!(front(&[kind]), expected);
    assert_eq!(front(&[kind, 3]), expected);
    assert_eq!(front(&[kind, 3, 1, 0]), expected);
    assert_eq!(front(&[kind, 2]), Front::Foreign);
    assert_eq!(front(&[kind, 4, 3, 0, 0]), Front::Foreign);
  }
}

#[test]
fn whole_records_and_nothing_else() {
  let mut bytes = record(22, 40, 1);
  bytes.extend(record(21, 2, 1));
  assert!(is_whole(&[]));
  assert!(is_whole(&bytes));
  assert!(!is_whole(&bytes[..bytes.len() - 1]));
  bytes.push(0);
  assert!(!is_whole(&bytes));
}

/// What a failed call leaves in the output, and how much of it may stay.
#[test]
fn what_a_failed_call_may_keep() {
  let sealed = record(23, 30, 1);
  let alert = record(21, 26, 1);
  let one = sealed.len();

  for closes in [false, true] {
    let keep = |parts: &[&[u8]]| sealed_prefix(&parts.concat(), closes);
    // Nothing was appended.
    assert_eq!(keep(&[]), 0);
    // The last record is not complete: only it goes.
    assert_eq!(keep(&[&sealed[..3]]), 0);
    assert_eq!(keep(&[&sealed[..20]]), 0);
    assert_eq!(keep(&[&sealed, &sealed[..20]]), one);
    assert_eq!(keep(&[&sealed, &sealed, &sealed[..34]]), 2 * one);
    assert_eq!(keep(&[&sealed, &alert[..20]]), one);
    // Plaintext without a header.
    assert_eq!(keep(&[&sealed, b"GET / HTTP/1.1"]), one);
    // All of it looks sealed, but the call failed: the last record goes.
    assert_eq!(keep(&[&sealed]), 0);
    assert_eq!(keep(&[&sealed, &sealed]), one);
    assert_eq!(keep(&[&alert, &sealed]), alert.len());
  }

  // Only a call that may close can end with an alert that is sealed. It stays,
  // with every record before it.
  assert_eq!(sealed_prefix(&alert, true), alert.len());
  assert_eq!(sealed_prefix(&alert, false), 0);
  let both = [sealed, alert].concat();
  assert_eq!(sealed_prefix(&both, true), both.len());
  assert_eq!(sealed_prefix(&both, false), one);
}

#[test]
fn the_plaintext_that_records_can_carry() {
  let mut sealed = record(23, 117, 0);
  sealed.extend(record(23, 17, 0));
  sealed.extend(record(21, 19, 0));
  let len = sealed.len();
  assert_eq!(numbers(plaintext_in(&sealed, 17)), (100 + 2, len));
  // For an unknown suite, nothing is subtracted.
  assert_eq!(numbers(plaintext_in(&sealed, 0)), (117 + 17 + 19, len));

  // A record that is shorter than the overhead, as a change_cipher_spec is, takes
  // nothing away from the others.
  let mut short = record(20, 1, 1);
  short.extend_from_slice(&sealed);
  assert_eq!(numbers(plaintext_in(&short, 17)), (102, len + 6));

  // Bytes that are no record count in full, and end the walk.
  sealed.extend_from_slice(b"plain");
  assert_eq!(numbers(plaintext_in(&sealed, 17)), (102 + 5, len));
  assert_eq!(
    numbers(plaintext_in(&sealed[..len + 1], 17)),
    (102 + 1, len)
  );
  assert_eq!(numbers(plaintext_in(b"GET /", 17)), (5, 0));
  assert_eq!(numbers(plaintext_in(&[], 17)), (0, 0));
}

proptest! {
  /// No byte of a record counts before its last one is there, and then all of
  /// them do. A walk that goes on where the last one ended comes to the same.
  #[test]
  fn the_answer_grows_with_whole_records(
    records in prop::collection::vec((20u8..=24, 0usize..400), 0..12),
    overhead in 0usize..30,
    taken in 0usize..5_000,
  ) {
    let mut sealed = Vec::new();
    let mut ends = vec![(0, 0)];
    let mut carried = 0;
    for (kind, payload) in records {
      sealed.extend(record(kind, payload, 0xaa));
      carried += payload.saturating_sub(overhead);
      ends.push((carried, sealed.len()));
    }
    for len in 0..=sealed.len() {
      let expected = ends.iter().rev().find(|(_, end)| *end <= len).copied();
      let walked = plaintext_in(&sealed[..len], overhead);
      assert_eq!(Some(numbers(walked)), expected);
    }

    let first = plaintext_in(&sealed[..taken.min(sealed.len())], overhead);
    let then = plaintext_in(&sealed[first.wire_len()..], overhead);
    assert_eq!(first.plaintext() + then.plaintext(), carried);
    assert_eq!(first.wire_len() + then.wire_len(), sealed.len());
  }

  /// For any bytes at all, the walks agree with each other, and end.
  #[test]
  fn arbitrary_bytes(
    bytes in prop::collection::vec(
      prop_oneof![Just(0u8), Just(3u8), 18u8..26, any::<u8>()],
      0..80,
    ),
  ) {
    let kept = sealed_prefix(&bytes, true);
    assert!(kept <= bytes.len());
    assert!(is_whole(&bytes[..kept]));
    assert!(sealed_prefix(&bytes, false) <= kept);

    let walked = plaintext_in(&bytes, 0);
    assert!(walked.plaintext() <= bytes.len());
    assert!(walked.wire_len() >= kept);
    assert!(is_whole(&bytes[..walked.wire_len()]));
    assert_eq!(is_whole(&bytes), walked.wire_len() == bytes.len());
  }
}
