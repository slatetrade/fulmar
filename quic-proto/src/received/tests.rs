use core::time::Duration;

use crate::{
  frame::{Frame, decode_frame},
  time::Time,
};

use super::*;

#[test]
fn in_order_merging_and_ack_write() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(10_000_000);
  assert!(rx.is_new(0));
  assert!(rx.insert(t0, 0, true, EcnCodepoint::Ect0));
  assert!(!rx.is_new(0));
  assert!(!rx.insert(t0, 0, true, EcnCodepoint::Ce)); // duplicate ignored
  assert_eq!(rx.range_count(), 1);
  assert_eq!(rx.largest_seen(), Some(0));
  // First in-order Data packet: delayed 25 ms.
  assert!(!rx.should_ack(t0));
  assert_eq!(
    rx.ack_deadline(),
    Some(t0.saturating_add(Duration::from_millis(25)))
  );
  assert!(rx.should_ack(t0.saturating_add(Duration::from_millis(25))));

  // Second eliciting Data packet makes ACK due immediately.
  let t1 = t0.saturating_add(Duration::from_millis(2));
  assert!(rx.insert(t1, 1, true, EcnCodepoint::Ect0));
  assert_eq!(rx.range_count(), 1);
  assert!(rx.should_ack(t1));

  let mut buf = [0u8; 64];
  let (len, largest) = rx
    .write(t1.saturating_add(Duration::from_micros(80)), 64, &mut buf)
    .unwrap();
  assert_eq!(largest, 1);
  assert!(!rx.should_ack(t1.saturating_add(Duration::from_secs(1))));
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, len);
  assert_eq!(ack.largest_acked(), 1);
  assert_eq!(ack.ack_delay(), 10); // 80 us >> 3 == 10
  assert_eq!(ack.ecn(), Some(EcnCounts::new(2, 0, 0).unwrap()));
  let ranges: std::vec::Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(0, 1).unwrap()]);
}

#[test]
fn evicts_33rd_range_and_raises_floor() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(1_000);
  // Insert 32 disjoint even packet numbers: 0, 2, 4, ..., 62.
  for i in 0..32u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 0);

  // 33rd disjoint range at 64 evicts [0, 0] and raises floor to 1.
  assert!(rx.insert(t0, 64, true, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(0));
  assert!(rx.is_new(1));

  // Inserting 1 extends the lowest stored range [2, 2] to [1, 2] (still 32 ranges).
  assert!(rx.insert(t0, 1, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(1));

  // Inserting 66 evicts [1, 2] and raises floor to 3.
  assert!(rx.insert(t0, 66, true, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 3);
  assert!(!rx.is_new(2));

  // Inserting 3 merges into [4, 4] -> [3, 4], still 32 ranges; inserting 5 merges
  // [3, 4] and [6, 6] -> 31 ranges.
  assert!(rx.insert(t0, 3, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert!(rx.insert(t0, 5, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 31);

  // Inserting a disjoint singleton below all 32 ranges drops it and raises floor.
  let mut rx2 = Received::new(Space::Data);
  for i in 1..=32u64 {
    assert!(rx2.insert(t0, i * 2, true, EcnCodepoint::NotEct)); // 2, 4, ..., 64
  }
  assert!(rx2.insert(t0, 0, false, EcnCodepoint::NotEct));
  assert_eq!(rx2.range_count(), 32);
  assert_eq!(rx2.floor(), 1);
  assert!(!rx2.is_new(0));
}

#[test]
fn ack_acked_prunes_ranges_but_keeps_largest_seen() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  for n in [10u64, 11, 12, 15, 16, 20] {
    assert!(rx.insert(t0, n, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 3);
  assert_eq!(rx.largest_seen(), Some(20));

  // Prune up to 15: [10..=12] dropped, [15..=16] trimmed to [16..=16], [20..=20] kept.
  rx.ack_acked(15);
  assert_eq!(rx.floor(), 16);
  assert_eq!(rx.range_count(), 2);
  assert!(!rx.is_new(15));
  assert!(rx.is_new(17));

  let mut buf = [0u8; 64];
  let (len, largest) = rx.write(t0, 64, &mut buf).unwrap();
  assert_eq!(largest, 20);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: std::vec::Vec<_> = ack.ranges().collect();
  assert_eq!(
    ranges,
    [
      AckRange::new(20, 20).unwrap(),
      AckRange::new(16, 16).unwrap()
    ]
  );

  // Prune past largest_seen: ranges empty, largest_seen preserved.
  rx.ack_acked(20);
  assert_eq!(rx.range_count(), 0);
  assert_eq!(rx.floor(), 21);
  assert_eq!(rx.largest_seen(), Some(20));
  assert!(rx.write(t0, 64, &mut buf).is_none());
}

#[test]
fn write_truncates_oldest_ranges_to_fit_room() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  for i in 0..10u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  let mut buf = [0u8; 64];
  // Room 6 fits only 1 range (type + largest + delay + count + first = 5 bytes).
  let (len, largest) = rx.write(t0, 6, &mut buf).unwrap();
  assert_eq!(largest, 18);
  assert!(len <= 6);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: std::vec::Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(18, 18).unwrap()]);

  // Too small for even 1 range -> None, buffer untouched.
  buf.fill(0xaa);
  assert!(rx.write(t0, 4, &mut buf).is_none());
  assert!(buf.iter().all(|&b| b == 0xaa));
}

#[test]
fn non_eliciting_never_triggers_ack_due() {
  let t0 = Time::from_nanos(5_000);
  for space in Space::ALL {
    let mut rx = Received::new(space);
    assert!(rx.insert(t0, 5, false, EcnCodepoint::Ce));
    assert!(rx.insert(t0, 2, false, EcnCodepoint::Ce));
    assert!(rx.insert(t0, 9, false, EcnCodepoint::Ce));
    assert!(!rx.should_ack(t0.saturating_add(Duration::from_secs(10))));
    assert_eq!(rx.ack_deadline(), None);
  }
}

#[test]
fn due_ack_triggers_for_every_rule_of_section_8() {
  let t0 = Time::from_nanos(1_000_000);

  // Initial & Handshake: immediate on first eliciting packet.
  for space in [Space::Initial, Space::Handshake] {
    let mut rx = Received::new(space);
    assert!(rx.insert(t0, 0, true, EcnCodepoint::NotEct));
    assert_eq!(rx.ack_due(), AckDue::Immediate);
    assert!(rx.should_ack(t0));
  }

  // Data: out of order -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 5, false, EcnCodepoint::NotEct));
  assert!(rx.insert(t0, 3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: new gap -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 0, false, EcnCodepoint::NotEct));
  assert!(rx.insert(t0, 2, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: CE mark -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 0, true, EcnCodepoint::Ce));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
}
