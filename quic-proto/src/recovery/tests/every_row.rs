//! Exhaustive unit tests covering every rule of sections 2–8 and proving every
//! one of the 15 named regression mistakes is caught.

use core::time::Duration;
use std::vec::Vec;

use crate::{
  error::TransportError,
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits},
  received::{AckDue, EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{Fate, INITIAL_DATAGRAM, INITIAL_RTT, Owed, Recovery, Room, View},
  collect_fates, decode_ack_buf, encode_ack_buf, ms, pkt,
};

fn new_rec(client: bool, limits: Limits) -> Recovery<u32> {
  Recovery::with_reserved(client, limits, std::alloc::Global).expect("reserve")
}

fn base_view(client: bool, confirmed: bool) -> View {
  View {
    client,
    confirmed,
    keys: [true, false, false],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

// ---- Section 2: packets, items, quiet, probe, discard, retry, new_path ----

#[test]
fn sec2_quiet_ack_only_packets_take_no_ring_slots() {
  let limits = Limits::new()
    .with_max_packets_in_flight(8)
    .with_max_items(32);
  let mut rec = new_rec(true, limits);
  for i in 0..50u64 {
    let n = rec.sent(ms(i), Space::Data, pkt(40, false));
    assert_eq!(n, i);
  }
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn sec2_lazy_new_grows_via_room_item_and_probe() {
  let mut rec = Recovery::<u32>::new(true, Limits::new());
  assert!(matches!(
    rec.room(ms(0), Space::Data, true),
    Room::Octets(_)
  ));
  assert!(rec.item(Space::Data, 1));
  let pn0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  assert_eq!(pn0, 0);
  assert_eq!(rec.in_flight(), 1200);
  rec.probe(Space::Handshake, true, |_, _| {});
  let pn_h = rec.sent(ms(1), Space::Handshake, pkt(1200, true));
  assert_eq!(pn_h, 0);
  assert_eq!(rec.in_flight(), 2400);
}

#[test]
fn sec2_item_refuses_when_ring_or_packet_cap_reached() {
  // Small item cap: refusing before writing a frame leaves state intact.
  let limits = Limits::new()
    .with_max_packets_in_flight(4)
    .with_max_items(2); // data_item_cap == 4
  let mut rec = new_rec(true, limits);
  for i in 0..4u32 {
    assert!(rec.item(Space::Data, i));
  }
  assert!(!rec.item(Space::Data, 99));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));

  // Per-packet 255-item cap.
  let mut big = Recovery::<u32>::new(true, Limits::new());
  for i in 0..255u32 {
    assert!(big.item(Space::Data, i));
  }
  assert!(!big.item(Space::Data, 255));
  let _ = big.sent(ms(10), Space::Data, pkt(1200, true));
  let mut settled = Vec::new();
  big.discard(Space::Data, collect_fates(&mut settled));
  assert_eq!(settled.len(), 255);
}

#[test]
fn sec2_probe_evicts_full_ring_without_cutting_window_and_steals_items() {
  let limits = Limits::new()
    .with_max_packets_in_flight(3)
    .with_max_items(16);
  let mut rec = new_rec(true, limits);
  let w0 = rec.window();
  for i in 0..3u32 {
    assert!(rec.item(Space::Data, i + 10));
    let _ = rec.sent(ms(u64::from(i) * 10), Space::Data, pkt(1200, true));
  }
  assert_eq!(rec.ring_packets_len(Space::Data), 3);

  // Full ring + waits=true: evicts oldest (pkt 0, item 10) without touching window.
  let mut log = Vec::new();
  rec.probe(Space::Data, true, collect_fates(&mut log));
  assert_eq!(log, [(10, Fate::Lost)]);
  assert_eq!(rec.window(), w0);
  assert_eq!(rec.ring_packets_len(Space::Data), 2);
  assert_eq!(rec.in_flight(), 2400);

  // Room exists + waits=false: steals oldest remaining packet's items (pkt 1, item 11),
  // keeping pkt 1's record in flight.
  log.clear();
  rec.probe(Space::Data, false, collect_fates(&mut log));
  assert_eq!(log, [(11, Fate::Lost)]);
  assert_eq!(rec.ring_packets_len(Space::Data), 2);
  assert_eq!(rec.in_flight(), 2400);

  // Later acknowledging pkt 1 does NOT double-settle item 11.
  log.clear();
  let buf = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert!(log.is_empty());
  assert_eq!(rec.in_flight(), 1200);
}

#[test]
fn sec2_discard_initial_resets_pto_and_discard_data_keeps_numbers_and_pto() {
  let mut rec = new_rec(false, Limits::new());
  assert!(rec.item(Space::Initial, 1));
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  assert!(rec.item(Space::Data, 2));
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true));

  let mut view = base_view(false, false);
  let due = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // Discard Data (0-RTT rejected): settles as Acked, preserves next PN and pto_count.
  let mut log = Vec::new();
  rec.discard(Space::Data, collect_fates(&mut log));
  assert_eq!(log, [(2, Fate::Acked)]);
  assert_eq!(rec.next_packet_number(Space::Data), 1);
  assert_eq!(rec.pto_count(), 1);
  assert_eq!(rec.in_flight(), 1200);

  // Discard Initial: settles as Acked and resets pto_count to 0.
  log.clear();
  rec.discard(Space::Initial, collect_fates(&mut log));
  assert_eq!(log, [(1, Fate::Acked)]);
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(rec.in_flight(), 0);
  view.keys[0] = false;
  assert_eq!(rec.deadline(&view), None);
}

#[test]
fn sec2_retry_settles_lost_resets_state_and_keeps_packet_numbers() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Initial, 7));
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  let buf = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Initial,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(50)));

  assert!(rec.item(Space::Initial, 8));
  let _ = rec.sent(ms(70), Space::Initial, pkt(1200, true));
  let mut log = Vec::new();
  rec.retry(collect_fates(&mut log));
  assert_eq!(log, [(8, Fate::Lost)]);
  assert_eq!(rec.next_packet_number(Space::Initial), 2);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.rtt(), INITIAL_RTT);
  assert_eq!(rec.pto_count(), 0);
}

#[test]
fn sec2_new_path_isolates_old_packets_from_window_and_rtt() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 1));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));
  assert!(rec.item(Space::Data, 2));
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true));
  assert_eq!(rec.in_flight(), 2400);

  rec.new_path();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), None);
  let w_new = rec.window();

  // Send one packet on the new path (pn 2), then ACK old pn 0 and pn 1:
  // items settle, but RTT and window do NOT change from old-path packets.
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true));
  assert_eq!(rec.in_flight(), 1200);
  let mut log = Vec::new();
  let buf = encode_ack_buf(&[(0, 1)], None);
  rec
    .handle_ack(
      ms(120),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(1, Fate::Acked), (2, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 1200);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.window(), w_new);
}

// ---- Section 3: ACK handling (points 1–7) ----

#[test]
fn sec3_point1_refuses_unsent_and_skipped_without_mutation() {
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0
  let skipped = rec.skip_next(Space::Data); // pn 1 skipped
  assert_eq!(skipped, 1);
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 2

  // Unsent packet number (3 >= next=3).
  let bad_unsent = encode_ack_buf(&[(0, 3)], None);
  let mut log = Vec::new();
  assert_eq!(
    rec.handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&bad_unsent),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(rec.largest_acked(Space::Data), None);
  assert_eq!(rec.in_flight(), 2400);

  // Range covering skipped pn 1.
  let bad_skip = encode_ack_buf(&[(0, 2)], None);
  assert_eq!(
    rec.handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&bad_skip),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(rec.largest_acked(Space::Data), None);
  assert_eq!(rec.in_flight(), 2400);
}

#[test]
fn sec3_point2_quiet_largest_raises_largest_and_detects_loss_of_earlier_request() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 42));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0 (request)
  let _ = rec.sent(ms(15), Space::Data, pkt(40, false)); // pn 1 (ACK-only)
  let _ = rec.sent(ms(20), Space::Data, pkt(40, false)); // pn 2 (ACK-only)
  let _ = rec.sent(ms(25), Space::Data, pkt(40, false)); // pn 3 (ACK-only, quiet)

  // Peer ACKs only pn 3 (quiet): raises largest to 3 -> pn 0 is 3 below -> Lost!
  let mut log = Vec::new();
  let buf = encode_ack_buf(&[(3, 3)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(42, Fate::Lost)]);
  assert_eq!(rec.in_flight(), 0);
  // No eliciting packet was acked, so no RTT sample.
  assert_eq!(rec.min_rtt(), None);
}

#[test]
fn sec3_point2_duplicate_ack_acknowledging_nothing_changes_nothing() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1
  let buf1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&buf1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let view = base_view(false, true);
  let rtt_before = rec.rtt();
  let win_before = rec.window();
  let dl_before = rec.deadline(&view);

  // Duplicate ACK for pn 1 only: no record acked, largest does not rise -> no-op.
  rec
    .handle_ack(
      ms(200),
      Space::Data,
      &decode_ack_buf(&buf1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), rtt_before);
  assert_eq!(rec.window(), win_before);
  assert_eq!(rec.deadline(&view), dl_before);
}

#[test]
fn sec3_point3_rtt_ignored_when_largest_not_newly_acked() {
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1

  // First ACK acks pn 1 at t=70 -> RTT = 50 ms.
  let buf1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(70),
      Space::Data,
      &decode_ack_buf(&buf1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(50));

  // Second ACK covers 0..=1 at t=500: pn 0 is newly acked, but largest (pn 1)
  // was ALREADY acked, so NO RTT sample may be taken from pn 0.
  let buf2 = encode_ack_buf(&[(0, 1)], None);
  rec
    .handle_ack(
      ms(500),
      Space::Data,
      &decode_ack_buf(&buf2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(50));
  assert_eq!(rec.latest_rtt(), Duration::from_millis(50));
}

#[test]
fn sec3_point3_ack_delay_rules_and_not_subtracted_below_min_rtt() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // First sample in Initial: 100 ms -> min=100, smoothed=100, var=50.
  let _ = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(100),
      Space::Initial,
      &decode_ack_buf(&b0),
      Duration::from_millis(40),
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(100)));
  assert_eq!(rec.rtt(), Duration::from_millis(100));
  assert_eq!(rec.rtt_var(), Duration::from_millis(50));

  // Second sample in Initial: latest=140ms, delay=30ms -> delay NEVER taken off in Initial!
  let _ = rec.sent(ms(100), Space::Initial, pkt(1200, true));
  let b1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(240),
      Space::Initial,
      &decode_ack_buf(&b1),
      Duration::from_millis(30),
      false,
      |_, _| {},
    )
    .unwrap();
  // var = (3*50 + |100-140|)/4 = 47.5ms; smoothed = (7*100 + 140)/8 = 105ms.
  assert_eq!(rec.rtt_var(), Duration::from_micros(47_500));
  assert_eq!(rec.rtt(), Duration::from_millis(105));

  // Handshake sample: latest=145ms, delay=40ms (raw delay taken off -> adjusted=105ms >= min=100ms).
  let _ = rec.sent(ms(300), Space::Handshake, pkt(1200, true));
  let bh = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(445),
      Space::Handshake,
      &decode_ack_buf(&bh),
      Duration::from_millis(40),
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(105));

  // Data (confirmed): latest=110ms, delay=20ms -> 110 - 20 = 90ms < min_rtt (100ms),
  // so delay is NOT subtracted at all (adjusted = 110ms, not clamped to 100ms).
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true));
  let bd = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(610),
      Space::Data,
      &decode_ack_buf(&bd),
      Duration::from_millis(20),
      true,
      |_, _| {},
    )
    .unwrap();
  // adjusted = 110 -> smoothed = (7*105 + 110)/8 = 105.625ms.
  assert_eq!(rec.rtt(), Duration::from_micros(105_625));

  // Data (confirmed): latest=180ms, delay=60ms -> capped at peer_max_ack_delay=25ms -> adjusted=155ms.
  let _ = rec.sent(ms(700), Space::Data, pkt(1200, true));
  let bd2 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(880),
      Space::Data,
      &decode_ack_buf(&bd2),
      Duration::from_millis(60),
      true,
      |_, _| {},
    )
    .unwrap();
  let expected_ns = (105_625_000u64 * 7 + 155_000_000) / 8;
  assert_eq!(rec.rtt(), Duration::from_nanos(expected_ns));
}

#[test]
fn sec3_point4_ecn_counts_are_per_space() {
  let mut rec = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;
  let _ = rec.sent(ms(10), Space::Initial, ecn_pkt);
  let _ = rec.sent(ms(20), Space::Handshake, ecn_pkt);
  let _ = rec.sent(ms(30), Space::Data, ecn_pkt);

  // Each space independently reports ect0=1 (if shared, Handshake & Data would fail
  // because d_ect0 = 1 - 1 = 0 < 1).
  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  for space in Space::ALL {
    rec
      .handle_ack(
        ms(60),
        space,
        &decode_ack_buf(&b0),
        Duration::ZERO,
        false,
        |_, _| {},
      )
      .unwrap();
    assert!(rec.ecn_capable(), "ECN must stay valid for {space:?}");
  }
}

#[test]
fn sec3_point4_old_ack_does_not_validate_or_fail_ecn() {
  let mut rec = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;
  let _ = rec.sent(ms(10), Space::Data, ecn_pkt); // pn 0
  let _ = rec.sent(ms(20), Space::Data, ecn_pkt); // pn 1

  let b1 = encode_ack_buf(&[(1, 1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());

  // Reordered older ACK for pn 0 with lower ECN counts (0,0,0) and no rise in largest:
  // MUST NOT fail ECN validation!
  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(0, 0, 0).unwrap()));
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());
}

#[test]
fn sec3_point4_all_six_ecn_failure_causes_and_ce_congestion_event() {
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;

  // (1) Missing counts when marked packet acked.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], None);
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (2) Any ECT(1).
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(1, 1, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (3) More ECT(0) than sent in this space.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (4) Count went down on rising largest.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let _ = r.sent(ms(10), Space::Data, ecn_pkt);
  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b0),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r.ecn_capable());
  let b1 = encode_ack_buf(&[(0, 1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  r.handle_ack(
    ms(30),
    Space::Data,
    &decode_ack_buf(&b1),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (5) d_ect0 + d_ce < newly_acked_marked.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let _ = r.sent(ms(5), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (6) Three PTOs expire before any marked packet is acknowledged.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let view = base_view(true, true);
  for _ in 0..2 {
    let due = r.deadline(&view).unwrap();
    let _ = r.handle_deadline(due, &view, |_, _| {});
    assert!(r.ecn_capable());
  }
  let due = r.deadline(&view).unwrap();
  let _ = r.handle_deadline(due, &view, |_, _| {});
  assert!(!r.ecn_capable());

  // Valid CE increment triggers a congestion event.
  let mut r = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w0 = r.window();
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(0, 0, 1).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r.ecn_capable());
  assert_eq!(r.window(), w0 / 2);
}

#[test]
fn sec3_point5_time_loss_uses_new_rtt_from_point3() {
  // Initial smoothed RTT is 333ms (loss_delay = 374.625ms).
  // Send pn 0 at t=0, pn 1 at t=20ms. ACK pn 1 at t=40ms -> NEW RTT = 20ms,
  // NEW loss_delay = 9/8 * 20ms = 22.5ms.
  // pn 0 is 40ms old >= 22.5ms (NEW) but < 374.625ms (OLD)!
  // Must be declared lost immediately using the new RTT.
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 100));
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1

  let mut log = Vec::new();
  let b1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(40),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(100, Fate::Lost)]);
}

#[test]
fn sec3_point5_congestion_event_precedes_persistent_congestion() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  // Grow window well above initial via slow start so ssthresh != 2 * d.
  for i in 0..20u64 {
    let _ = rec.sent(ms(i * 10), Space::Data, pkt(1200, true));
    let b = encode_ack_buf(&[(i, i)], None);
    rec
      .handle_ack(
        ms(i * 10 + 10),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
  }
  let w_before = rec.window();
  assert!(w_before > 20 * INITIAL_DATAGRAM);

  // RTT is 10ms, var ~ 5ms, max_ack_delay = 25ms -> pc_duration = 3*(10+20+25)=165ms.
  // Send pn 20 at t=500ms, pn 21 at t=800ms (300ms apart > pc_duration), both lost
  // when pn 24 is acked at t=900ms.
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true)); // pn 20
  let _ = rec.sent(ms(800), Space::Data, pkt(1200, true)); // pn 21
  let _ = rec.sent(ms(810), Space::Data, pkt(1200, true)); // pn 22
  let _ = rec.sent(ms(820), Space::Data, pkt(1200, true)); // pn 23
  let _ = rec.sent(ms(890), Space::Data, pkt(1200, true)); // pn 24

  let b = encode_ack_buf(&[(24, 24)], None);
  rec
    .handle_ack(
      ms(900),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Window collapsed to 2*d in Point 5, then grew by pn 24 (1200 B) in slow
  // start during Point 6 because ssthresh came from pre-outage w_before / 2
  // (NOT 2*d!).
  assert_eq!(rec.ssthresh(), w_before / 2);
  assert!(rec.ssthresh() > 2 * INITIAL_DATAGRAM);
  assert_eq!(rec.window(), 2 * INITIAL_DATAGRAM + 1200);
}

#[test]
fn sec3_point5_path_probe_loss_and_gap_break_for_persistent_congestion() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  // Establish RTT = 10ms.
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(10),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let w_after_rtt = rec.window();

  // Lost path_probe says nothing to congestion window.
  let mut probe = pkt(1400, true);
  probe.path_probe = true;
  let _ = rec.sent(ms(20), Space::Data, probe); // pn 1 (path probe, lost)
  let _ = rec.sent(ms(21), Space::Data, pkt(1200, true)); // pn 2
  let _ = rec.sent(ms(22), Space::Data, pkt(1200, true)); // pn 3
  let _ = rec.sent(ms(23), Space::Data, pkt(1200, true)); // pn 4
  let b = encode_ack_buf(&[(2, 4)], None);
  rec
    .handle_ack(
      ms(33),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.window() >= w_after_rtt);

  // An acknowledged packet between two lost packets breaks persistent congestion.
  let w_pre = rec.window();
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true)); // pn 5 (lost)
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true)); // pn 6 (acked!)
  let _ = rec.sent(ms(900), Space::Data, pkt(1200, true)); // pn 7 (lost)
  let _ = rec.sent(ms(901), Space::Data, pkt(1200, true)); // pn 8
  let _ = rec.sent(ms(902), Space::Data, pkt(1200, true)); // pn 9
  let _ = rec.sent(ms(903), Space::Data, pkt(1200, true)); // pn 10
  let b2 = encode_ack_buf(&[(8, 10), (6, 6)], None);
  rec
    .handle_ack(
      ms(913),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Normal congestion cut (w_pre / 2), NOT persistent congestion collapse to 2*d.
  assert_eq!(rec.window(), w_pre / 2);
}

#[test]
fn sec3_point6_loss_in_same_recovery_period_does_not_recut() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  // Send pn 0..=8 before any loss.
  for i in 0..9u64 {
    let _ = rec.sent(ms(10 + i), Space::Data, pkt(1200, true));
  }
  let w0 = rec.window();
  // ACK pn 3 at t=50 -> pn 0 is lost -> enters recovery (recovery_start = 50ms), w = w0/2.
  let b1 = encode_ack_buf(&[(3, 3)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w0 / 2);

  // ACK pn 8 at t=60 -> pn 1,2,4,5 are lost, all sent <= 50ms -> MUST NOT halve again!
  // Also pn 8 was sent at 18ms <= 50ms -> MUST NOT grow window!
  let b2 = encode_ack_buf(&[(8, 8)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w0 / 2);
}

#[test]
fn sec3_point6_idle_and_full_suppress_window_growth() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    let w0 = rec.window();
    let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
    rec.idle();
    let b0 = encode_ack_buf(&[(0, 0)], None);
    rec
      .handle_ack(
        ms(20),
        Space::Data,
        &decode_ack_buf(&b0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(rec.window(), w0, "{alg:?} must not grow while idle");

    // Fill congestion window so room() returns Window, clearing idle.
    let mut pn = 1u64;
    while matches!(rec.room(ms(30), Space::Data, true), Room::Octets(_)) {
      let _ = rec.sent(ms(30), Space::Data, pkt(1200, true));
      pn += 1;
    }
    let last = pn - 1;
    let b1 = encode_ack_buf(&[(1, last)], None);
    rec
      .handle_ack(
        ms(50),
        Space::Data,
        &decode_ack_buf(&b1),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert!(
      rec.window() > w0,
      "{alg:?} must grow after Window clears idle"
    );
  }

  // Room::Full also counts as idle.
  let limits = Limits::new()
    .with_max_packets_in_flight(2)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);
  let w0 = rec.window();
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(1), Space::Data, pkt(1200, true)); // pn 1 (ring full)
  assert_eq!(rec.room(ms(2), Space::Data, true), Room::Full);
  let b = encode_ack_buf(&[(0, 1)], None);
  rec
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w0);
}

#[test]
fn sec3_point7_client_pto_count_not_reset_until_handshake_ack_or_confirmed() {
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let mut view = base_view(true, false);
  let d = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(d, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // ACK in Initial does NOT reset client's pto_count before Handshake ACK.
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      d.saturating_add(Duration::from_millis(10)),
      Space::Initial,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), 1);

  // ACK in Handshake resets client's pto_count to 0.
  view.keys[1] = true;
  let _ = rec.sent(
    d.saturating_add(Duration::from_millis(20)),
    Space::Handshake,
    pkt(1200, true),
  );
  assert!(rec.deadline(&view).is_some());
  rec
    .handle_ack(
      d.saturating_add(Duration::from_millis(30)),
      Space::Handshake,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), 0);
}

// ---- Section 4: Every row of the clock table & Owed combinations ----

#[test]
fn sec4_row1_loss_at_precedes_everything_even_when_may_send_false() {
  let mut rec = new_rec(false, Limits::new());
  // Establish RTT = 40ms -> loss_delay = 45ms.
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(40),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  assert!(rec.item(Space::Data, 77));
  let _ = rec.sent(ms(50), Space::Data, pkt(1200, true)); // pn 1 (gap < 3)
  let _ = rec.sent(ms(55), Space::Data, pkt(1200, true)); // pn 2 (acked)
  let b2 = encode_ack_buf(&[(2, 2)], None);
  rec
    .handle_ack(
      ms(70),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  let mut view = base_view(false, true);
  view.may_send = false;
  // ACKing pn 2 (sent at 55ms, acked at 70ms -> latest=15ms) updates smoothed
  // from 40ms to (7*40 + 15)/8 = 36.875ms; loss_delay = 9/8 * 36.875ms = 41.484375ms.
  // pn 1 sent at 50ms -> loss_at = 91.484375ms, returned even with may_send == false!
  let due = rec.deadline(&view).unwrap();
  assert_eq!(due, Time::from_nanos(91_484_375));
  let mut log = Vec::new();
  let owed = rec.handle_deadline(due, &view, collect_fates(&mut log));
  assert_eq!(owed, Owed::NONE);
  assert_eq!(log, [(77, Fate::Lost)]);
  assert_eq!(rec.pto_count(), 0);
}

#[test]
fn sec4_row2_may_send_false_cancels_pto_and_fires_past_deadline_on_unblock() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  let mut view = base_view(false, false);
  let expected = ms(10).saturating_add(Duration::from_millis(999));
  assert_eq!(rec.deadline(&view), Some(expected));

  view.may_send = false;
  assert_eq!(rec.deadline(&view), None);
  assert_eq!(rec.handle_deadline(ms(2_000), &view, |_, _| {}), Owed::NONE);
  assert_eq!(rec.pto_count(), 0);

  // Unblocked after deadline passed: deadline is in the past and fires now.
  view.may_send = true;
  assert_eq!(rec.deadline(&view), Some(expected));
  let owed = rec.handle_deadline(ms(2_000), &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 2);
  assert_eq!(rec.pto_count(), 1);
}

#[test]
fn sec4_row3_waiting_arms_clock_when_nothing_in_flight() {
  let rec = new_rec(false, Limits::new());
  let mut view = base_view(false, false);
  view.keys = [true, true, false];
  view.waiting = [None, Some(ms(100))];
  assert_eq!(
    rec.deadline(&view),
    Some(ms(100).saturating_add(Duration::from_millis(999)))
  );
}

#[test]
fn sec4_owed_two_probes_when_single_space_active_and_one_each_when_both() {
  // Single space active -> 2 probes.
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Handshake, pkt(1200, true));
  let mut view = base_view(false, false);
  view.keys = [true, true, false];
  let due = rec.deadline(&view).unwrap();
  let owed = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 0);
  assert_eq!(owed.get(Space::Handshake), 2);
  assert_eq!(owed.get(Space::Data), 0);

  // Both Initial (waiting) and Handshake (in flight) -> 1 probe each.
  view.waiting = [Some(ms(5)), None];
  let due2 = rec.deadline(&view).unwrap();
  let owed2 = rec.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(owed2.get(Space::Initial), 1);
  assert_eq!(owed2.get(Space::Handshake), 1);
  assert_eq!(owed2.get(Space::Data), 0);
}

#[test]
fn sec4_row4_client_anti_deadlock_and_not_confirmed_until_flag() {
  let mut rec = new_rec(true, Limits::new());
  let mut view = base_view(true, false);
  view.keys = [false, true, true];
  view.heard = ms(200);
  // Client has nothing in flight/waiting in Initial/Handshake and no HS ACK yet,
  // even if Data has packets in flight -> anti-deadlock probe (1 in Handshake).
  let _ = rec.sent(ms(150), Space::Data, pkt(1200, true));
  let due = rec.deadline(&view).unwrap();
  assert_eq!(due, ms(200).saturating_add(Duration::from_millis(999)));
  let owed = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 0);
  assert_eq!(owed.get(Space::Handshake), 1);
  assert_eq!(owed.get(Space::Data), 0);

  // Without Handshake keys, anti-deadlock probe goes to Initial.
  view.keys = [true, false, false];
  let due2 = rec.deadline(&view).unwrap();
  let owed2 = rec.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(owed2.get(Space::Initial), 1);
  assert_eq!(owed2.get(Space::Handshake), 0);
}

#[test]
fn sec4_row5_unconfirmed_server_with_only_data_in_flight_has_no_clock() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));
  let mut view = base_view(false, false);
  view.keys = [false, false, true];
  assert_eq!(rec.deadline(&view), None);
}

#[test]
fn sec4_row6_confirmed_data_doubles_max_ack_delay_and_owes_two_probes() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true));
  let mut view = base_view(true, true);
  view.keys = [false, false, true];

  // pto_count == 0: 100 + 999 + 25 = 1124ms.
  let d0 = rec.deadline(&view).unwrap();
  assert_eq!(d0, ms(1_124));
  let owed = rec.handle_deadline(d0, &view, |_, _| {});
  assert_eq!(owed.get(Space::Data), 2);
  assert_eq!(rec.pto_count(), 1);

  // pto_count == 1: 100 + 2*(999 + 25) = 2148ms (max_ack_delay doubled too!).
  assert_eq!(rec.deadline(&view), Some(ms(2_148)));
}

// ---- Section 5 & 7: room order, 2-datagram Data reserve, ACK-only, <2ms pace ----

#[test]
fn sec5_room_reserves_two_datagrams_for_handshake_and_ack_only_never_blocked() {
  let mut rec = new_rec(true, Limits::new());
  let w = rec.window(); // 12_000 (10 * 1200)
  assert_eq!(rec.room(ms(0), Space::Data, false), Room::Octets(w - 2400));
  // Fill 8 datagrams (9600 octets): Data unconfirmed now gets Window,
  // while Handshake still gets Octets(2400)!
  for _ in 0..8 {
    let _ = rec.sent(ms(0), Space::Data, pkt(1200, true));
  }
  assert_eq!(rec.room(ms(0), Space::Data, false), Room::Window);
  assert_eq!(rec.room(ms(0), Space::Handshake, false), Room::Octets(2400));

  // Fill remaining 2 datagrams -> Window full, yet ACK-only packet sends freely.
  let _ = rec.sent(ms(0), Space::Handshake, pkt(1200, true));
  let _ = rec.sent(ms(0), Space::Handshake, pkt(1200, true));
  assert_eq!(rec.room(ms(0), Space::Handshake, false), Room::Window);
  let ack_pn = rec.sent(ms(1), Space::Data, pkt(40, false));
  assert_eq!(ack_pn, 8);
  assert_eq!(rec.in_flight(), w);
}

#[test]
fn sec7_pace_below_2ms_rtt_bounds_burst_with_1ms_wake() {
  let limits = Limits::new()
    .with_max_packets_in_flight(512)
    .with_max_items(1024);
  let mut rec = new_rec(true, limits);
  // Establish 500 us RTT (< 2 ms) and grow window past 256 datagrams so the
  // pacer's 256-datagram burst cap triggers before the congestion window.
  for i in 0..270u64 {
    let t = Time::from_nanos(i * 1_000_000);
    let _ = rec.sent(t, Space::Data, pkt(1200, true));
    let b = encode_ack_buf(&[(i, i)], None);
    rec
      .handle_ack(
        t.saturating_add(Duration::from_micros(500)),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
  }
  assert!(rec.rtt() < Duration::from_millis(2));
  assert!(rec.window() > 260 * INITIAL_DATAGRAM);

  let now = ms(500);
  // Drain the 256-datagram max burst bucket at `now`.
  for _ in 0..256 {
    assert!(matches!(rec.room(now, Space::Data, true), Room::Octets(_)));
    let _ = rec.sent(now, Space::Data, pkt(1200, true));
  }
  assert_eq!(
    rec.room(now, Space::Data, true),
    Room::Pace(now.saturating_add(Duration::from_millis(1)))
  );
}

// ---- Section 8: due ACK rules ----

#[test]
fn sec8_non_eliciting_never_triggers_ack() {
  for space in Space::ALL {
    let mut rx = Received::new(space);
    assert!(rx.insert(ms(10), 0, false, EcnCodepoint::Ce));
    assert!(rx.insert(ms(11), 5, false, EcnCodepoint::Ce));
    assert!(rx.insert(ms(12), 2, false, EcnCodepoint::Ce));
    assert_eq!(rx.ack_due(), AckDue::None);
    assert!(!rx.should_ack(ms(10_000)));
  }
}

#[test]
fn sec8_due_ack_every_trigger() {
  // Initial & Handshake: immediate on first eliciting.
  for space in [Space::Initial, Space::Handshake] {
    let mut rx = Received::new(space);
    assert!(rx.insert(ms(10), 0, true, EcnCodepoint::NotEct));
    assert_eq!(rx.ack_due(), AckDue::Immediate);
  }
  // Data: 1st in-order -> delayed 25 ms; 2nd -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 0, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Delayed(ms(35)));
  assert!(rx.insert(ms(15), 1, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: out of order -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 4, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(11), 2, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: new gap -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 0, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(11), 3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: CE mark -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 0, true, EcnCodepoint::Ce));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
}
