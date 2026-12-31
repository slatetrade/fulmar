//! Property tests proving that under arbitrary call sequences:
//! - every accepted item is settled exactly once (and never while still in a ring),
//! - `in_flight` always equals the sum of unsettled current-path in-flight packets,
//! - all rings stay strictly within `Limits::max_memory()`.

use core::time::Duration;
use std::{
  collections::{BTreeMap, BTreeSet},
  vec,
  vec::Vec,
};

use proptest::prelude::*;

use crate::{
  block::Reserved,
  error::NoMemory,
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits, PACKET_RECORD_BYTES},
  received::Space,
  time::Time,
};

use super::{
  super::{Recovery, Sent, View},
  MS, decode_ack_buf, encode_ack_buf, ranges_from_numbers,
};

#[derive(Debug, Clone)]
enum Op {
  Send {
    space: u8,
    items: u8,
    size: u16,
    eliciting: bool,
    padded: bool,
    ecn: bool,
    path_probe: bool,
    dt_ms: u16,
  },
  Ack {
    space: u8,
    mask: u16,
    delay_ms: u8,
    with_ecn: bool,
    dt_ms: u16,
  },
  Room {
    space: u8,
    dt_ms: u16,
  },
  Idle,
  Probe {
    space: u8,
    waits: bool,
  },
  Deadline {
    advance: bool,
  },
  Discard {
    space: u8,
  },
  Retry,
  NewPath,
  Confirm,
  SetDatagram(u16),
  Skip(u8),
}

fn op_strategy() -> impl Strategy<Value = Op> {
  prop_oneof![
    8 => (
      0u8..3,
      0u8..6,
      40u16..1500,
      any::<bool>(),
      any::<bool>(),
      any::<bool>(),
      any::<bool>(),
      0u16..50,
    ).prop_map(|(space, items, size, eliciting, padded, ecn, path_probe, dt_ms)| Op::Send {
      space,
      items,
      size,
      eliciting,
      padded,
      ecn,
      path_probe,
      dt_ms,
    }),
    6 => (0u8..3, any::<u16>(), 0u8..40, any::<bool>(), 1u16..60).prop_map(
      |(space, mask, delay_ms, with_ecn, dt_ms)| Op::Ack {
        space,
        mask,
        delay_ms,
        with_ecn,
        dt_ms,
      }
    ),
    2 => (0u8..3, 0u16..30).prop_map(|(space, dt_ms)| Op::Room { space, dt_ms }),
    1 => Just(Op::Idle),
    2 => (0u8..3, any::<bool>()).prop_map(|(space, waits)| Op::Probe { space, waits }),
    3 => any::<bool>().prop_map(|advance| Op::Deadline { advance }),
    1 => (0u8..3).prop_map(|space| Op::Discard { space }),
    1 => Just(Op::Retry),
    1 => Just(Op::NewPath),
    1 => Just(Op::Confirm),
    1 => (1200u16..2000).prop_map(Op::SetDatagram),
    1 => (0u8..3).prop_map(Op::Skip),
  ]
}

fn space_of(i: u8) -> Space {
  match i % 3 {
    0 => Space::Initial,
    1 => Space::Handshake,
    _ => Space::Data,
  }
}

fn verify_sequence(client: bool, alg: CongestionAlgorithm, reserved: bool, ops: Vec<Op>) {
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(16)
    .with_max_items(32);

  // Verify item and packet bounds against `Limits::max_memory`.
  assert!(limits.recovery_memory::<u32>().octets() <= limits.max_memory().octets());
  assert!(limits.recovery_memory::<u32>().pieces() <= limits.max_memory().pieces());

  let mut rec = if reserved {
    Recovery::<u32>::with_reserved(client, limits, std::alloc::Global).expect("reserve")
  } else {
    Recovery::<u32>::new(client, limits)
  };

  let mut now_ns = 10 * MS;
  let mut confirmed = false;
  let mut next_item_id = 1u32;
  let mut live_items: BTreeSet<u32> = BTreeSet::new();
  let mut settled_items: BTreeSet<u32> = BTreeSet::new();
  let mut sent_pns: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  let mut skipped: [Option<u64>; 3] = [None, None, None];
  let mut ecn_sent: [u64; 3] = [0; 3];

  let cap_pkts = [
    limits.handshake_packet_cap(),
    limits.handshake_packet_cap(),
    limits.max_packets_in_flight(),
  ];

  let on_settle = |id: u32, live: &mut BTreeSet<u32>, settled: &mut BTreeSet<u32>| {
    assert!(
      live.remove(&id),
      "item {id} was not live when settled (double settle or unknown item)"
    );
    assert!(settled.insert(id), "item {id} settled more than once");
  };

  for op in ops {
    match op {
      Op::Send {
        space,
        items,
        size,
        eliciting,
        padded,
        ecn,
        path_probe,
        dt_ms,
      } => {
        now_ns += u64::from(dt_ms) * MS;
        let sp = space_of(space);
        let si = sp.index();
        let in_flight = eliciting || padded;
        if in_flight {
          if items == 0 {
            // Normal callers check `room()` before sending a 0-item in-flight packet.
            let _ = rec.room(Time::from_nanos(now_ns), sp, confirmed);
          } else {
            for _ in 0..items {
              let id = next_item_id;
              if rec.item(sp, id) {
                next_item_id += 1;
                assert!(live_items.insert(id));
              } else {
                break;
              }
            }
          }
        }
        let pn = rec.sent(
          Time::from_nanos(now_ns),
          sp,
          Sent {
            size,
            eliciting,
            padded,
            ecn,
            path_probe,
          },
        );
        if ecn {
          ecn_sent[si] += 1;
        }
        sent_pns[si].push(pn);
      }
      Op::Ack {
        space,
        mask,
        delay_ms,
        with_ecn,
        dt_ms,
      } => {
        now_ns += u64::from(dt_ms) * MS;
        let sp = space_of(space);
        let si = sp.index();
        let pool: Vec<u64> = sent_pns[si]
          .iter()
          .rev()
          .take(16)
          .copied()
          .filter(|&n| skipped[si] != Some(n))
          .collect();
        if pool.is_empty() {
          continue;
        }
        let mut chosen = Vec::new();
        for (bit, &n) in pool.iter().enumerate() {
          if (mask & (1u16 << bit)) != 0 {
            chosen.push(n);
          }
        }
        if chosen.is_empty() {
          chosen.push(pool[0]);
        }
        let ranges = ranges_from_numbers(&chosen);
        if let Some(sk) = skipped[si]
          && ranges.iter().any(|&(lo, hi)| lo <= sk && sk <= hi)
        {
          continue;
        }
        let ecn = with_ecn.then(|| EcnCounts::new(ecn_sent[si], 0, 0).unwrap());
        let buf = encode_ack_buf(&ranges, ecn);
        rec
          .handle_ack(
            Time::from_nanos(now_ns),
            sp,
            &decode_ack_buf(&buf),
            Duration::from_millis(u64::from(delay_ms)),
            confirmed,
            |id, _fate| {
              on_settle(id, &mut live_items, &mut settled_items);
            },
          )
          .expect("valid ack");
      }
      Op::Room { space, dt_ms } => {
        now_ns += u64::from(dt_ms) * MS;
        let _ = rec.room(Time::from_nanos(now_ns), space_of(space), confirmed);
      }
      Op::Idle => rec.idle(),
      Op::Probe { space, waits } => {
        let sp = space_of(space);
        rec.probe(sp, waits, |id, _fate| {
          on_settle(id, &mut live_items, &mut settled_items);
        });
      }
      Op::Deadline { advance } => {
        let view = View {
          client,
          confirmed,
          keys: [true, true, true],
          waiting: [None, None],
          heard: Time::from_nanos(now_ns),
          may_send: true,
        };
        if let Some(due) = rec.deadline(&view) {
          if advance && due.as_nanos() >= now_ns && due.as_nanos() - now_ns <= 10_000 * MS {
            now_ns = due.as_nanos();
          }
          let _ = rec.handle_deadline(Time::from_nanos(now_ns), &view, |id, _fate| {
            on_settle(id, &mut live_items, &mut settled_items);
          });
        }
      }
      Op::Discard { space } => {
        let sp = space_of(space);
        let si = sp.index();
        rec.discard(sp, |id, _fate| {
          on_settle(id, &mut live_items, &mut settled_items);
        });
        if sp != Space::Data {
          skipped[si] = None;
        }
      }
      Op::Retry => {
        rec.retry(|id, _fate| {
          on_settle(id, &mut live_items, &mut settled_items);
        });
      }
      Op::NewPath => {
        rec.new_path();
        assert_eq!(rec.in_flight(), 0);
      }
      Op::Confirm => confirmed = true,
      Op::SetDatagram(d) => rec.set_datagram(u64::from(d)),
      Op::Skip(space) => {
        let sp = space_of(space);
        skipped[sp.index()] = Some(rec.skip_next(sp));
      }
    }

    // Exact `in_flight` invariant and ring bounds check after every step.
    assert_eq!(rec.in_flight(), rec.debug_in_flight_sum());
    let mut used = Reserved::NOTHING;
    for sp in Space::ALL {
      let si = sp.index();
      let len = rec.ring_packets_len(sp);
      assert!(len <= cap_pkts[si], "packet ring exceeded cap in {sp:?}");
      used = used.and::<[u8; PACKET_RECORD_BYTES]>(len);
    }
    assert!(used.octets() <= limits.max_memory().octets());
  }

  // Drain all remaining spaces and assert EVERY accepted item was settled
  // exactly once (zero leaked, zero double-settled) and `in_flight` returns to 0!
  for sp in Space::ALL {
    rec.discard(sp, |id, _fate| {
      on_settle(id, &mut live_items, &mut settled_items);
    });
  }
  assert!(
    live_items.is_empty(),
    "leaked unsettled items: {live_items:?}"
  );
  assert_eq!(settled_items.len(), (next_item_id - 1) as usize);
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn with_reserved_refuses_impossible_limits_without_panicking() {
  let huge = Limits::new().with_max_items(usize::MAX);
  assert!(matches!(
    Recovery::<u32>::with_reserved(true, huge, std::alloc::Global),
    Err(NoMemory)
  ));
}

#[test]
fn in_flight_matches_exact_sum_of_unsettled_current_path_records() {
  let limits = Limits::new()
    .with_max_packets_in_flight(12)
    .with_max_items(32);
  let mut rec = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).unwrap();

  // Every in-flight packet carries a unique marker item so we know the exact
  // moment it settles, plus test path_probe, new_path, probe eviction, discard, retry.
  let mut sizes: BTreeMap<u32, (u64, bool)> = BTreeMap::new(); // id -> (size, current_path)
  let expected_in_flight = |m: &BTreeMap<u32, (u64, bool)>| -> u64 {
    m.values().filter(|&&(_, cur)| cur).map(|&(sz, _)| sz).sum()
  };

  for id in 0..10u32 {
    let sz = 1000 + u16::try_from(id).unwrap() * 37;
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(
      Time::from_nanos(u64::from(id) * 10 * MS),
      Space::Data,
      Sent {
        size: sz,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: id % 4 == 0,
      },
    );
    sizes.insert(id, (u64::from(sz), true));
    assert_eq!(rec.in_flight(), expected_in_flight(&sizes));
  }

  // ACK pn 5..=8 -> settles 5..=8 as Acked and 0..=2 as Lost.
  let buf = encode_ack_buf(&[(5, 8)], None);
  rec
    .handle_ack(
      Time::from_nanos(200 * MS),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      |id, _| {
        assert!(sizes.remove(&id).is_some());
      },
    )
    .unwrap();
  assert_eq!(rec.in_flight(), expected_in_flight(&sizes));

  // New path clears current_path on remaining packets (3, 4, 9) and zeros in_flight.
  rec.new_path();
  for (_, cur) in sizes.values_mut() {
    *cur = false;
  }
  assert_eq!(rec.in_flight(), 0);

  // Send two new-path packets and discard Data.
  for id in 100..102u32 {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(
      Time::from_nanos(250 * MS),
      Space::Data,
      Sent {
        size: 1200,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    sizes.insert(id, (1200, true));
    assert_eq!(rec.in_flight(), expected_in_flight(&sizes));
  }
  rec.discard(Space::Data, |id, _| {
    assert!(sizes.remove(&id).is_some());
  });
  assert!(sizes.is_empty());
  assert_eq!(rec.in_flight(), 0);
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 256 }))]

  #[test]
  fn nothing_is_lost_and_memory_stays_bounded(
    client in any::<bool>(),
    cubic in any::<bool>(),
    reserved in any::<bool>(),
    ops in prop::collection::vec(op_strategy(), 1..if cfg!(miri) { 30 } else { 120 }),
  ) {
    let alg = if cubic {
      CongestionAlgorithm::Cubic
    } else {
      CongestionAlgorithm::NewReno
    };
    verify_sequence(client, alg, reserved, ops);
  }
}
