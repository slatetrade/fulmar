use super::*;
use proptest::{collection::vec, prelude::*};
use std::{
  collections::{BTreeMap, HashSet},
  net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
};

fn v4(n: u8) -> SocketAddr {
  SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, n), 80))
}

fn v6(n: u16) -> SocketAddr {
  SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, n),
    80,
    0,
    0,
  ))
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
  WaitNone,
  FailedAt(u64),
}

/// Runs `Eyeballs` on a discrete-event clock starting at `t0`.
///
/// `failures` maps each address that fails to how many milliseconds after its start it fails.
fn simulate(
  addrs: Vec<SocketAddr>,
  delay_ms: u64,
  failures: &[(SocketAddr, u64)],
) -> (Vec<(u64, SocketAddr)>, Outcome) {
  let t0 = Instant::now();
  let mut eb = Eyeballs::new(addrs, Duration::from_millis(delay_ms), t0);
  let mut starts = Vec::new();
  // Scheduled failures keyed by absolute ms since `t0`.
  let mut scheduled: BTreeMap<u64, Vec<SocketAddr>> = BTreeMap::new();
  let mut now_ms = 0u64;

  loop {
    let now = t0 + Duration::from_millis(now_ms);
    if let Some(failed_addrs) = scheduled.remove(&now_ms) {
      for addr in failed_addrs {
        eb.failed(now, addr);
      }
    }

    loop {
      match eb.poll(now) {
        Next::Start(addr) => {
          starts.push((now_ms, addr));
          if let Some(&(_, after)) = failures.iter().find(|&&(a, _)| a == addr) {
            if after == 0 {
              eb.failed(now, addr);
            } else {
              scheduled.entry(now_ms + after).or_default().push(addr);
            }
          }
        }
        Next::Failed => return (starts, Outcome::FailedAt(now_ms)),
        Next::Wait(next_timer) => {
          let timer_ms = next_timer.map(|at| at.duration_since(t0).as_millis() as u64);
          let fail_ms = scheduled.keys().next().copied();
          let next_event = match (timer_ms, fail_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
          };
          match next_event {
            Some(at) => {
              assert!(at > now_ms, "clock must advance: {now_ms} -> {at}");
              now_ms = at;
              break;
            }
            None => return (starts, Outcome::WaitNone),
          }
        }
      }
    }
  }
}

#[test]
fn the_schedule() {
  let (a6, b6) = (v6(1), v6(2));
  let (a4, b4) = (v4(1), v4(2));

  // Line 1: 6a 6b 4a 4b | - | 0: 6a, 250: 4a, 500: 6b, 750: 4b | Wait(None)
  assert_eq!(
    simulate(vec![a6, b6, a4, b4], 250, &[]),
    (
      vec![(0, a6), (250, a4), (500, b6), (750, b4)],
      Outcome::WaitNone
    )
  );

  // Line 2: 6a 6b 4a 4b | 6a after 5 | 0: 6a, 10: 4a, 260: 6b, 510: 4b | Wait(None)
  assert_eq!(
    simulate(vec![a6, b6, a4, b4], 250, &[(a6, 5)]),
    (
      vec![(0, a6), (10, a4), (260, b6), (510, b4)],
      Outcome::WaitNone
    )
  );

  // Line 3: 6a 6b 4a 4b | 6a after 5, 4a at once | 0: 6a, 10: 4a, 20: 6b, 270: 4b | Wait(None)
  assert_eq!(
    simulate(vec![a6, b6, a4, b4], 250, &[(a6, 5), (a4, 0)]),
    (
      vec![(0, a6), (10, a4), (20, b6), (270, b4)],
      Outcome::WaitNone
    )
  );

  // Line 4: 4a 4b 6a | - | 0: 4a, 250: 6a, 500: 4b | Wait(None)
  assert_eq!(
    simulate(vec![a4, b4, a6], 250, &[]),
    (vec![(0, a4), (250, a6), (500, b4)], Outcome::WaitNone)
  );

  // Line 5: 6a 4a | 6a after 300, 4a after 20 | 0: 6a, 250: 4a | Failed at 300
  assert_eq!(
    simulate(vec![a6, a4], 250, &[(a6, 300), (a4, 20)]),
    (vec![(0, a6), (250, a4)], Outcome::FailedAt(300))
  );

  // Line 6: 6a 6a 4a | - | 0: 6a, 250: 4a | Wait(None)
  assert_eq!(
    simulate(vec![a6, a6, a4], 250, &[]),
    (vec![(0, a6), (250, a4)], Outcome::WaitNone)
  );

  // Line 7: 4a to 4i, nine | - | 4a to 4h, every 250 | Wait(None)
  let nine: Vec<SocketAddr> = (1..=9u8).map(v4).collect();
  let expected_eight: Vec<(u64, SocketAddr)> =
    (0..8u64).map(|i| (i * 250, v4((i + 1) as u8))).collect();
  assert_eq!(
    simulate(nine, 250, &[]),
    (expected_eight, Outcome::WaitNone)
  );

  // Line 8: none | - | | Failed
  assert_eq!(simulate(vec![], 250, &[]), (vec![], Outcome::FailedAt(0)));
}

fn addr_strategy() -> impl Strategy<Value = SocketAddr> {
  prop_oneof![(1..=12u8).prop_map(v4), (1..=12u16).prop_map(v6),]
}

proptest! {
  #[test]
  fn eyeballs_keep_the_rules(
    entries in vec((addr_strategy(), prop::option::of(0..=500u64)), 1..=12),
    delay_ms in 10..=1_000u64,
  ) {
    let addrs: Vec<SocketAddr> = entries.iter().map(|&(a, _)| a).collect();
    // Deduplicate failure map by first occurrence for determinism.
    let mut failure_map: Vec<(SocketAddr, u64)> = Vec::new();
    let mut seen_for_fail = HashSet::new();
    for &(addr, fail_after) in &entries {
      if seen_for_fail.insert(addr)
        && let Some(after) = fail_after
      {
        failure_map.push((addr, after));
      }
    }

    let distinct_total: HashSet<SocketAddr> = addrs.iter().copied().collect();
    let expected_count = distinct_total.len().min(MAX_ADDRESSES);

    let (starts, outcome) = simulate(addrs.clone(), delay_ms, &failure_map);

    // At most 8, and exact count of distinct addresses up to 8.
    prop_assert!(starts.len() <= MAX_ADDRESSES);
    prop_assert_eq!(starts.len(), expected_count);

    // No address started twice.
    let mut started_set = HashSet::new();
    for &(_, addr) in &starts {
      prop_assert!(started_set.insert(addr), "duplicate start for {addr}");
    }

    // First address starts at 0 and matches the first address's family.
    prop_assert_eq!(starts[0].0, 0);
    prop_assert_eq!(starts[0].1.is_ipv6(), addrs[0].is_ipv6());

    // Never two starts within 10 ms, and never more than `delay_ms` between consecutive starts.
    for pair in starts.windows(2) {
      let gap = pair[1].0 - pair[0].0;
      prop_assert!(gap >= 10, "starts within 10ms: {pair:?}");
      prop_assert!(gap <= delay_ms, "waited more than delay ({delay_ms}ms): {pair:?}");
    }

    // `Failed` only when every started address had a failure scheduled; otherwise `Wait(None)`.
    let all_started_fail = starts
      .iter()
      .all(|&(_, addr)| failure_map.iter().any(|&(a, _)| a == addr));
    if all_started_fail {
      let last_fail_ms = starts
        .iter()
        .map(|&(start_ms, addr)| {
          let after = failure_map.iter().find(|&&(a, _)| a == addr).unwrap().1;
          start_ms + after
        })
        .max()
        .unwrap();
      prop_assert_eq!(outcome, Outcome::FailedAt(last_fail_ms));
    } else {
      prop_assert_eq!(outcome, Outcome::WaitNone);
    }
  }
}
