use super::*;

#[test]
fn the_defaults_are_the_tables() {
  let limits = PoolLimits::default();
  assert_eq!(limits.max_connections_per_origin(), 100);
  assert_eq!(limits.max_shared_per_origin(), 1);
  assert_eq!(limits.max_draining_per_origin(), 16);
  assert_eq!(limits.urgent_reserve(), 0);
  assert_eq!(limits.max_waiters_per_origin(), 1_024);
  assert_eq!(limits.max_connections(), 1_024);
  assert_eq!(limits.max_idle(), 256);

  let want = Want::default();
  assert_eq!(want, Want::new());
  assert_eq!((want.lane(), want.is_fresh()), (Lane::Normal, false));
  assert_eq!(want.at_most(), Version::H3);
}

#[test]
fn each_setter_sets_its_own_number() {
  let limits = PoolLimits::default()
    .with_max_connections_per_origin(1)
    .with_max_shared_per_origin(2)
    .with_max_draining_per_origin(3)
    .with_urgent_reserve(4)
    .with_max_waiters_per_origin(5)
    .with_max_connections(6)
    .with_max_idle(7);
  let numbers = [
    limits.max_connections_per_origin(),
    limits.max_shared_per_origin(),
    limits.max_draining_per_origin(),
    limits.urgent_reserve(),
    limits.max_waiters_per_origin(),
    limits.max_connections(),
    limits.max_idle(),
  ];
  assert_eq!(numbers, [1, 2, 3, 4, 5, 6, 7]);

  let stats = PoolStats::default()
    .with_dialing(1)
    .with_busy(2)
    .with_idle(3)
    .with_shared(4)
    .with_draining(5)
    .with_waiting(6);
  let numbers = [
    stats.dialing(),
    stats.busy(),
    stats.idle(),
    stats.shared(),
    stats.draining(),
    stats.waiting(),
  ];
  assert_eq!(numbers, [1, 2, 3, 4, 5, 6]);

  let want = Want::new()
    .with_lane(Lane::Urgent)
    .with_fresh(true)
    .with_at_most(Version::Http11);
  assert_eq!((want.lane(), want.is_fresh()), (Lane::Urgent, true));
  assert_eq!(want.at_most(), Version::Http11);
}
