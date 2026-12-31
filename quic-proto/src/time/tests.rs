use core::time::Duration;

use super::Time;

#[test]
fn roundtrip_and_ordering() {
  let a = Time::from_nanos(0);
  let b = Time::from_nanos(1_000_000);
  let c = Time::from_nanos(u64::MAX);
  assert_eq!(a.as_nanos(), 0);
  assert_eq!(b.as_nanos(), 1_000_000);
  assert_eq!(c.as_nanos(), u64::MAX);
  assert!(a < b && b < c);
  assert_eq!(Time::default(), a);
}

#[test]
fn saturating_add_and_since() {
  let t0 = Time::from_nanos(500);
  let t1 = t0.saturating_add(Duration::from_millis(2));
  assert_eq!(t1.as_nanos(), 2_000_500);
  assert_eq!(t1.since(t0), Duration::from_millis(2));
  assert_eq!(t0.since(t1), Duration::ZERO);
  assert_eq!(t0.since(t0), Duration::ZERO);

  let max = Time::from_nanos(u64::MAX - 10);
  assert_eq!(
    max.saturating_add(Duration::from_nanos(100)),
    Time::from_nanos(u64::MAX)
  );
  assert_eq!(t0.saturating_add(Duration::MAX), Time::from_nanos(u64::MAX));
}
