use super::*;
use std::time::Duration;

#[test]
fn a_clock_before_1970_has_no_answer() {
  let second = Duration::from_secs(1);
  assert_eq!(unix_time(UNIX_EPOCH - second), None);
  let after = Some(UnixTime::since_unix_epoch(second));
  assert_eq!(unix_time(UNIX_EPOCH + second), after);
  assert!(SystemClock.current_time().is_some());
}
