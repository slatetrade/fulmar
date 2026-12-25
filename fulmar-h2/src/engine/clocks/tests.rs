use super::*;
use proptest::{collection::vec, prelude::*};

#[derive(Debug, Clone)]
enum ClockOp {
  Start { idx: usize, offset_ms: u64 },
  Stop(usize),
  SetLimit { idx: usize, limit_ms: Option<u64> },
  Walk,
}

fn clock_op_strategy() -> impl Strategy<Value = ClockOp> {
  prop_oneof![
    5 => (0usize..8, 0u64..=10_000).prop_map(|(idx, offset_ms)| ClockOp::Start { idx, offset_ms }),
    3 => (0usize..8).prop_map(ClockOp::Stop),
    4 => (0usize..8, prop::option::of(0u64..=10_000))
      .prop_map(|(idx, limit_ms)| ClockOp::SetLimit { idx, limit_ms }),
    2 => Just(ClockOp::Walk),
  ]
}

proptest! {
  #[test]
  fn a_deadline_is_never_late(ops in vec(clock_op_strategy(), 1..=150)) {
    let base = Instant::now();
    let mut list = [Clock::new(Some(Duration::from_millis(500))); 8];
    let mut tracker = Clocks::new();

    for op in ops {
      let walked = matches!(op, ClockOp::Walk);
      match op {
        ClockOp::Start { idx, offset_ms } => {
          let now = base + Duration::from_millis(offset_ms);
          list[idx].start(now);
          tracker.note(list[idx].end());
        }
        ClockOp::Stop(idx) => {
          // Stopping a clock tells `Clocks` nothing; deadlines may stay early, never late.
          list[idx].stop();
        }
        ClockOp::SetLimit { idx, limit_ms } => {
          list[idx].set_limit(limit_ms.map(Duration::from_millis));
          tracker.note(list[idx].end());
        }
        ClockOp::Walk => {
          tracker.begin_walk();
          for clock in &list {
            if clock.runs() {
              tracker.note(clock.end());
            }
          }
        }
      }

      let true_min = list.iter().filter_map(Clock::end).min();
      if let Some(earliest) = true_min {
        let got = tracker.deadline();
        prop_assert!(
          got.is_some(),
          "running clock with end {:?} had no deadline",
          earliest
        );
        let got = got.unwrap();
        prop_assert!(
          got <= earliest,
          "deadline {:?} was later than earliest running clock {:?}",
          got,
          earliest
        );
        prop_assert!(tracker.is_due(earliest));
      }
      if walked {
        prop_assert_eq!(tracker.deadline(), true_min);
        if let Some(earliest) = true_min {
          prop_assert!(tracker.is_due(earliest));
          if let Some(before) = earliest.checked_sub(Duration::from_nanos(1)) {
            prop_assert!(!tracker.is_due(before));
          }
        } else {
          prop_assert!(!tracker.is_due(base + Duration::from_secs(100_000)));
        }
      }
    }
  }
}

#[test]
fn clocks_at_the_edges() {
  let base = Instant::now();
  let t0 = base + Duration::from_secs(10);

  // No limit: running, has `since`, never ends.
  let mut unlimited = Clock::new(None);
  assert!(!unlimited.runs());
  assert_eq!(unlimited.since(), None);
  assert_eq!(unlimited.end(), None);
  assert!(!unlimited.has_ended(t0));
  unlimited.start(t0);
  assert!(unlimited.runs());
  assert_eq!(unlimited.since(), Some(t0));
  assert_eq!(unlimited.end(), None);
  assert!(!unlimited.has_ended(t0 + Duration::from_secs(3_600)));

  // Limit of zero: ends at `t0`, not before `t0`.
  let mut zero = Clock::new(Some(Duration::ZERO));
  zero.start(t0);
  assert_eq!(zero.end(), Some(t0));
  assert!(zero.has_ended(t0));
  assert!(!zero.has_ended(base));

  // Duration::MAX overflows Instant: `end()` is `None`, never panics, never ends.
  let mut max_dur = Clock::new(Some(Duration::MAX));
  max_dur.start(t0);
  assert!(max_dur.runs());
  assert_eq!(max_dur.since(), Some(t0));
  assert_eq!(max_dur.end(), None);
  assert!(!max_dur.has_ended(t0));
  assert!(!max_dur.has_ended(t0 + Duration::from_secs(1_000)));

  // `now` before the start does not end a finite clock either.
  let mut finite = Clock::new(Some(Duration::from_secs(5)));
  finite.start(t0);
  assert!(!finite.has_ended(base));
  assert!(!finite.has_ended(t0 + Duration::from_secs(4)));
  assert!(finite.has_ended(t0 + Duration::from_secs(5)));

  // Changing the limit while running preserves the start instant.
  finite.set_limit(Some(Duration::from_secs(2)));
  assert_eq!(finite.since(), Some(t0));
  assert_eq!(finite.end(), Some(t0 + Duration::from_secs(2)));
  assert!(finite.has_ended(t0 + Duration::from_secs(2)));
  assert!(!finite.has_ended(t0 + Duration::from_secs(1)));

  finite.set_limit(None);
  assert!(finite.runs());
  assert_eq!(finite.since(), Some(t0));
  assert_eq!(finite.end(), None);
  assert!(!finite.has_ended(t0 + Duration::from_secs(100)));

  finite.set_limit(Some(Duration::MAX));
  assert_eq!(finite.end(), None);

  finite.stop();
  assert!(!finite.runs());
  assert_eq!(finite.since(), None);
  assert_eq!(finite.end(), None);

  // `Clocks` keeps the earlier instant and ignores `None`.
  let mut clocks = Clocks::new();
  assert_eq!(clocks.deadline(), None);
  assert!(!clocks.is_due(t0));
  clocks.note(None);
  assert_eq!(clocks.deadline(), None);
  clocks.note(Some(t0 + Duration::from_secs(5)));
  clocks.note(Some(t0 + Duration::from_secs(10)));
  assert_eq!(clocks.deadline(), Some(t0 + Duration::from_secs(5)));
  clocks.note(Some(t0 + Duration::from_secs(2)));
  assert_eq!(clocks.deadline(), Some(t0 + Duration::from_secs(2)));
  clocks.note(None);
  assert_eq!(clocks.deadline(), Some(t0 + Duration::from_secs(2)));
  clocks.begin_walk();
  assert_eq!(clocks.deadline(), None);
}
