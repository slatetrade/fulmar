use super::*;
use crate::testing::{CountingRuntime, counting_waker, with_clock};
use std::{sync::atomic::Ordering, time::Duration};

#[test]
fn a_later_deadline_costs_nothing() {
  with_clock(|clock| {
    let t0 = clock.now();
    assert_eq!(LazyTimer::<CountingRuntime>::now(), t0);

    let mut timer = LazyTimer::<CountingRuntime>::new();
    let (w1, c1) = counting_waker();
    let (w2, c2) = counting_waker();
    let mut cx1 = Context::from_waker(&w1);
    let mut cx2 = Context::from_waker(&w2);

    // `None` allocates no sleep.
    assert!(timer.poll(&mut cx1, t0, None).is_pending());
    assert_eq!(clock.created(), 0);
    assert_eq!(clock.resets(), 0);

    // A deadline that has already passed allocates no sleep either.
    assert!(timer.poll(&mut cx1, t0, Some(t0)).is_ready());
    assert_eq!(clock.created(), 0);

    // First future deadline allocates one sleep.
    let first = t0 + Duration::from_millis(10);
    assert!(timer.poll(&mut cx1, t0, Some(first)).is_pending());
    assert_eq!(clock.created(), 1);
    assert_eq!(clock.resets(), 0);

    // 1,000 deadlines that move later make no reset at all.
    for ms in 11..=1_010u64 {
      let later = t0 + Duration::from_millis(ms);
      assert!(timer.poll(&mut cx1, t0, Some(later)).is_pending());
    }
    assert_eq!(clock.created(), 1);
    assert_eq!(clock.resets(), 0);

    // `None` in between leaves the sleep alone.
    assert!(timer.poll(&mut cx1, t0, None).is_pending());
    assert_eq!(clock.resets(), 0);

    // A second waker polls the same sleep without resetting it, and replaces the first waker.
    assert!(
      timer
        .poll(&mut cx2, t0, Some(t0 + Duration::from_millis(2_000)))
        .is_pending()
    );
    assert_eq!(clock.resets(), 0);

    // A deadline earlier than the armed sleep makes exactly one reset.
    let earlier = t0 + Duration::from_millis(5);
    assert!(timer.poll(&mut cx2, t0, Some(earlier)).is_pending());
    assert_eq!(clock.created(), 1);
    assert_eq!(clock.resets(), 1);

    // Advancing to the armed sleep wakes the second waker, and never the first.
    clock.advance(Duration::from_millis(5));
    let t5 = clock.now();
    assert_eq!(LazyTimer::<CountingRuntime>::now(), t5);
    assert_eq!(c1.load(Ordering::SeqCst), 0);
    assert_eq!(c2.load(Ordering::SeqCst), 1);

    // The sleep fires early when polled with a later deadline, and is reset to that deadline.
    let target = t0 + Duration::from_millis(20);
    assert!(timer.poll(&mut cx2, t5, Some(target)).is_pending());
    assert_eq!(clock.created(), 1);
    assert_eq!(clock.resets(), 2);
    assert_eq!(clock.polls_after_fired(), 0);

    // Advance the clock to `target` so the sleep is ready, then poll with `now < target` so the
    // loop polls the sleep to completion (`at == deadline`) and marks `at = None`.
    clock.advance(Duration::from_millis(15));
    assert_eq!(c2.load(Ordering::SeqCst), 2);
    assert!(
      timer
        .poll(&mut cx2, t0 + Duration::from_millis(19), Some(target))
        .is_ready()
    );
    assert_eq!(clock.polls_after_fired(), 0);

    // Polling again for a future deadline after the sleep has fired resets it before polling it,
    // so a sleep that has fired is never polled again.
    let next = t0 + Duration::from_millis(40);
    assert!(timer.poll(&mut cx2, clock.now(), Some(next)).is_pending());
    assert_eq!(clock.created(), 1);
    assert_eq!(clock.resets(), 3);
    assert_eq!(clock.polls_after_fired(), 0);

    let _ = format!("{timer:?}");
  });
}
