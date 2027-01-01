use super::*;

thread_local! {
  /// How many dates this thread has formatted.
  pub(super) static FORMATTED: Cell<usize> = const { Cell::new(0) };
}

#[test]
fn the_date_follows_the_clock() {
  for (second, date) in [
    (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
    (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
    (4_107_542_399, "Sun, 28 Feb 2100 23:59:59 GMT"),
    (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 GMT"),
    (LAST, "Fri, 31 Dec 9999 23:59:59 GMT"),
    (u64::MAX, "Fri, 31 Dec 9999 23:59:59 GMT"),
    (1, "Thu, 01 Jan 1970 00:00:01 GMT"),
  ] {
    assert_eq!(str::from_utf8(&date_of(second)).unwrap(), date);
  }
}

#[test]
fn a_second_is_formatted_once() {
  let before = FORMATTED.get();
  for _ in 0..100 {
    date_of(784_111_777);
  }
  assert_eq!(FORMATTED.get(), before + 1);
  date_of(784_111_778);
  date_of(784_111_777);
  assert_eq!(FORMATTED.get(), before + 3);
}

#[test]
fn the_given_second_is_lent() {
  // A call inside of the closure is fine.
  let (outer, inner) = with_date(Some(784_111_777), |outer| {
    (
      *outer.expect("date"),
      with_date(Some(784_111_778), |inner| *inner.expect("date")),
    )
  });
  assert_eq!(
    str::from_utf8(&outer).unwrap(),
    "Sun, 06 Nov 1994 08:49:37 GMT"
  );
  assert_eq!(
    str::from_utf8(&inner).unwrap(),
    "Sun, 06 Nov 1994 08:49:38 GMT"
  );
  assert_eq!(with_date(None, |date| date.copied()), None);
}
