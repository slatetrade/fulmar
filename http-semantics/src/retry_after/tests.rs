use super::*;

/// 1999-12-31T23:59:59Z, the instant RFC 9110 §10.2.3's own date example
/// names.
const LAST_SECOND_OF_1999: i64 = 946_684_799;

/// 2060-01-01T00:00:00Z. Its fifty-year anniversary is 2110-01-01, so §5.6.7's
/// rule reads an `rfc850-date`'s `99` as 2099 from here, not as 1999.
const NOW_2060: i64 = 2_840_140_800;

/// 2099-12-31T23:59:59Z, the instant `Friday, 31-Dec-99 23:59:59 GMT` names
/// when it is read from [`NOW_2060`].
const LAST_SECOND_OF_2099: i64 = 4_102_444_799;

/// `At` the instant `unix_seconds` names, built the way a caller with a clock
/// builds a date.
fn at(unix_seconds: i64) -> RetryAfter {
  RetryAfter::At(
    HttpDate::from_unix_seconds(unix_seconds).expect("an instant in 0000 through 9999"),
  )
}

// §10.2.3's own delay example, and the edges of `1*DIGIT` read into a `u64`:
// the least value, a leading zero the grammar allows, and the greatest value
// the type holds. Through both entry points and from both ends of the clock,
// because a delay reads the same against any of them.
#[test]
fn a_delay_is_read_as_its_seconds() {
  for (value, seconds) in [
    (b"120".as_slice(), 120),
    (b"0", 0),
    (b"007", 7),
    (b"18446744073709551615", u64::MAX),
  ] {
    let want = Ok(RetryAfter::Delay(seconds));
    let shown = core::str::from_utf8(value);
    assert_eq!(parse_retry_after(value), want, "{shown:?}");
    assert_eq!(parse_retry_after_from(value, i64::MIN), want, "{shown:?}");
    assert_eq!(parse_retry_after_from(value, i64::MAX), want, "{shown:?}");
  }
}

// `1*DIGIT` puts no limit on leading zeros, so a value longer than the twenty
// digits of `u64::MAX` can still name a small delay. A shortcut that refused
// on length alone would refuse this one. The other two rows put the zeros in
// front of the type's greatest value and in front of one past it: the bound is
// on the value, at the same place with zeros as without.
#[test]
fn a_delay_with_many_leading_zeros_is_read() {
  assert_eq!(
    parse_retry_after(b"000000000000000000000120"),
    Ok(RetryAfter::Delay(120))
  );
  assert_eq!(
    parse_retry_after_from(b"000000000000000000000120", NOW_2060),
    Ok(RetryAfter::Delay(120))
  );
  assert_eq!(
    parse_retry_after(b"0000018446744073709551615"),
    Ok(RetryAfter::Delay(u64::MAX))
  );
  assert_eq!(
    parse_retry_after(b"0000018446744073709551616"),
    Err(RetryAfterError::DelayOverflow)
  );
}

// One past `u64::MAX` is a value the sender wrote. A clamp would answer a
// different one with nothing to say so, which is why this is a refusal with a
// reason of its own.
#[test]
fn a_delay_past_u64_max_is_refused_not_clamped() {
  assert_eq!(
    parse_retry_after(b"18446744073709551616"),
    Err(RetryAfterError::DelayOverflow)
  );
  assert_eq!(
    parse_retry_after_from(b"18446744073709551616", NOW_2060),
    Err(RetryAfterError::DelayOverflow)
  );
}

// An empty slice is vacuously all digits. Asked in the other order, the split
// would read it as a `delay-seconds` with no digits in it: a delay of zero, an
// instruction to retry at once that no sender wrote.
#[test]
fn an_empty_value_is_refused_not_read_as_zero() {
  assert_eq!(parse_retry_after(b""), Err(RetryAfterError::Empty));
  assert_eq!(
    parse_retry_after_from(b"", NOW_2060),
    Err(RetryAfterError::Empty)
  );
}

// §10.2.3's own date example, and the same instant in §5.6.7's two obsolete
// formats, which a recipient also has to accept. Against the crate's fixed
// anchor, the `rfc850-date`'s `99` is 1999.
#[test]
fn the_three_date_formats_name_one_instant() {
  for value in [
    b"Fri, 31 Dec 1999 23:59:59 GMT".as_slice(),
    b"Fri Dec 31 23:59:59 1999",
    b"Friday, 31-Dec-99 23:59:59 GMT",
  ] {
    assert_eq!(
      parse_retry_after(value),
      Ok(at(LAST_SECOND_OF_1999)),
      "{:?}",
      core::str::from_utf8(value)
    );
  }
}

// The caller's clock reaches the `rfc850-date` and nothing else. Measured from
// 2060-01-01, a `99` is 2099, which is not more than fifty years ahead; the
// other two formats spell all four digits of the year and read the same
// against any clock.
#[test]
fn the_callers_clock_reaches_only_the_two_digit_year() {
  assert_eq!(
    parse_retry_after_from(b"Friday, 31-Dec-99 23:59:59 GMT", NOW_2060),
    Ok(at(LAST_SECOND_OF_2099))
  );
  for value in [
    b"Fri, 31 Dec 1999 23:59:59 GMT".as_slice(),
    b"Fri Dec 31 23:59:59 1999",
  ] {
    assert_eq!(
      parse_retry_after_from(value, NOW_2060),
      Ok(at(LAST_SECOND_OF_1999)),
      "{:?}",
      core::str::from_utf8(value)
    );
  }
}

// A value that is not all digits can only be a date, so the date reader's
// reason is the refusal's. None of the first four has a byte at index 3, the
// column where that reader tells its formats apart, so none is any format's
// length. `+120` has one, and it sends the value to the `rfc850-date` reader,
// which finds no `day-name-l` at its start. A reader that took `+120` for a
// number would have answered a delay of 120.
#[test]
fn a_value_that_is_not_all_digits_is_the_date_readers_to_refuse() {
  for value in [b"-5".as_slice(), b"1.5", b"12a", b" 12"] {
    let want = Err(RetryAfterError::Date(DateError::Length));
    let shown = core::str::from_utf8(value);
    assert_eq!(parse_retry_after(value), want, "{shown:?}");
    assert_eq!(parse_retry_after_from(value, NOW_2060), want, "{shown:?}");
  }
  assert_eq!(
    parse_retry_after(b"+120"),
    Err(RetryAfterError::Date(DateError::DayName))
  );
  assert_eq!(
    parse_retry_after_from(b"+120", NOW_2060),
    Err(RetryAfterError::Date(DateError::DayName))
  );
}

// From the receipt instant: a date the response arrived after is no wait, a
// date the response arrived exactly at is none either, and one two minutes
// ahead is 120, §10.2.3's own two minutes spelled as a date. From the earliest
// instant an `i64` holds, the true difference is larger than any `i64`, and
// only an exact unsigned difference answers it; a saturating signed one
// answers 9223372036854775807.
#[test]
fn a_date_is_counted_from_the_receipt() {
  let date = at(LAST_SECOND_OF_1999);
  assert_eq!(date.seconds_from(946_684_899), 0);
  assert_eq!(date.seconds_from(LAST_SECOND_OF_1999), 0);
  assert_eq!(date.seconds_from(946_684_679), 120);
  assert_eq!(date.seconds_from(i64::MIN), 9_223_372_037_801_460_607);
  assert_eq!(date.seconds_from(i64::MAX), 0);
}

// A delay is already counted from the receipt, so it is the same wait whatever
// instant is passed.
#[test]
fn a_delay_is_the_same_wait_from_any_instant() {
  for received in [i64::MIN, -1, 0, LAST_SECOND_OF_1999, i64::MAX] {
    assert_eq!(RetryAfter::Delay(120).seconds_from(received), 120);
  }
}

// `time-of-day` admits `23:59:60`, and a leap second counts as the midnight
// after it, where `HttpDate::unix_seconds` puts it: two minutes before that
// midnight is a wait of 120, and the last ordinary second of the day is a wait
// of one.
#[test]
fn a_leap_second_counts_as_the_midnight_after_it() {
  let leap =
    parse_retry_after(b"Fri, 31 Dec 1999 23:59:60 GMT").expect("§5.6.7 admits a leap second");
  assert_eq!(leap.seconds_from(946_684_680), 120);
  assert_eq!(leap.seconds_from(LAST_SECOND_OF_1999), 1);
}
