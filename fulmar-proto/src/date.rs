//! The present time as an HTTP date.
//!
//! RFC 9110 §6.6.1 wants a `date` field in every 2xx, 3xx and 4xx answer of a server that has a
//! clock, in every version.

use http_semantics::date::{HttpDate, format_imf_fixdate};
use std::{
  cell::Cell,
  time::{SystemTime, UNIX_EPOCH},
};

/// 1970-01-01T00:00:00Z.
const EPOCH: [u8; 29] = *b"Thu, 01 Jan 1970 00:00:00 GMT";

/// 9999-12-31T23:59:59Z, the last second for which there is a date.
const LAST: u64 = 253_402_300_799;

thread_local! {
  /// The second that this thread has formatted last, and what came out.
  static LATEST: Cell<(u64, [u8; 29])> = const { Cell::new((0, EPOCH)) };
}

/// Lends the present time as an HTTP date (RFC 9110 §5.6.7).
///
/// It asks the system's clock each time, and formats a date only when the second has changed, so at
/// most once a second for each thread. A clock that stands before 1970 counts as 1970.
pub fn with_date<R>(f: impl FnOnce(&[u8; 29]) -> R) -> R {
  let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
  f(&date_of(since_epoch.map_or(0, |since| since.as_secs())))
}

/// The date of a second since 1970.
fn date_of(second: u64) -> [u8; 29] {
  let second = second.min(LAST);
  let (latest, date) = LATEST.get();
  if latest == second {
    return date;
  }
  let date = format(second);
  LATEST.set((second, date));
  date
}

fn format(second: u64) -> [u8; 29] {
  #[cfg(test)]
  tests::FORMATTED.set(tests::FORMATTED.get() + 1);

  let mut out = EPOCH;
  let date = i64::try_from(second).map(HttpDate::from_unix_seconds);
  if let Ok(Ok(date)) = date {
    // It refuses a year outside of 1900 to 9999 and a buffer of less than 29 bytes: neither is
    // possible here.
    let _ = format_imf_fixdate(&date, &mut out);
  }
  out
}

#[cfg(test)]
mod tests;
