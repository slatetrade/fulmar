//! RFC 9110 §10.2.3 `Retry-After`, over raw bytes.
//!
//! The field a server sends to say how long a user agent ought to wait before
//! a follow-up request: with a 503 (Service Unavailable), how long the service
//! expects to be unavailable, and with a 3xx (Redirection), the least time to
//! wait before following it. §10.2.3 gives its value two forms,
//!
//! ```text
//! Retry-After = HTTP-date / delay-seconds
//!
//! delay-seconds  = 1*DIGIT
//! ```
//!
//! and defines the second in one sentence: "A delay-seconds value is a
//! non-negative decimal integer, representing time in seconds."
//!
//! # Which form a value is, decided from its bytes
//!
//! A value of nothing but ASCII digits is `delay-seconds`, and any other value
//! is read as an `HTTP-date`, in all three of §5.6.7's formats, since §5.6.7
//! has a recipient accept all three. No `HTTP-date` is all digits, every one of
//! the three spelling its month as a name, so the split is exact: a value has
//! one reading or none, and nothing is tried twice.
//!
//! So a value that is not all digits is refused for a date's reason, and
//! [`RetryAfterError::Date`] carries that reason whole. `-5` and `1.5` are no
//! date format's length ([`DateError::Length`]). `+120`, whose fourth byte
//! sends it to the `rfc850-date` reader, starts with no `day-name-l`
//! ([`DateError::DayName`]). Rust's integer `FromStr` accepts a leading `+` and
//! would have answered a delay of 120: the split asks for digits, which is what
//! `1*DIGIT` spells, and not for whatever a number parser takes.
//!
//! **Emptiness is asked first.** An empty slice is vacuously all digits, and
//! `1*DIGIT` needs one: asked second, an empty value would read as a delay of
//! zero, an instruction to retry at once that no sender wrote. It is
//! [`RetryAfterError::Empty`] instead.
//!
//! # A delay is a `u64`, refused past it
//!
//! `1*DIGIT` bounds neither the number of digits nor a leading zero, so `007`
//! is seven seconds, and so is a value with twenty zeros in front of the seven.
//! The digits are accumulated with checked arithmetic, and a value is refused
//! for what it NAMES, never for how many digits spell it.
//!
//! One past [`u64::MAX`] is refused ([`RetryAfterError::DelayOverflow`]), not
//! clamped, on the ground the date module refuses a year rather than clamping
//! it ([`DateError::FiftyYearWindow`]): a clamp hands the caller `Ok` and a
//! delay the sender never wrote, with nothing to say so, and only a refusal
//! reaches the caller as one. The bound costs no honest sender anything:
//! [`u64::MAX`] seconds is some 584 billion years.
//!
//! **A neighbouring rule, considered and not governing.** RFC 9111 §1.2.2 has
//! a cache that receives a `delta-seconds` value greater than the greatest
//! integer it can represent consider it to be 2147483648, or the greatest
//! positive integer it can conveniently represent: a saturation. It does not
//! govern here. It binds a CACHE, not a user agent deciding when to retry, and
//! it is about `delta-seconds`, a different nonterminal in a different RFC;
//! §10.2.3's `delay-seconds` carries no such rule. The refusal above is that
//! difference, and not a saturation left out.
//!
//! # One field value, already trimmed
//!
//! The input is ONE field line's value, as `h1-proto` hands each of them, with
//! its OWS already trimmed; [`trim_ows`](crate::grammar::trim_ows) does that
//! for a caller holding a raw line. Nothing is trimmed here: `1*DIGIT` admits
//! no whitespace and §5.6.7 fixes each date format's length, so ` 12` is
//! refused, as the date reader's [`DateError::Length`].
//!
//! `Retry-After` is not a list field, since §10.2.3's grammar has no `#`, so
//! RFC 9110 §5.3 bars a sender from generating it on two field lines, and a
//! head carrying it twice is the caller's to refuse. This module is handed one
//! value and cannot see whether there was another.
//!
//! # The clock, and the two entry points
//!
//! They mirror the date module's. [`parse_retry_after_from`] hands a date to
//! [`parse_http_date_from`] with the caller's own instant, which §5.6.7's
//! fifty-year rule for an `rfc850-date`'s two-digit year is measured from.
//! [`parse_retry_after`] hands it to [`parse_http_date`], whose doc has the
//! fixed anchor it uses instead and what that costs. A delay, an `IMF-fixdate`
//! and an `asctime-date` read the same against any clock.
//!
//! # How long to wait
//!
//! §10.2.3: "The Retry-After field value can be either an HTTP-date or a
//! number of seconds to delay after receiving the response." Both forms are a
//! wait counted from the RECEIPT, so [`RetryAfter::seconds_from`] takes the
//! instant the response was received: a delay is the wait itself, and a date
//! is how far past that instant it lies, or 0 when it does not lie past it.
//!
//! That distance is exact. It is `abs_diff` on [`HttpDate::unix_seconds`] and
//! the instant, taken only when the date is the later of the two, and no two
//! [`i64`]s are further apart than [`u64::MAX`]: an instant from either end of
//! [`i64`] gets the true answer, and nothing saturates. A leap second counts as
//! the midnight after it, which is where [`HttpDate::unix_seconds`] puts it.
//!
//! # Panic-freedom
//!
//! No operator here can overflow and nothing is indexed: the delay is
//! `checked_mul` and `checked_add`, refusing where either would overflow, and
//! the wait is `abs_diff` behind a comparison. `tests/no_panic.rs` holds the
//! link-time proof, over [`parse_retry_after_from`] and
//! [`RetryAfter::seconds_from`].

use crate::date::{DateError, HttpDate, parse_http_date, parse_http_date_from};

/// RFC 9110 §10.2.3: `Retry-After = HTTP-date / delay-seconds`.
///
/// One variant per alternative, each holding what its alternative names. An
/// instant and a length of time are not converted into each other here: what
/// relates them is the instant the response was received, which is
/// [`seconds_from`](Self::seconds_from)'s argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAfter {
  /// `HTTP-date`: retry at this instant. All three of §5.6.7's formats read as
  /// one of these.
  At(HttpDate),
  /// `delay-seconds`: retry this many seconds after the response was received.
  Delay(u64),
}

impl RetryAfter {
  /// How long to wait, in seconds, counted from the instant the response was
  /// received: the delay itself, or the date minus that instant, and 0 when
  /// the date is not after it. NOT the time left at some later instant: a
  /// caller that polls adds this to its receipt time once and compares its
  /// clock to the sum.
  ///
  /// `received_unix_seconds` is that instant, in seconds since the POSIX
  /// epoch, 1970-01-01T00:00:00Z, negative before it: what
  /// [`HttpDate::unix_seconds`] answers, and the unit
  /// [`parse_retry_after_from`] takes its clock in. Passing a later instant
  /// instead would count a date down and leave a delay where it was, so the
  /// two forms would no longer agree about the same response.
  ///
  /// Exact for every [`i64`], so nothing saturates: the difference is an
  /// `abs_diff`, taken only when the date is after the instant, and no two
  /// [`i64`]s are further apart than [`u64::MAX`]. A leap second counts as the
  /// midnight after it, as [`HttpDate::unix_seconds`] has it.
  #[inline]
  pub fn seconds_from(&self, received_unix_seconds: i64) -> u64 {
    match *self {
      Self::Delay(seconds) => seconds,
      Self::At(date) => {
        let at = date.unix_seconds();
        if at > received_unix_seconds {
          at.abs_diff(received_unix_seconds)
        } else {
          0
        }
      }
    }
  }
}

/// Why a byte string is not an RFC 9110 §10.2.3 `Retry-After` value.
///
/// One variant per rule that can refuse, so a test can assert the REASON rather
/// than the refusal. A value that is not all digits can only be an
/// `HTTP-date`, so its refusal is the date reader's own, carried whole.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum RetryAfterError {
  /// The value is empty.
  ///
  /// Neither form spells it: `1*DIGIT` needs a digit, and no `HTTP-date` format
  /// is shorter than 24 bytes. Asked before anything else, because an empty
  /// slice is vacuously all digits and would otherwise read as a delay of zero.
  #[error("Retry-After value is empty")]
  Empty,
  /// The value is all digits, so it is `delay-seconds`, and it names more
  /// seconds than [`u64::MAX`].
  ///
  /// Refused rather than clamped. The module doc has why, and why RFC 9111
  /// §1.2.2's rule for `delta-seconds`, which saturates, does not govern here.
  #[error("delay-seconds value is greater than a u64 holds")]
  DelayOverflow,
  /// The value is not all digits, so it can only be an `HTTP-date`, and the
  /// date reader refused it for the reason this carries.
  ///
  /// [`DateError::FiftyYearWindow`] is among those reasons, and only
  /// [`parse_retry_after_from`] returns it: that variant's own doc has the
  /// clocks that reach it.
  #[error(transparent)]
  Date(DateError),
}

/// Reads an RFC 9110 §10.2.3 `Retry-After` value, measuring §5.6.7's
/// fifty-year rule for an `rfc850-date` from `now_unix_seconds`.
///
/// All ASCII digits is `delay-seconds`, a [`RetryAfter::Delay`]. Anything else
/// is an `HTTP-date` in any of §5.6.7's three formats, a [`RetryAfter::At`],
/// read by [`parse_http_date_from`] with `now_unix_seconds` as its clock. That
/// argument reaches only an `rfc850-date`'s two-digit year, and
/// [`parse_http_date_from`] has what it is and why a parser takes it.
///
/// `value` is one field line's value with its OWS already trimmed. The module
/// doc has why surrounding whitespace is refused rather than trimmed, and why a
/// head carrying two `Retry-After` lines is the caller's to refuse.
///
/// # Errors
///
/// [`RetryAfterError::Empty`] for an empty value, and
/// [`RetryAfterError::DelayOverflow`] for digits naming more than [`u64::MAX`]
/// seconds. Any other value is a date, and a date the reader refuses is
/// [`RetryAfterError::Date`], carrying its [`DateError`].
pub fn parse_retry_after_from(
  value: &[u8],
  now_unix_seconds: i64,
) -> Result<RetryAfter, RetryAfterError> {
  read_with(value, |date| parse_http_date_from(date, now_unix_seconds))
}

/// Reads an RFC 9110 §10.2.3 `Retry-After` value with §5.6.7's fifty-year
/// window anchored at a fixed instant, for a caller with no clock of its own.
///
/// What [`parse_retry_after_from`] answers, with a date read by
/// [`parse_http_date`] rather than by [`parse_http_date_from`]; that function
/// has the anchor and what it costs. Only an `rfc850-date` can read
/// differently: a delay, an `IMF-fixdate` and an `asctime-date` read the same
/// against any clock.
///
/// # Errors
///
/// [`RetryAfterError`], exactly as [`parse_retry_after_from`] returns it.
pub fn parse_retry_after(value: &[u8]) -> Result<RetryAfter, RetryAfterError> {
  read_with(value, parse_http_date)
}

/// The one place a value is split into §10.2.3's two forms. Both entry points
/// arrive here, and differ only in the `read_date` they hand it.
///
/// Emptiness first, all digits second, the date reader last, and the order is
/// the rule rather than a choice: an empty slice is vacuously all digits, and
/// a value that is not all digits can only be a date.
///
/// The delay is `1*DIGIT` folded into a `u64` with `checked_mul` and
/// `checked_add`, so a value is refused for the number it names and never for
/// its length: leading zeros keep the sum at zero and cost nothing. Every byte
/// is a digit by the time the fold runs, which is what makes `wrapping_sub` the
/// digit's value rather than a guess at one.
fn read_with(
  value: &[u8],
  read_date: impl FnOnce(&[u8]) -> Result<HttpDate, DateError>,
) -> Result<RetryAfter, RetryAfterError> {
  if value.is_empty() {
    return Err(RetryAfterError::Empty);
  }
  if value.iter().all(u8::is_ascii_digit) {
    return value
      .iter()
      .try_fold(0u64, |seconds, &digit| {
        seconds
          .checked_mul(10)?
          .checked_add(u64::from(digit.wrapping_sub(b'0')))
      })
      .map(RetryAfter::Delay)
      .ok_or(RetryAfterError::DelayOverflow);
  }
  read_date(value)
    .map(RetryAfter::At)
    .map_err(RetryAfterError::Date)
}

#[cfg(test)]
mod tests;
