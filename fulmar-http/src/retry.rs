//! Pure retry decision table for failed exchanges.

use fulmar_proto::{Error, ErrorKind, RequestOptions, RetryClass, Version, pool::Want};

/// Decides whether a failed exchange may be repeated once, and with which pool [`Want`].
///
/// Returns `None` if automatic retries are disabled on the request, the request did not come back,
/// an automatic retry has already happened (`attempt > 0`), no time remains in `total`, or the
/// failure does not match an allowed retry rule.
///
/// Only connection-level exchange failures can be retried: pool, DNS, connect, TLS, proxy, and
/// timeout errors are reported as they are.
pub(crate) fn again(
  error: &Error,
  version: Version,
  reused: bool,
  options: &RequestOptions,
  came_back: bool,
  attempt: u32,
  time_left: bool,
) -> Option<Want> {
  if !options.retries() || !came_back || attempt > 0 || !time_left {
    return None;
  }

  let base = Want::new().with_lane(options.lane());
  let kind = error.kind();
  let class = error.retry_class();

  // Peer explicitly refused this stream or left it unprocessed in a GOAWAY.
  if matches!(kind, ErrorKind::Closed | ErrorKind::Reset)
    && class == RetryClass::Unprocessed
    && error.code().is_some()
  {
    return Some(base);
  }

  // Reused connection failed before processing, or died while idle for an idempotent request.
  if reused && matches!(kind, ErrorKind::Io | ErrorKind::Closed | ErrorKind::Reset) {
    match class {
      RetryClass::Unprocessed => return Some(base.with_fresh(true)),
      RetryClass::IdleClosed if options.is_idempotent() => return Some(base.with_fresh(true)),
      RetryClass::IdleClosed | RetryClass::Unknown => return None,
    }
  }

  // Peer requested a lower HTTP version.
  if kind == ErrorKind::OtherVersion {
    let lower = lower_version(version)?;
    if class == RetryClass::Unprocessed || options.is_idempotent() {
      return Some(base.with_at_most(lower));
    }
  }

  None
}

/// Returns `true` when `error` is a peer stream refusal whose retry must carry `after_refusal`.
pub(crate) fn is_stream_refusal(error: &Error) -> bool {
  error.kind() == ErrorKind::Reset
    && error.retry_class() == RetryClass::Unprocessed
    && error.code().is_some()
}

/// Next lower HTTP version spoken by this client, or `None` when none exists.
const fn lower_version(version: Version) -> Option<Version> {
  match version {
    Version::H3 => Some(Version::H2),
    Version::H2 => Some(Version::Http11),
    Version::Http11 | Version::Http10 => None,
    _ => None,
  }
}
