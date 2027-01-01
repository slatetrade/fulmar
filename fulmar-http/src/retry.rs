//! Pure retry decision table for failed exchanges.

use fulmar_proto::{Error, ErrorKind, RequestOptions, RetryClass, Version, pool::Want};

/// Inputs describing one failed exchange attempt for [`again`].
pub(crate) struct Attempt<'a> {
  pub(crate) error: &'a Error,
  pub(crate) version: Version,
  pub(crate) versions: &'a [Version],
  pub(crate) reused: bool,
  pub(crate) lost: bool,
  pub(crate) options: &'a RequestOptions,
  pub(crate) came_back: bool,
  pub(crate) attempt: u32,
  pub(crate) time_left: bool,
}

/// Decides whether a failed exchange may be repeated once, and with which pool [`Want`].
///
/// Returns `None` if automatic retries are disabled on the request, the request did not come back,
/// an automatic retry has already happened (`attempt > 0`), no time remains in `total`, or the
/// failure does not match an allowed retry rule.
///
/// Only connection-level exchange failures can be retried: pool, DNS, connect, TLS, proxy, and
/// timeout errors are reported as they are.
pub(crate) fn again(ctx: Attempt<'_>) -> Option<Want> {
  if !ctx.options.retries() || !ctx.came_back || ctx.attempt > 0 || !ctx.time_left {
    return None;
  }

  let base = Want::new().with_lane(ctx.options.lane());
  let kind = ctx.error.kind();
  let class = ctx.error.retry_class();

  // The connection over HTTP/3 takes nothing more. The one repeat goes the way that is sure.
  if ctx.lost && matches!(kind, ErrorKind::Io | ErrorKind::Closed | ErrorKind::Reset) {
    let may = class == RetryClass::Unprocessed
      || (class == RetryClass::IdleClosed && ctx.options.is_idempotent());
    return may
      .then(|| lower_version(ctx.version, ctx.versions))
      .flatten()
      .map(|lower| base.with_fresh(true).with_at_most(lower));
  }

  // Peer explicitly refused this stream or left it unprocessed in a GOAWAY.
  if matches!(kind, ErrorKind::Closed | ErrorKind::Reset)
    && class == RetryClass::Unprocessed
    && ctx.error.code().is_some()
  {
    return Some(base);
  }

  // Reused connection failed before processing, or died while idle for an idempotent request.
  if ctx.reused && matches!(kind, ErrorKind::Io | ErrorKind::Closed | ErrorKind::Reset) {
    match class {
      RetryClass::Unprocessed => return Some(base.with_fresh(true)),
      RetryClass::IdleClosed if ctx.options.is_idempotent() => return Some(base.with_fresh(true)),
      RetryClass::IdleClosed | RetryClass::Unknown => return None,
    }
  }

  // Peer requested a lower HTTP version.
  if kind == ErrorKind::OtherVersion {
    let lower = lower_version(ctx.version, ctx.versions)?;
    if class == RetryClass::Unprocessed || ctx.options.is_idempotent() {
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

/// Next lower HTTP version in the client's configured list, or `None` when none exists.
pub(crate) fn lower_version(version: Version, versions: &[Version]) -> Option<Version> {
  versions.iter().copied().filter(|&v| v < version).max()
}
