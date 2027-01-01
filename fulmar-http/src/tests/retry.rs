//! Exhaustive tests for the pure retry decision table, option validation, and `Debug` redaction.

use crate::{
  ClientOptions, Error, ErrorKind, Fields, Lane, Limit, Limits, Phase, PoolLimits, Request,
  RetryClass, Timeouts, Version,
  retry::{Attempt, again},
};
use fulmar_proto::pool::Want;
use std::time::Duration;

#[derive(Clone, Copy)]
struct Case {
  kind: ErrorKind,
  class: RetryClass,
  code: Option<u64>,
  version: Version,
  reused: bool,
  lost: bool,
  is_idempotent: bool,
  retries: bool,
  lane: Lane,
  came_back: bool,
  attempt: u32,
  time_left: bool,
}

/// Independent oracle derived directly from the retry rules table, never from `retry::again`.
fn expected_retry(c: Case) -> Option<Want> {
  if !c.retries || !c.came_back || c.attempt > 0 || !c.time_left {
    return None;
  }

  let base = Want::new().with_lane(c.lane);

  // Lost HTTP/3 connection: fresh retry at a lower version.
  if c.lost && matches!(c.kind, ErrorKind::Io | ErrorKind::Closed | ErrorKind::Reset) {
    let lower = match c.version {
      Version::H3 => Some(Version::H2),
      Version::H2 => Some(Version::Http11),
      Version::Http11 | Version::Http10 => None,
      _ => None,
    };
    let may =
      c.class == RetryClass::Unprocessed || (c.class == RetryClass::IdleClosed && c.is_idempotent);
    return if may {
      lower.map(|l| base.with_fresh(true).with_at_most(l))
    } else {
      None
    };
  }

  // Row 3: peer stream refusal or GOAWAY left the request unprocessed.
  if matches!(c.kind, ErrorKind::Closed | ErrorKind::Reset)
    && c.class == RetryClass::Unprocessed
    && c.code.is_some()
  {
    return Some(base);
  }

  // Row 1: reused connection failed with Io, Closed, or Reset, Unprocessed -> fresh, all requests.
  if c.reused
    && matches!(c.kind, ErrorKind::Io | ErrorKind::Closed | ErrorKind::Reset)
    && c.class == RetryClass::Unprocessed
  {
    return Some(base.with_fresh(true));
  }

  // Row 2: reused connection failed with Io, Closed, or Reset, IdleClosed -> fresh, idempotent only.
  if c.reused
    && matches!(c.kind, ErrorKind::Io | ErrorKind::Closed | ErrorKind::Reset)
    && c.class == RetryClass::IdleClosed
  {
    return c.is_idempotent.then_some(base.with_fresh(true));
  }

  // Rows 4 and 5: OtherVersion -> one version lower (all for Unprocessed, idempotent for others).
  if c.kind == ErrorKind::OtherVersion {
    let lower = match c.version {
      Version::H3 => Some(Version::H2),
      Version::H2 => Some(Version::Http11),
      Version::Http11 | Version::Http10 => None,
      _ => None,
    }?;
    if c.class == RetryClass::Unprocessed || c.is_idempotent {
      return Some(base.with_at_most(lower));
    }
  }

  None
}

#[test]
fn the_retry_table() {
  let kinds = [
    ErrorKind::InvalidMessage,
    ErrorKind::Resolve,
    ErrorKind::Connect,
    ErrorKind::Tls,
    ErrorKind::ProxyRefused,
    ErrorKind::PoolFull,
    ErrorKind::Timeout(Phase::Resolve),
    ErrorKind::Timeout(Phase::Connect),
    ErrorKind::Timeout(Phase::Tls),
    ErrorKind::Timeout(Phase::Proxy),
    ErrorKind::Timeout(Phase::PoolWait),
    ErrorKind::Timeout(Phase::ResponseHead),
    ErrorKind::Timeout(Phase::Body),
    ErrorKind::Timeout(Phase::Write),
    ErrorKind::Timeout(Phase::Total),
    ErrorKind::Closed,
    ErrorKind::Protocol,
    ErrorKind::Reset,
    ErrorKind::OtherVersion,
    ErrorKind::Internal,
    ErrorKind::Refused(Limit::Head),
    ErrorKind::Refused(Limit::Body),
    ErrorKind::Refused(Limit::Decoded),
    ErrorKind::Refused(Limit::Collect),
    ErrorKind::BodySource,
    ErrorKind::Decode,
    ErrorKind::TooManyRedirects,
    ErrorKind::ShutDown,
    ErrorKind::Io,
  ];
  let classes = [
    RetryClass::Unprocessed,
    RetryClass::IdleClosed,
    RetryClass::Unknown,
  ];
  let codes = [None, Some(0), Some(7)];
  let versions = [Version::Http10, Version::Http11, Version::H2, Version::H3];
  let lanes = [Lane::Normal, Lane::Urgent];

  let mut checked = 0usize;
  let mut positive = 0usize;

  for &kind in &kinds {
    for &class in &classes {
      for &code in &codes {
        let mut err = Error::new(kind, class);
        if let Some(c) = code {
          err = err.with_code(c);
        }
        for &version in &versions {
          for reused in [false, true] {
            for lost in [false, true] {
              for is_idempotent in [false, true] {
                for retries in [false, true] {
                  for &lane in &lanes {
                    let req = Request::post("http://h/")
                      .unwrap()
                      .with_idempotent(is_idempotent)
                      .with_retry(retries)
                      .with_lane(lane);
                    let opts = req.options();
                    for came_back in [false, true] {
                      for attempt in [0u32, 1, 2] {
                        for time_left in [false, true] {
                          let expected = expected_retry(Case {
                            kind,
                            class,
                            code,
                            version,
                            reused,
                            lost,
                            is_idempotent,
                            retries,
                            lane,
                            came_back,
                            attempt,
                            time_left,
                          });
                          let got = again(Attempt {
                            error: &err,
                            version,
                            versions: &[Version::H3, Version::H2, Version::Http11],
                            reused,
                            lost,
                            options: opts,
                            came_back,
                            attempt,
                            time_left,
                          });
                          assert_eq!(
                            got, expected,
                            "mismatch for kind={kind:?} class={class:?} code={code:?} \
                             version={version:?} reused={reused} lost={lost} idempotent={is_idempotent} \
                             retries={retries} lane={lane:?} came_back={came_back} \
                             attempt={attempt} time_left={time_left}"
                          );
                          checked += 1;
                          if got.is_some() {
                            positive += 1;
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert!(checked > 100_000);
  assert!(positive > 0);
}

#[test]
fn other_version_respects_configured_versions() {
  let req = Request::get("https://h/").unwrap();
  let opts = req.options();
  let err_unprocessed = Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed);
  let err_unknown = Error::new(ErrorKind::OtherVersion, RetryClass::Unknown);

  // `[H2]` alone has no lower version in the list, so `OtherVersion` is never retried.
  assert_eq!(
    again(Attempt {
      error: &err_unprocessed,
      version: Version::H2,
      versions: &[Version::H2],
      reused: true,
      lost: false,
      options: opts,
      came_back: true,
      attempt: 0,
      time_left: true,
    }),
    None
  );
  assert_eq!(
    again(Attempt {
      error: &err_unknown,
      version: Version::H2,
      versions: &[Version::H2],
      reused: true,
      lost: false,
      options: opts,
      came_back: true,
      attempt: 0,
      time_left: true,
    }),
    None
  );

  // Both `[H2, Http11]` and `[Http11, H2]` step down from `H2` to `Http11`.
  for list in [
    &[Version::H2, Version::Http11][..],
    &[Version::Http11, Version::H2][..],
  ] {
    assert_eq!(
      again(Attempt {
        error: &err_unprocessed,
        version: Version::H2,
        versions: list,
        reused: false,
        lost: false,
        options: opts,
        came_back: true,
        attempt: 0,
        time_left: true,
      }),
      Some(Want::new().with_at_most(Version::Http11))
    );
  }

  // `[H3, Http11]` skips absent `H2` and steps straight to `Http11`.
  assert_eq!(
    again(Attempt {
      error: &err_unprocessed,
      version: Version::H3,
      versions: &[Version::H3, Version::Http11],
      reused: false,
      lost: false,
      options: opts,
      came_back: true,
      attempt: 0,
      time_left: true,
    }),
    Some(Want::new().with_at_most(Version::Http11))
  );
}

#[test]
fn options_are_checked() {
  // Default options are valid, and redirects default to 0.
  assert_eq!(ClientOptions::new().redirects(), 0);
  assert_eq!(ClientOptions::new().with_redirects(5).redirects(), 5);
  assert!(ClientOptions::new().validate_and_split().is_ok());

  // Every zero timeout is refused by its option name.
  let zero = Some(Duration::ZERO);
  let timeout_cases: [(&str, Timeouts); 14] = [
    ("resolve", Timeouts::client().with_resolve(zero)),
    ("connect", Timeouts::client().with_connect(zero)),
    ("proxy", Timeouts::client().with_proxy(zero)),
    ("tls", Timeouts::client().with_tls(zero)),
    ("pool_wait", Timeouts::client().with_pool_wait(zero)),
    ("request_head", Timeouts::client().with_request_head(zero)),
    ("continue_wait", Timeouts::client().with_continue_wait(zero)),
    ("response_head", Timeouts::client().with_response_head(zero)),
    ("body", Timeouts::client().with_body(zero)),
    ("write", Timeouts::client().with_write(zero)),
    ("idle", Timeouts::client().with_idle(zero)),
    ("linger", Timeouts::client().with_linger(zero)),
    ("drain", Timeouts::client().with_drain(zero)),
    ("total", Timeouts::client().with_total(zero)),
  ];
  for (name, timeouts) in timeout_cases {
    let err = ClientOptions::new()
      .with_timeouts(timeouts)
      .validate_and_split()
      .err()
      .unwrap_or_else(|| panic!("expected error for zero timeout `{name}`"));
    assert_eq!(err.option(), name);
  }

  // `with_total_timeout(Duration::ZERO)` also triggers `total`.
  let err = ClientOptions::new()
    .with_total_timeout(Duration::ZERO)
    .validate_and_split()
    .err()
    .unwrap();
  assert_eq!(err.option(), "total");

  // Pool limits.
  let err = ClientOptions::new()
    .with_pool(PoolLimits::default().with_max_connections_per_origin(0))
    .validate_and_split()
    .err()
    .unwrap();
  assert_eq!(err.option(), "max_connections_per_origin");

  let err = ClientOptions::new()
    .with_pool(PoolLimits::default().with_max_connections(0))
    .validate_and_split()
    .err()
    .unwrap();
  assert_eq!(err.option(), "max_connections");

  for reserve in [4usize, 5] {
    let err = ClientOptions::new()
      .with_pool(
        PoolLimits::default()
          .with_max_connections_per_origin(4)
          .with_urgent_reserve(reserve),
      )
      .validate_and_split()
      .err()
      .unwrap();
    assert_eq!(err.option(), "urgent_reserve");
  }
  assert!(
    ClientOptions::new()
      .with_pool(
        PoolLimits::default()
          .with_max_connections_per_origin(4)
          .with_urgent_reserve(3),
      )
      .validate_and_split()
      .is_ok()
  );

  // `max_expansion` of 0 is refused; `None` and `Some(1)` are accepted.
  let err = ClientOptions::new()
    .with_limits(Limits::client().with_max_expansion(Some(0)))
    .validate_and_split()
    .err()
    .unwrap();
  assert_eq!(err.option(), "max_expansion");
  assert!(
    ClientOptions::new()
      .with_limits(Limits::client().with_max_expansion(None))
      .validate_and_split()
      .is_ok()
  );
  assert!(
    ClientOptions::new()
      .with_limits(Limits::client().with_max_expansion(Some(1)))
      .validate_and_split()
      .is_ok()
  );

  // Reserved default fields are refused regardless of case.
  for name in [
    "content-length",
    "Content-Length",
    "transfer-encoding",
    "Transfer-Encoding",
    "expect",
    "Expect",
    "upgrade",
    "Upgrade",
  ] {
    let mut fields = Fields::new();
    fields.append(name, "1").unwrap();
    let err = ClientOptions::new()
      .with_default_fields(fields)
      .validate_and_split()
      .err()
      .unwrap_or_else(|| panic!("expected refusal for default field `{name}`"));
    assert_eq!(err.option(), "default_fields");
  }

  // `with_user_agent` rejects invalid field values.
  assert!(ClientOptions::new().with_user_agent(" leading").is_err());
  assert!(ClientOptions::new().with_user_agent("trailing ").is_err());
  assert!(ClientOptions::new().with_user_agent("bad\r\nline").is_err());
  assert!(ClientOptions::new().with_user_agent("agent/1.0").is_ok());

  // Dial options timeouts are replaced by `ClientOptions::timeouts`, while dial-specific
  // options (`attempt_delay`, `keepalive`) are still validated by `ClientHandle::new`.
  #[cfg(feature = "tokio")]
  {
    use crate::{DialOptions, Keepalive, TcpOptions};

    let dial_with_zero_connect =
      DialOptions::new().with_timeouts(Timeouts::client().with_connect(Some(Duration::ZERO)));
    assert!(
      crate::tokio::ClientHandle::new(ClientOptions::new().with_dial(dial_with_zero_connect))
        .is_ok(),
      "dial timeouts must be replaced by ClientOptions::timeouts"
    );

    let err = crate::tokio::ClientHandle::new(
      ClientOptions::new()
        .with_dial(DialOptions::new().with_attempt_delay(Duration::from_millis(1))),
    )
    .err()
    .unwrap();
    assert_eq!(err.option(), "attempt_delay");

    let err = crate::tokio::ClientHandle::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_tcp(TcpOptions::new().with_keepalive(Some(Keepalive::new(Duration::ZERO)))),
      ),
    )
    .err()
    .unwrap();
    assert_eq!(err.option(), "keepalive");
  }
}

#[test]
fn debug_withholds_secrets() {
  let mut defaults = Fields::new();
  defaults
    .append("x-api-key", "SECRET-KEY-VALUE-999")
    .unwrap();
  defaults.mark_sensitive("x-api-key").unwrap();

  let options = ClientOptions::new()
    .with_default_fields(defaults)
    .with_user_agent("SECRET-AGENT-STRING/1.0")
    .unwrap();

  let dbg = format!("{options:?} {options:#?}");
  assert!(!dbg.contains("SECRET-KEY-VALUE-999"));
  assert!(!dbg.contains("SECRET-AGENT-STRING"));

  #[cfg(feature = "tokio")]
  {
    let handle = crate::tokio::ClientHandle::new(options).unwrap();
    let handle_dbg = format!("{handle:?} {handle:#?}");
    assert!(!handle_dbg.contains("SECRET-KEY-VALUE-999"));
    assert!(!handle_dbg.contains("SECRET-AGENT-STRING"));
  }
}
