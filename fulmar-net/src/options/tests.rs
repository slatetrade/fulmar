use super::*;

#[test]
fn options_are_checked() {
  // Defaults are valid.
  assert!(DialOptions::new().validate().is_ok());
  assert!(AcceptorOptions::new().tcp().validate().is_ok());

  // `attempt_delay` below 10 ms is refused; 10 ms is accepted.
  for bad in [Duration::ZERO, Duration::from_millis(9)] {
    let err = DialOptions::new()
      .with_attempt_delay(bad)
      .validate()
      .unwrap_err();
    assert_eq!(err.option(), "attempt_delay");
  }
  assert!(
    DialOptions::new()
      .with_attempt_delay(Duration::from_millis(10))
      .validate()
      .is_ok()
  );

  // `resolve` or `connect` timeout of zero is refused; `None` and non-zero are accepted.
  let err = DialOptions::new()
    .with_timeouts(Timeouts::client().with_resolve(Some(Duration::ZERO)))
    .validate()
    .unwrap_err();
  assert_eq!(err.option(), "resolve");

  let err = DialOptions::new()
    .with_timeouts(Timeouts::client().with_connect(Some(Duration::ZERO)))
    .validate()
    .unwrap_err();
  assert_eq!(err.option(), "connect");

  let err = DialOptions::new()
    .with_timeouts(Timeouts::client().with_proxy(Some(Duration::ZERO)))
    .validate()
    .unwrap_err();
  assert_eq!(err.option(), "proxy");

  assert!(
    DialOptions::new()
      .with_timeouts(Timeouts::client().with_resolve(None).with_connect(None))
      .validate()
      .is_ok()
  );

  // `keepalive` with zero idle, zero interval, or zero count is refused.
  let zero_idle = TcpOptions::new().with_keepalive(Some(Keepalive::new(Duration::ZERO)));
  assert_eq!(
    DialOptions::new()
      .with_tcp(zero_idle)
      .validate()
      .unwrap_err()
      .option(),
    "keepalive"
  );
  assert_eq!(zero_idle.validate().unwrap_err().option(), "keepalive");

  let zero_interval = TcpOptions::new().with_keepalive(Some(
    Keepalive::new(Duration::from_secs(30)).with_interval(Duration::ZERO),
  ));
  assert_eq!(
    DialOptions::new()
      .with_tcp(zero_interval)
      .validate()
      .unwrap_err()
      .option(),
    "keepalive"
  );
  assert_eq!(zero_interval.validate().unwrap_err().option(), "keepalive");

  let zero_count =
    TcpOptions::new().with_keepalive(Some(Keepalive::new(Duration::from_secs(30)).with_count(0)));
  assert_eq!(
    DialOptions::new()
      .with_tcp(zero_count)
      .validate()
      .unwrap_err()
      .option(),
    "keepalive"
  );
  assert_eq!(zero_count.validate().unwrap_err().option(), "keepalive");

  let valid_ka = TcpOptions::new().with_keepalive(Some(
    Keepalive::new(Duration::from_secs(30))
      .with_interval(Duration::from_secs(5))
      .with_count(3),
  ));
  assert!(DialOptions::new().with_tcp(valid_ka).validate().is_ok());

  #[cfg(feature = "tokio")]
  {
    use crate::{Acceptor, Dialer};

    assert_eq!(
      Dialer::<agnostic_net::tokio::Net>::new(
        DialOptions::new().with_attempt_delay(Duration::from_millis(5))
      )
      .unwrap_err()
      .option(),
      "attempt_delay"
    );
    assert_eq!(
      Dialer::<agnostic_net::tokio::Net>::new(
        DialOptions::new().with_timeouts(Timeouts::client().with_resolve(Some(Duration::ZERO)))
      )
      .unwrap_err()
      .option(),
      "resolve"
    );
    assert_eq!(
      Dialer::<agnostic_net::tokio::Net>::new(
        DialOptions::new().with_timeouts(Timeouts::client().with_connect(Some(Duration::ZERO)))
      )
      .unwrap_err()
      .option(),
      "connect"
    );
    assert_eq!(
      Dialer::<agnostic_net::tokio::Net>::new(DialOptions::new().with_tcp(zero_count))
        .unwrap_err()
        .option(),
      "keepalive"
    );
    assert_eq!(
      Acceptor::<agnostic_net::tokio::Net>::new(AcceptorOptions::new().with_tcp(zero_idle))
        .unwrap_err()
        .option(),
      "keepalive"
    );
  }
}

#[test]
fn tcp_override_reports_only_explicit_settings() {
  assert!(DialOptions::new().tcp_override().is_none());
  assert!(DialOptions::new().tcp().nodelay());
  assert_eq!(
    DialOptions::new()
      .with_tcp(TcpOptions::new())
      .tcp_override(),
    Some(&TcpOptions::new())
  );
  let custom = TcpOptions::new()
    .with_nodelay(false)
    .with_notsent_lowat(Some(65_536));
  assert_eq!(
    DialOptions::new().with_tcp(custom).tcp_override(),
    Some(&custom)
  );
  assert_eq!(DialOptions::new().with_tcp(custom).tcp(), &custom);

  assert!(AcceptorOptions::new().tcp_override().is_none());
  assert!(AcceptorOptions::new().tcp().nodelay());
  assert_eq!(
    AcceptorOptions::new()
      .with_tcp(TcpOptions::new())
      .tcp_override(),
    Some(&TcpOptions::new())
  );
  assert_eq!(
    AcceptorOptions::new().with_tcp(custom).tcp_override(),
    Some(&custom)
  );
  assert_eq!(AcceptorOptions::new().with_tcp(custom).tcp(), &custom);
}
