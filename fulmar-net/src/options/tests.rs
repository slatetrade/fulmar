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

#[test]
fn tcp_user_timeout_zero_tls_timeouts_and_debug_redaction() {
  // `TcpOptions` defaults and accessors for Linux/Android socket options.
  let default_tcp = TcpOptions::new();
  assert_eq!(default_tcp.user_timeout(), None);
  assert_eq!(default_tcp.notsent_lowat(), None);

  let tuned = default_tcp
    .with_user_timeout(Some(Duration::from_secs(15)))
    .with_notsent_lowat(Some(32_768));
  assert_eq!(tuned.user_timeout(), Some(Duration::from_secs(15)));
  assert_eq!(tuned.notsent_lowat(), Some(32_768));
  assert!(tuned.validate().is_ok());
  assert!(DialOptions::new().with_tcp(tuned).validate().is_ok());

  // `DialOptions::Debug` withholds proxy credentials and hostnames.
  let dial_opts = DialOptions::new()
    .with_proxy(
      crate::ProxyOptions::new("http://u-secret:p-secret@corp-proxy.internal:8080")
        .unwrap()
        .with_authorization("Bearer dial-auth-secret")
        .unwrap(),
    )
    .with_tcp(tuned);
  for rendered in [format!("{dial_opts:?}"), format!("{dial_opts:#?}")] {
    for secret in ["u-secret", "p-secret", "dial-auth-secret", "corp-proxy"] {
      assert!(
        !rendered.contains(secret),
        "DialOptions::Debug leaked {secret:?}: {rendered}"
      );
    }
  }

  // Zero TLS handshake timeouts are rejected across DialOptions, Dialer, blocking::Dialer, and Acceptor.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  {
    let zero_dial_tls =
      DialOptions::new().with_timeouts(Timeouts::client().with_tls(Some(Duration::ZERO)));
    assert_eq!(zero_dial_tls.validate().unwrap_err().option(), "tls");

    #[cfg(feature = "tokio")]
    {
      use crate::{Acceptor, Dialer};

      assert_eq!(
        Dialer::<agnostic_net::tokio::Net>::new(zero_dial_tls.clone())
          .unwrap_err()
          .option(),
        "tls"
      );
      let zero_accept_tls = AcceptorOptions::new().with_tls_timeout(Some(Duration::ZERO));
      assert_eq!(
        Acceptor::<agnostic_net::tokio::Net>::new(zero_accept_tls)
          .unwrap_err()
          .option(),
        "tls_timeout"
      );
      assert!(
        Acceptor::<agnostic_net::tokio::Net>::new(AcceptorOptions::new().with_tls_timeout(None))
          .is_ok()
      );
    }

    #[cfg(feature = "blocking")]
    {
      assert_eq!(
        crate::blocking::Dialer::new(zero_dial_tls)
          .unwrap_err()
          .option(),
        "tls"
      );
    }
  }
}
