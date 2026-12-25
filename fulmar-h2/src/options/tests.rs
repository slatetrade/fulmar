use super::*;

#[test]
fn the_defaults_are_the_table() {
  let server = Options::server();
  assert!(server.check().is_ok());
  assert_eq!(*server.limits(), Limits::server());
  assert_eq!(*server.timeouts(), Timeouts::server());
  assert_eq!(server.max_concurrent_streams(), 128);
  assert_eq!(server.max_queued(), 0);
  assert_eq!(server.connection_window(), 2 * 1024 * 1024);
  assert_eq!(server.stream_window(), 65_535);
  assert_eq!(server.max_stream_window(), 1024 * 1024);
  assert_eq!(server.write_burst(), 64 * 1024);
  assert_eq!(server.handshake(), Some(Duration::from_secs(10)));
  assert_eq!(server.max_age(), None);
  let ka = server.keep_alive().expect("server has keep_alive");
  assert_eq!(ka.interval(), Duration::from_secs(60));
  assert_eq!(ka.timeout(), Duration::from_secs(20));
  assert!(!ka.while_idle());
  assert_eq!(server.scheduling(), Scheduling::Auto);
  assert!(!server.extended_connect());

  let client = Options::client();
  assert!(client.check().is_ok());
  assert_eq!(*client.limits(), Limits::client());
  assert_eq!(*client.timeouts(), Timeouts::client());
  assert_eq!(client.max_concurrent_streams(), 1_024);
  assert_eq!(client.max_queued(), 1_024);
  assert_eq!(client.connection_window(), 8 * 1024 * 1024);
  assert_eq!(client.stream_window(), 1024 * 1024);
  assert_eq!(client.max_stream_window(), 4 * 1024 * 1024);
  assert_eq!(client.write_burst(), 64 * 1024);
  assert_eq!(client.handshake(), Some(Duration::from_secs(10)));
  assert_eq!(client.max_age(), None);
  assert_eq!(client.keep_alive(), None);
  assert_eq!(client.scheduling(), Scheduling::Share);
  assert!(!client.extended_connect());

  // Verify every `with_*` setter and `KeepAlive` builder updates its own field.
  let custom_limits = Limits::client().with_max_head_bytes(32 * 1024);
  let custom_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(45)));
  let custom_ka = KeepAlive::new(Duration::from_secs(30))
    .with_timeout(Duration::from_secs(5))
    .with_while_idle(true);
  assert_eq!(custom_ka.interval(), Duration::from_secs(30));
  assert_eq!(custom_ka.timeout(), Duration::from_secs(5));
  assert!(custom_ka.while_idle());

  let edited = Options::client()
    .with_limits(custom_limits)
    .with_timeouts(custom_timeouts)
    .with_max_concurrent_streams(256)
    .with_max_queued(512)
    .with_connection_window(4 * 1024 * 1024)
    .with_stream_window(128 * 1024)
    .with_max_stream_window(2 * 1024 * 1024)
    .with_write_burst(32 * 1024)
    .with_handshake(Some(Duration::from_secs(3)))
    .with_max_age(Some(Duration::from_secs(300)))
    .with_keep_alive(Some(custom_ka))
    .with_scheduling(Scheduling::Rfc9218)
    .with_extended_connect(true);
  assert!(edited.check().is_ok());
  assert_eq!(*edited.limits(), custom_limits);
  assert_eq!(*edited.timeouts(), custom_timeouts);
  assert_eq!(edited.max_concurrent_streams(), 256);
  assert_eq!(edited.max_queued(), 512);
  assert_eq!(edited.connection_window(), 4 * 1024 * 1024);
  assert_eq!(edited.stream_window(), 128 * 1024);
  assert_eq!(edited.max_stream_window(), 2 * 1024 * 1024);
  assert_eq!(edited.write_burst(), 32 * 1024);
  assert_eq!(edited.handshake(), Some(Duration::from_secs(3)));
  assert_eq!(edited.max_age(), Some(Duration::from_secs(300)));
  assert_eq!(edited.keep_alive(), Some(custom_ka));
  assert_eq!(edited.scheduling(), Scheduling::Rfc9218);
  assert!(edited.extended_connect());
}

#[test]
fn each_contradiction_is_named() {
  // max_concurrent_streams
  assert!(
    Options::server()
      .with_max_concurrent_streams(1)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::server()
      .with_max_concurrent_streams(0)
      .check()
      .unwrap_err()
      .option(),
    "max_concurrent_streams"
  );
  assert_eq!(
    Options::client()
      .with_max_concurrent_streams(0)
      .check()
      .unwrap_err()
      .option(),
    "max_concurrent_streams"
  );

  // max_queued: 0 is allowed on server, refused on client
  assert!(Options::server().with_max_queued(0).check().is_ok());
  assert!(Options::client().with_max_queued(1).check().is_ok());
  assert_eq!(
    Options::client()
      .with_max_queued(0)
      .check()
      .unwrap_err()
      .option(),
    "max_queued"
  );

  // connection_window edges: [65_535, 2^31 - 1]
  let low_conn = Options::server()
    .with_connection_window(65_535)
    .with_max_stream_window(32_767)
    .with_stream_window(16_384);
  assert!(low_conn.check().is_ok());
  assert_eq!(
    low_conn
      .clone()
      .with_connection_window(65_534)
      .check()
      .unwrap_err()
      .option(),
    "connection_window"
  );
  assert!(
    Options::client()
      .with_connection_window(0x7fff_ffff)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::client()
      .with_connection_window(0x8000_0000)
      .check()
      .unwrap_err()
      .option(),
    "connection_window"
  );

  // stream_window edges: [16 KiB, max_stream_window]
  assert!(
    Options::server()
      .with_stream_window(16 * 1024)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::server()
      .with_stream_window(16 * 1024 - 1)
      .check()
      .unwrap_err()
      .option(),
    "stream_window"
  );
  assert!(
    Options::server()
      .with_stream_window(1024 * 1024)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::server()
      .with_stream_window(1024 * 1024 + 1)
      .check()
      .unwrap_err()
      .option(),
    "stream_window"
  );

  // max_stream_window edge: <= connection_window / 2
  assert!(low_conn.check().is_ok());
  assert_eq!(
    low_conn
      .with_max_stream_window(32_768)
      .check()
      .unwrap_err()
      .option(),
    "max_stream_window"
  );
  assert!(
    Options::server()
      .with_max_stream_window(1024 * 1024)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::server()
      .with_max_stream_window(1024 * 1024 + 1)
      .check()
      .unwrap_err()
      .option(),
    "max_stream_window"
  );

  // write_burst edges: [16 KiB, 1 MiB]
  assert!(
    Options::client()
      .with_write_burst(16 * 1024)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::client()
      .with_write_burst(16 * 1024 - 1)
      .check()
      .unwrap_err()
      .option(),
    "write_burst"
  );
  assert!(
    Options::client()
      .with_write_burst(1024 * 1024)
      .check()
      .is_ok()
  );
  assert_eq!(
    Options::client()
      .with_write_burst(1024 * 1024 + 1)
      .check()
      .unwrap_err()
      .option(),
    "write_burst"
  );

  // keep_alive: zero interval or zero timeout refused
  let min_ka = KeepAlive::new(Duration::from_nanos(1)).with_timeout(Duration::from_nanos(1));
  assert!(
    Options::client()
      .with_keep_alive(Some(min_ka))
      .check()
      .is_ok()
  );
  assert!(Options::server().with_keep_alive(None).check().is_ok());
  assert_eq!(
    Options::client()
      .with_keep_alive(Some(KeepAlive::new(Duration::ZERO)))
      .check()
      .unwrap_err()
      .option(),
    "keep_alive"
  );
  assert_eq!(
    Options::client()
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_secs(10)).with_timeout(Duration::ZERO),
      ))
      .check()
      .unwrap_err()
      .option(),
    "keep_alive"
  );

  // limits: max_head_bytes + 32 * max_fields <= u32::MAX
  let at_u32_max = Limits::client()
    .with_max_head_bytes(u32::MAX as usize)
    .with_max_fields(0);
  assert!(Options::client().with_limits(at_u32_max).check().is_ok());
  let at_u32_max_with_field = Limits::client()
    .with_max_head_bytes((u32::MAX - 32) as usize)
    .with_max_fields(1);
  assert!(
    Options::client()
      .with_limits(at_u32_max_with_field)
      .check()
      .is_ok()
  );
  let over_by_one = Limits::client()
    .with_max_head_bytes((u32::MAX - 31) as usize)
    .with_max_fields(1);
  assert_eq!(
    Options::client()
      .with_limits(over_by_one)
      .check()
      .unwrap_err()
      .option(),
    "limits"
  );
  let mul_overflow = Limits::client()
    .with_max_head_bytes(0)
    .with_max_fields(usize::MAX);
  assert_eq!(
    Options::client()
      .with_limits(mul_overflow)
      .check()
      .unwrap_err()
      .option(),
    "limits"
  );

  // Table-order precedence: the first failing option is named.
  let many_bad = Options::client()
    .with_max_queued(0)
    .with_connection_window(1)
    .with_write_burst(1);
  assert_eq!(many_bad.check().unwrap_err().option(), "max_queued");
  let many_bad_first = many_bad.with_max_concurrent_streams(0);
  assert_eq!(
    many_bad_first.check().unwrap_err().option(),
    "max_concurrent_streams"
  );
}
