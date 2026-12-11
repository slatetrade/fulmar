use super::*;
use crate::debug_probe::{assert_withholds_all, shows};

/// What no `Debug` of the options may print: an offer, a credential, a cookie
/// and the name of a header.
const MARKERS: [&str; 4] = [
  "OFFER-MARKER",
  "AUTH-MARKER",
  "COOKIE-MARKER",
  "NAME-MARKER",
];

/// The bytes the markers come from: the lines these options build into a
/// handshake.
const INPUT: &[u8] = b"Sec-WebSocket-Protocol: OFFER-MARKER\r\n\
  Authorization: Bearer AUTH-MARKER\r\n\
  X-NAME-MARKER: s=COOKIE-MARKER\r\n";

/// What the `deflate` and TLS features add to the end of a client's `Debug`.
fn client_tail(deflate: bool, tls: bool) -> String {
  #[allow(unused_mut)]
  let mut tail = String::new();
  #[cfg(feature = "deflate")]
  tail.push_str(&format!(", deflate_offered: {deflate}"));
  #[cfg(not(feature = "deflate"))]
  let _ = deflate;
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  tail.push_str(&format!(", tls: {tls}"));
  #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  let _ = tls;
  tail
}

/// What the `deflate` feature adds to the end of a server's `Debug`.
fn accept_tail(deflate: bool) -> String {
  #[cfg(feature = "deflate")]
  return format!(", deflate_configured: {deflate}");
  #[cfg(not(feature = "deflate"))]
  {
    let _ = deflate;
    String::new()
  }
}

// The client options print how many offers and extra headers are set, the
// timers and the cap, and whether a deflate offer and a TLS connector are set.
// They print no offer, no header name and no header value: the extras are the
// caller's `Authorization` and `Cookie`.
#[test]
fn client_options_debug_prints_counts_and_flags_and_no_name_or_header() {
  let options = ClientOptions::new()
    .with_subprotocols(["OFFER-MARKER", "OTHER"])
    .with_extra_header("Authorization", "Bearer AUTH-MARKER")
    .with_extra_header("X-NAME-MARKER", "s=COOKIE-MARKER")
    .with_keepalive(Some(core::time::Duration::from_secs(30)))
    .with_close_timeout(core::time::Duration::from_secs(5))
    .with_max_message_size(4096);
  assert_withholds_all(&options, INPUT, &MARKERS);
  assert!(
    shows(&options.subprotocols, "OFFER-MARKER") && shows(&options.extra_headers, "COOKIE-MARKER"),
    "the control: the options hold them"
  );
  assert_eq!(
    format!("{options:?}"),
    format!(
      "ClientOptions {{ subprotocol_count: 2, extra_header_count: 2, keepalive: Some(30s), \
       close_timeout: Some(5s), max_message_size: Some(4096){}, .. }}",
      client_tail(false, false)
    )
  );
  assert_eq!(
    format!("{:?}", ClientOptions::new()),
    format!(
      "ClientOptions {{ subprotocol_count: 0, extra_header_count: 0, keepalive: None, \
       close_timeout: None, max_message_size: None{}, .. }}",
      client_tail(false, false)
    )
  );
}

// The server options print the same way, and no supported name and no response
// header: the extras can carry a `Set-Cookie`.
#[test]
fn accept_options_debug_prints_counts_and_flags_and_no_name_or_header() {
  let options = AcceptOptions::new()
    .with_supported_subprotocols(["OFFER-MARKER"])
    .with_extra_header("Set-Cookie", "s=COOKIE-MARKER")
    .with_extra_header("X-NAME-MARKER", "Bearer AUTH-MARKER")
    .with_keepalive(Some(core::time::Duration::from_secs(30)))
    .with_close_timeout(core::time::Duration::from_secs(5))
    .with_max_message_size(4096);
  assert_withholds_all(&options, INPUT, &MARKERS);
  assert!(
    shows(&options.supported_subprotocols, "OFFER-MARKER")
      && shows(&options.extra_headers, "COOKIE-MARKER"),
    "the control: the options hold them"
  );
  assert_eq!(
    format!("{options:?}"),
    format!(
      "AcceptOptions {{ supported_subprotocol_count: 1, extra_header_count: 2, \
       keepalive: Some(30s), close_timeout: Some(5s), max_message_size: Some(4096){}, .. }}",
      accept_tail(false)
    )
  );
}

#[cfg(feature = "deflate")]
#[test]
fn the_deflate_flags_read_as_flags() {
  let client = ClientOptions::new().with_deflate(websocket_proto::negotiation::DeflateOffer::new());
  assert!(
    format!("{client:?}").contains("deflate_offered: true"),
    "{client:?}"
  );
  let server =
    AcceptOptions::new().with_deflate(websocket_proto::negotiation::ServerDeflateConfig::new());
  assert!(
    format!("{server:?}").contains("deflate_configured: true"),
    "{server:?}"
  );
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[test]
fn a_tls_connector_reads_as_a_flag() {
  let connector = crate::tls::default_tls_connector().expect("the default configuration builds");
  let options = ClientOptions::new().with_tls_connector(connector);
  assert!(format!("{options:?}").contains("tls: true"), "{options:?}");
}

// `TCP_NODELAY` is on unless the caller turns it off, through `new` and
// `Default` alike, and `with_nodelay` keeps whichever choice came last.
#[test]
fn nodelay_is_on_by_default_and_with_nodelay_keeps_the_choice() {
  assert!(ClientOptions::new().nodelay());
  assert!(ClientOptions::default().nodelay());
  assert!(!ClientOptions::new().with_nodelay(false).nodelay());
  assert!(
    ClientOptions::new()
      .with_nodelay(false)
      .with_nodelay(true)
      .nodelay()
  );
}
