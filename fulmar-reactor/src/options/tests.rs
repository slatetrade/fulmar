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

/// What the `deflate` feature adds to the end of a client's `Debug`.
fn client_tail(deflate: bool) -> String {
  #[cfg(feature = "deflate")]
  return format!(", deflate_offered: {deflate}");
  #[cfg(not(feature = "deflate"))]
  {
    let _ = deflate;
    String::new()
  }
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

// The client options print how many offers and extra headers are set, the cap,
// the redacted dial options, and whether a deflate offer is set. They print no
// offer, no header name and no header value: the extras are the caller's
// `Authorization` and `Cookie`.
#[test]
fn client_options_debug_prints_counts_and_flags_and_no_name_or_header() {
  let options = ClientOptions::new()
    .with_subprotocols(["OFFER-MARKER", "OTHER"])
    .with_extra_header("Authorization", "Bearer AUTH-MARKER")
    .with_extra_header("X-NAME-MARKER", "s=COOKIE-MARKER")
    .with_max_message_size(4096);
  assert_withholds_all(&options, INPUT, &MARKERS);
  assert!(
    shows(&options.subprotocols, "OFFER-MARKER") && shows(&options.extra_headers, "COOKIE-MARKER"),
    "the control: the options hold them"
  );
  let dial_dbg = format!("{:?}", DialOptions::new());
  assert_eq!(
    format!("{options:?}"),
    format!(
      "ClientOptions {{ subprotocol_count: 2, extra_header_count: 2, \
       max_message_size: Some(4096), dial: {dial_dbg}{}, .. }}",
      client_tail(false)
    )
  );
  assert_eq!(
    format!("{:?}", ClientOptions::new()),
    format!(
      "ClientOptions {{ subprotocol_count: 0, extra_header_count: 0, \
       max_message_size: None, dial: {dial_dbg}{}, .. }}",
      client_tail(false)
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
       max_message_size: Some(4096){}, .. }}",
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
  let tls = fulmar_net::TlsClient::default_roots().expect("the default configuration builds");
  let options = ClientOptions::new().with_dial(DialOptions::new().with_tls(tls));
  assert!(options.dial.tls().is_some());
  assert!(
    format!("{options:?}").contains("has_tls: true"),
    "{options:?}"
  );
}

// `TCP_NODELAY` is on unless the caller turns it off through `with_dial`,
// through `new` and `Default` alike, and `with_dial` keeps whichever choice
// came last.
#[test]
fn nodelay_is_on_by_default_and_with_nodelay_keeps_the_choice() {
  use fulmar_net::TcpOptions;

  assert!(ClientOptions::new().dial.tcp().nodelay());
  assert!(ClientOptions::default().dial.tcp().nodelay());
  assert!(
    !ClientOptions::new()
      .with_dial(DialOptions::new().with_tcp(TcpOptions::new().with_nodelay(false)))
      .dial
      .tcp()
      .nodelay()
  );
  assert!(
    ClientOptions::new()
      .with_dial(DialOptions::new().with_tcp(TcpOptions::new().with_nodelay(false)))
      .with_dial(DialOptions::new().with_tcp(TcpOptions::new().with_nodelay(true)))
      .dial
      .tcp()
      .nodelay()
  );
}

#[test]
fn the_getters() {
  let empty_client = ClientOptions::new();
  assert!(empty_client.subprotocols().next().is_none());
  assert!(empty_client.extra_headers().next().is_none());
  #[cfg(feature = "deflate")]
  assert_eq!(empty_client.deflate(), None);

  let client = ClientOptions::new()
    .with_subprotocols(["first", "second", "third"])
    .with_extra_header("X-One", "1")
    .with_extra_header("X-Two", "2")
    .with_extra_header("X-One", "3");
  let subs: Vec<&str> = client.subprotocols().collect();
  assert_eq!(subs, vec!["first", "second", "third"]);
  let headers: Vec<(&str, &str)> = client.extra_headers().collect();
  assert_eq!(
    headers,
    vec![("X-One", "1"), ("X-Two", "2"), ("X-One", "3")]
  );

  #[cfg(feature = "deflate")]
  {
    let offer = websocket_proto::negotiation::DeflateOffer::new()
      .with_server_no_context_takeover(true)
      .with_client_max_window_bits(Some(12));
    let client = client.with_deflate(offer);
    assert_eq!(client.deflate(), Some(offer));
  }

  let empty_accept = AcceptOptions::new();
  assert!(empty_accept.extra_headers().next().is_none());

  let accept = AcceptOptions::new()
    .with_extra_header("X-Server", "fulmar")
    .with_extra_header("Set-Cookie", "a=1")
    .with_extra_header("Set-Cookie", "b=2");
  let accept_headers: Vec<(&str, &str)> = accept.extra_headers().collect();
  assert_eq!(
    accept_headers,
    vec![
      ("X-Server", "fulmar"),
      ("Set-Cookie", "a=1"),
      ("Set-Cookie", "b=2"),
    ]
  );
}
