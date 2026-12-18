use uri_proto::{DefaultPort, Scheme};

use super::*;
use crate::{EndpointError, EndpointErrorKind, UriErrorKind};

#[test]
fn accepts_ws_and_wss_case_insensitively() {
  for (url, scheme, tls, port, host, host_hdr, target) in [
    (
      "ws://example.com/chat?x=1",
      Scheme::Ws,
      false,
      80,
      "example.com",
      "example.com",
      "/chat?x=1",
    ),
    (
      "WS://example.com/chat",
      Scheme::Ws,
      false,
      80,
      "example.com",
      "example.com",
      "/chat",
    ),
    (
      "Wss://example.com/",
      Scheme::Wss,
      true,
      443,
      "example.com",
      "example.com",
      "/",
    ),
    (
      "wSs://[::1]:8443?q=1",
      Scheme::Wss,
      true,
      8443,
      "::1",
      "[::1]:8443",
      "/?q=1",
    ),
  ] {
    let ep = websocket_endpoint(url).expect(url);
    assert_eq!(ep.scheme(), scheme, "{url}");
    assert_eq!(ep.is_tls(), tls, "{url}");
    assert_eq!(ep.port(), port, "{url}");
    assert_eq!(ep.host_for_dial(), host, "{url}");
    assert_eq!(ep.host_header(DefaultPort::Keep), host_hdr, "{url}");
    assert_eq!(ep.request_target().to_cow(), target, "{url}");
  }
}

#[test]
fn rejects_non_websocket_and_schemeless_inputs_as_unsupported_scheme() {
  for url in [
    "http://h/",
    "https://h/",
    "ftp://h/",
    "example.com/x",
    "127.0.0.1:8080/chat",
    "localhost:8080/chat",
    "example.com:443",
  ] {
    assert!(
      matches!(
        websocket_endpoint(url),
        Err(ConnectError::UnsupportedScheme)
      ),
      "{url}"
    );
  }
}

#[test]
fn rejects_empty_host_with_typed_endpoint_error() {
  let err: EndpointError = match websocket_endpoint("ws://") {
    Err(ConnectError::InvalidUrl(err)) => err,
    other => panic!("expected InvalidUrl, got {other:?}"),
  };
  assert_eq!(err.kind(), EndpointErrorKind::EmptyHost);
  // Confirm crate-root re-export of `UriErrorKind` (gate F6).
  assert_ne!(err.kind(), EndpointErrorKind::Syntax(UriErrorKind::Scheme));
}

#[test]
fn invalid_url_error_withholds_host_and_query_markers() {
  let input = "wss://SECRETHOST.example/p?token=SECRET_MARKER#";
  let err = websocket_endpoint(input).unwrap_err();
  assert!(matches!(err, ConnectError::InvalidUrl(_)), "{err:?}");
  crate::debug_probe::assert_withholds_all(
    &err,
    input.as_bytes(),
    &["SECRETHOST", "SECRET_MARKER"],
  );
  let display = err.to_string();
  for marker in ["SECRETHOST", "SECRET_MARKER"] {
    assert!(
      !display.contains(marker),
      "{marker} leaked in Display: {display}"
    );
  }
}
