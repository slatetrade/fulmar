use uri_proto::{DefaultPort, Scheme};
use websocket_proto::{h1_proto::MAX_HEAD_BYTES, handshake::h1::ClientHandshakeError};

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
    "http://",
    "https://",
    "HTTP://a b/",
    "wsx://h/",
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
fn rejects_ws_syntax_and_profile_errors_with_typed_endpoint_error() {
  let err: EndpointError = match websocket_endpoint("ws://") {
    Err(ConnectError::InvalidUrl(err)) => err,
    other => panic!("expected InvalidUrl, got {other:?}"),
  };
  assert_eq!(err.kind(), EndpointErrorKind::EmptyHost);
  // Confirm crate-root re-export of `UriErrorKind` (gate F6).
  assert_ne!(err.kind(), EndpointErrorKind::Syntax(UriErrorKind::Scheme));

  let missing: EndpointError = match websocket_endpoint("ws:") {
    Err(ConnectError::InvalidUrl(err)) => err,
    other => panic!("expected InvalidUrl, got {other:?}"),
  };
  assert_eq!(missing.kind(), EndpointErrorKind::MissingAuthority);
  assert_eq!(missing.at(), 3);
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

#[tokio::test]
async fn oversized_bare_query_rejects_before_dialing() {
  let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let port = listener.local_addr().unwrap().port();
  drop(listener);

  let url = format!("ws://127.0.0.1:{port}?{}", "a".repeat(MAX_HEAD_BYTES));
  let rendered_len = websocket_endpoint(&url)
    .unwrap()
    .request_target()
    .rendered_len();
  assert_eq!(rendered_len, MAX_HEAD_BYTES + 2);

  let result = crate::connect::<agnostic_net::tokio::Net>(&url, crate::ClientOptions::new()).await;
  match result {
    Err(ConnectError::Handshake(ClientHandshakeError::BufferTooSmall(detail))) => {
      assert_eq!(detail.needed(), rendered_len);
      assert_eq!(detail.have(), 16_384);
    }
    Err(other) => panic!("expected BufferTooSmall before dialing, got {other:?}"),
    Ok(_) => panic!("oversized bare-query target unexpectedly connected"),
  }
}

#[tokio::test]
async fn the_url_errors_are_the_same() {
  use std::{future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

  struct PanicResolver;

  impl crate::net::Resolve for PanicResolver {
    fn resolve(
      &self,
      host: &str,
      port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      panic!("resolver must not be called for invalid URL (got {host}:{port})");
    }
  }

  let options = || {
    crate::ClientOptions::new()
      .with_dial(crate::DialOptions::new().with_resolver(Arc::new(PanicResolver)))
  };

  for url in [
    "http://h/",
    "https://h/",
    "ftp://h/",
    "http://",
    "https://",
    "HTTP://a b/",
    "wsx://h/",
    "example.com/x",
    "127.0.0.1:8080/chat",
    "localhost:8080/chat",
    "example.com:443",
  ] {
    let err = crate::connect::<agnostic_net::tokio::Net>(url, options())
      .await
      .unwrap_err();
    assert!(
      matches!(err, ConnectError::UnsupportedScheme),
      "{url}: got {err:?}"
    );
  }

  #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  {
    let err = crate::connect::<agnostic_net::tokio::Net>("wss://example.com/", options())
      .await
      .unwrap_err();
    assert!(
      matches!(err, ConnectError::UnsupportedScheme),
      "wss:// without TLS feature: got {err:?}"
    );
  }

  let empty_host = crate::connect::<agnostic_net::tokio::Net>("ws://", options())
    .await
    .unwrap_err();
  match empty_host {
    ConnectError::InvalidUrl(err) => assert_eq!(err.kind(), EndpointErrorKind::EmptyHost),
    other => panic!("expected InvalidUrl(EmptyHost), got {other:?}"),
  }

  let missing_authority = crate::connect::<agnostic_net::tokio::Net>("ws:", options())
    .await
    .unwrap_err();
  match missing_authority {
    ConnectError::InvalidUrl(err) => {
      assert_eq!(err.kind(), EndpointErrorKind::MissingAuthority);
      assert_eq!(err.at(), 3);
    }
    other => panic!("expected InvalidUrl(MissingAuthority), got {other:?}"),
  }

  let secret_url = "wss://SECRETHOST.example/p?token=SECRET_MARKER#";
  let secret_err = crate::connect::<agnostic_net::tokio::Net>(secret_url, options())
    .await
    .unwrap_err();
  assert!(
    matches!(secret_err, ConnectError::InvalidUrl(_)),
    "{secret_err:?}"
  );
  crate::debug_probe::assert_withholds_all(
    &secret_err,
    secret_url.as_bytes(),
    &["SECRETHOST", "SECRET_MARKER"],
  );

  let oversized = format!("ws://example.com?{}", "a".repeat(MAX_HEAD_BYTES));
  let oversized_err = crate::connect::<agnostic_net::tokio::Net>(&oversized, options())
    .await
    .unwrap_err();
  match oversized_err {
    ConnectError::Handshake(ClientHandshakeError::BufferTooSmall(detail)) => {
      assert_eq!(detail.needed(), MAX_HEAD_BYTES + 2);
      assert_eq!(detail.have(), MAX_HEAD_BYTES);
    }
    other => panic!("expected BufferTooSmall before resolving, got {other:?}"),
  }

  // Scheme and URL checks run before dial option validation, and dial option
  // validation runs before resolution.
  let bad_dial = crate::ClientOptions::new().with_dial(
    crate::DialOptions::new()
      .with_resolver(Arc::new(PanicResolver))
      .with_attempt_delay(Duration::ZERO),
  );
  assert!(matches!(
    crate::connect::<agnostic_net::tokio::Net>("http://h/", bad_dial.clone()).await,
    Err(ConnectError::UnsupportedScheme)
  ));
  assert!(matches!(
    crate::connect::<agnostic_net::tokio::Net>("ws://example.com/", bad_dial).await,
    Err(ConnectError::InvalidOptions(_))
  ));
}
