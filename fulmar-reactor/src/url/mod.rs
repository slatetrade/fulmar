//! WebSocket endpoint validation and [`ConnectError`] mapping over
//! [`uri_proto::Endpoint`].

use uri_proto::{Endpoint, Scheme};

use crate::error::ConnectError;

/// The endpoint a `ws://` or `wss://` URL names, or why this driver cannot dial it.
pub(crate) fn websocket_endpoint(url: &str) -> Result<Endpoint<'_>, ConnectError> {
  // (Erratum, 2026-12-18, ruling R6-2) The scheme is the leftmost component, so
  // a scheme other than `ws` or `wss`, or none (gate F7), is `UnsupportedScheme`
  // before any later violation: a bare `http://` too, as section 5.3 promises.
  if !has_websocket_scheme(url) {
    return Err(ConnectError::UnsupportedScheme);
  }
  let endpoint = Endpoint::parse(url).map_err(ConnectError::InvalidUrl)?;
  match endpoint.scheme() {
    Scheme::Ws | Scheme::Wss => Ok(endpoint),
    Scheme::Http | Scheme::Https => Err(ConnectError::UnsupportedScheme),
  }
}

/// Whether `url` starts with the scheme `ws` or `wss` and its `:`, ASCII
/// case-insensitively (RFC 3986 section 3.1: the scheme ends at the first `:`).
fn has_websocket_scheme(url: &str) -> bool {
  let bytes = url.as_bytes();
  let starts = |prefix: &[u8]| {
    bytes
      .get(..prefix.len())
      .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
  };
  starts(b"ws:") || starts(b"wss:")
}

#[cfg(test)]
mod tests;
