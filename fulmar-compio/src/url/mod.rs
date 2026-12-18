//! WebSocket endpoint validation and [`ConnectError`] mapping over
//! [`uri_proto::Endpoint`].

use uri_proto::{Endpoint, EndpointErrorKind, Scheme, UriErrorKind};

use crate::error::ConnectError;

/// The endpoint a `ws://` or `wss://` URL names, or why this driver cannot dial it.
pub(crate) fn websocket_endpoint(url: &str) -> Result<Endpoint<'_>, ConnectError> {
  let endpoint = Endpoint::parse(url).map_err(|error| match error.kind() {
    // A missing scheme maps here too, so schemeless input keeps today's variant (gate F7).
    EndpointErrorKind::UnsupportedScheme | EndpointErrorKind::Syntax(UriErrorKind::Scheme) => {
      ConnectError::UnsupportedScheme
    }
    _ => ConnectError::InvalidUrl(error),
  })?;
  match endpoint.scheme() {
    Scheme::Ws | Scheme::Wss => Ok(endpoint),
    Scheme::Http | Scheme::Https => Err(ConnectError::UnsupportedScheme),
  }
}

#[cfg(test)]
mod tests;
