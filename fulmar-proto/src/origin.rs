//! Where a request goes.

use crate::{
  Scheme,
  error::{InvalidRequest, InvalidRequestKind},
};
use smol_str::{SmolStr, StrExt};
use std::fmt;
use uri_proto::{Authority, Endpoint, EndpointErrorKind, Host};

/// The scheme, the host and the port of a URI (RFC 9110 §4.3.1): what a connection is made to, and
/// what a pool keeps its connections by.
///
/// The host is in lower case, and the port is always there. So two origins are equal if a request
/// for one may use a connection to the other.
///
/// `Display` prints it as a URI, without a port that the scheme implies. `Debug` does not print the
/// host.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Origin {
  scheme: Scheme,
  port: u16,
  host: SmolStr,
}

impl Origin {
  /// The origin of a URI. Its path and its query do not matter.
  ///
  /// # Errors
  ///
  /// [`InvalidRequest`] for every URI that [`Request::new`](crate::Request::new) refuses, and in
  /// the same way.
  pub fn parse(uri: &str) -> Result<Self, InvalidRequest> {
    let (scheme, endpoint) = endpoint(uri)?;
    Ok(Self {
      scheme,
      port: endpoint.port(),
      host: endpoint.host_for_dial().to_ascii_lowercase_smolstr(),
    })
  }

  /// The origin with these parts. An IPv6 address comes without its brackets.
  ///
  /// # Errors
  ///
  /// [`InvalidRequestKind::Authority`] if `host` is neither a name nor an address, or if `port`
  /// is 0.
  pub fn new(scheme: Scheme, host: &str, port: u16) -> Result<Self, InvalidRequest> {
    let bracketed;
    let authority = if host.contains(':') {
      bracketed = format!("[{host}]");
      bracketed.as_str()
    } else {
      host
    };
    match parts(authority) {
      Some((parsed, None)) if parsed == host && port != 0 => Ok(Self {
        scheme,
        port,
        host: host.to_ascii_lowercase_smolstr(),
      }),
      _ => Err(InvalidRequest::new(InvalidRequestKind::Authority, 0)),
    }
  }

  /// The origin that an authority names, or `None` if no connection can be made to it.
  pub(crate) fn from_authority(scheme: Scheme, authority: &str) -> Option<Self> {
    let (host, port) = parts(authority)?;
    Some(Self {
      scheme,
      port: port.unwrap_or(scheme.default_port()),
      host: host.to_ascii_lowercase_smolstr(),
    })
  }

  /// The scheme.
  pub const fn scheme(&self) -> Scheme {
    self.scheme
  }

  /// The host in lower case: a name, an IPv4 address, or an IPv6 address without brackets.
  pub fn host(&self) -> &str {
    &self.host
  }

  /// The port, also if the URI did not name one.
  pub const fn port(&self) -> u16 {
    self.port
  }

  /// Whether a connection to it uses TLS.
  pub const fn is_tls(&self) -> bool {
    self.scheme.is_tls()
  }
}

impl fmt::Display for Origin {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (open, close) = if self.host.contains(':') {
      ("[", "]")
    } else {
      ("", "")
    };
    write!(f, "{}://{open}{}{close}", self.scheme, self.host)?;
    if self.port != self.scheme.default_port() {
      write!(f, ":{}", self.port)?;
    }
    Ok(())
  }
}

impl fmt::Debug for Origin {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Origin")
      .field("scheme", &self.scheme)
      .field("host_len", &self.host.len())
      .field("port", &self.port)
      .finish()
  }
}

/// Parses a URI that a request can go to.
pub(crate) fn endpoint(uri: &str) -> Result<(Scheme, Endpoint<'_>), InvalidRequest> {
  let endpoint = Endpoint::parse(uri).map_err(|error| {
    let kind = match error.kind() {
      EndpointErrorKind::UnsupportedScheme => InvalidRequestKind::Scheme,
      EndpointErrorKind::MissingAuthority
      | EndpointErrorKind::Userinfo
      | EndpointErrorKind::EmptyHost
      | EndpointErrorKind::EncodedHost
      | EndpointErrorKind::IpvFuture
      | EndpointErrorKind::PortOutOfRange => InvalidRequestKind::Authority,
      _ => InvalidRequestKind::Uri,
    };
    InvalidRequest::new(kind, error.at())
  })?;
  let scheme = match endpoint.scheme() {
    uri_proto::Scheme::Http => Scheme::Http,
    uri_proto::Scheme::Https => Scheme::Https,
    uri_proto::Scheme::Ws | uri_proto::Scheme::Wss => {
      return Err(InvalidRequest::new(InvalidRequestKind::Scheme, 0));
    }
  };
  Ok((scheme, endpoint))
}

/// The host of an authority, without brackets, and its port. `None` for what an [`Endpoint`]
/// refuses there: user information, no host, an encoded one, and a port that is none.
fn parts(authority: &str) -> Option<(&str, Option<u16>)> {
  let authority = Authority::parse(authority).ok()?;
  let host = match authority.host() {
    Host::RegName(name) if !name.is_empty() && !name.contains('%') => name,
    Host::Ipv4(address) | Host::Ipv6(address) => address,
    Host::RegName(_) | Host::IpvFuture(_) => return None,
  };
  let port = authority.port().ok()?;
  (authority.userinfo().is_none() && port != Some(0)).then_some((host, port))
}

#[cfg(test)]
mod tests;
