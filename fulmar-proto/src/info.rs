//! What is known about the connection that an exchange has used.

use crate::{Bytes, Version};
use smol_str::SmolStr;
use std::{fmt, net::SocketAddr};

/// The facts of a connection: who is at the other end, and what was agreed.
///
/// `Debug` prints addresses, and of TLS what [`TlsInfo`] prints.
#[derive(Clone, Debug)]
pub struct ConnectInfo {
  peer: Option<SocketAddr>,
  local: Option<SocketAddr>,
  version: Option<Version>,
  tls: Option<TlsInfo>,
}

impl ConnectInfo {
  /// A connection to this address, or to a peer that has none, over a unix socket for example.
  pub fn new(peer: impl Into<Option<SocketAddr>>) -> Self {
    Self {
      peer: peer.into(),
      local: None,
      version: None,
      tls: None,
    }
  }

  /// The address of the peer.
  pub const fn peer(&self) -> Option<SocketAddr> {
    self.peer
  }

  /// Our own address.
  pub const fn local(&self) -> Option<SocketAddr> {
    self.local
  }

  /// The version of HTTP that was agreed. `None` if nobody has asked for one: without TLS, with a
  /// peer that does not know ALPN, or when ALPN agreed on another protocol (see
  /// [`TlsInfo::protocol`]).
  pub const fn version(&self) -> Option<Version> {
    self.version
  }

  /// What is known about TLS. `None` without it.
  pub const fn tls(&self) -> Option<&TlsInfo> {
    self.tls.as_ref()
  }

  /// Sets [`peer`](Self::peer).
  #[must_use]
  pub fn with_peer(mut self, peer: impl Into<Option<SocketAddr>>) -> Self {
    self.peer = peer.into();
    self
  }

  /// Sets [`local`](Self::local).
  #[must_use]
  pub fn with_local(mut self, local: impl Into<Option<SocketAddr>>) -> Self {
    self.local = local.into();
    self
  }

  /// Sets [`version`](Self::version).
  #[must_use]
  pub fn with_version(mut self, version: impl Into<Option<Version>>) -> Self {
    self.version = version.into();
    self
  }

  /// Sets [`tls`](Self::tls).
  #[must_use]
  pub fn with_tls(mut self, tls: impl Into<Option<TlsInfo>>) -> Self {
    self.tls = tls.into();
    self
  }
}

/// Negotiated ALPN protocol identifier; HTTP's names live in static storage.
#[derive(Clone)]
enum NegotiatedProtocol {
  None,
  Http11,
  H2,
  H3,
  Other(Box<[u8]>),
}

/// What a TLS handshake has agreed.
///
/// `Debug` prints neither the name of the server, nor the negotiated protocol, nor a certificate,
/// only whether they are present or how many there are.
#[derive(Clone)]
pub struct TlsInfo {
  version: TlsVersion,
  suite: u16,
  server_name: Option<SmolStr>,
  protocol: NegotiatedProtocol,
  is_resumed: bool,
  peer_certificates: Vec<Bytes>,
}

impl TlsInfo {
  /// A handshake that has agreed on this version and this cipher suite.
  pub const fn new(version: TlsVersion, suite: u16) -> Self {
    Self {
      version,
      suite,
      server_name: None,
      protocol: NegotiatedProtocol::None,
      is_resumed: false,
      peer_certificates: Vec::new(),
    }
  }

  /// The version of TLS.
  pub const fn version(&self) -> TlsVersion {
    self.version
  }

  /// The number of the cipher suite in the registry of IANA, 0x1301 for example.
  pub const fn suite(&self) -> u16 {
    self.suite
  }

  /// The name of the server that the client asked for (RFC 6066 §3).
  pub fn server_name(&self) -> Option<&str> {
    self.server_name.as_deref()
  }

  /// The application protocol agreed on by ALPN (RFC 7301), for HTTP's names (`http/1.1`, `h2`,
  /// `h3`) as well as any other protocol. `None` if no protocol was negotiated.
  pub fn protocol(&self) -> Option<&[u8]> {
    match &self.protocol {
      NegotiatedProtocol::None => None,
      NegotiatedProtocol::Http11 => Some(b"http/1.1"),
      NegotiatedProtocol::H2 => Some(b"h2"),
      NegotiatedProtocol::H3 => Some(b"h3"),
      NegotiatedProtocol::Other(name) => Some(name),
    }
  }

  /// Whether the session of an earlier connection was resumed.
  pub const fn is_resumed(&self) -> bool {
    self.is_resumed
  }

  /// The certificates of the peer in DER, its own first. Empty if it showed none, or if nobody
  /// has asked to keep them.
  pub fn peer_certificates(&self) -> &[Bytes] {
    &self.peer_certificates
  }

  /// Sets [`server_name`](Self::server_name).
  #[must_use]
  pub fn with_server_name(mut self, name: &str) -> Self {
    self.server_name = Some(SmolStr::new(name));
    self
  }

  /// Sets [`protocol`](Self::protocol). HTTP's names are served from static storage without
  /// allocating.
  #[must_use]
  pub fn with_protocol(mut self, protocol: &[u8]) -> Self {
    self.protocol = match protocol {
      b"http/1.1" => NegotiatedProtocol::Http11,
      b"h2" => NegotiatedProtocol::H2,
      b"h3" => NegotiatedProtocol::H3,
      other => NegotiatedProtocol::Other(Box::from(other)),
    };
    self
  }

  /// Sets [`is_resumed`](Self::is_resumed).
  #[must_use]
  pub fn with_resumed(mut self, yes: bool) -> Self {
    self.is_resumed = yes;
    self
  }

  /// Sets [`peer_certificates`](Self::peer_certificates).
  #[must_use]
  pub fn with_peer_certificates(mut self, certificates: impl IntoIterator<Item = Bytes>) -> Self {
    self.peer_certificates = certificates.into_iter().collect();
    self
  }
}

impl fmt::Debug for TlsInfo {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TlsInfo")
      .field("version", &self.version)
      .field("suite", &format_args!("{:#06x}", self.suite))
      .field("has_server_name", &self.server_name.is_some())
      .field("has_protocol", &self.protocol().is_some())
      .field("is_resumed", &self.is_resumed)
      .field("peer_certificates", &self.peer_certificates.len())
      .finish()
  }
}

/// A version of TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TlsVersion {
  /// TLS 1.2 (RFC 5246).
  Tls12,
  /// TLS 1.3 (RFC 8446).
  Tls13,
}

#[cfg(test)]
mod tests;
