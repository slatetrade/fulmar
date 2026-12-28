//! TLS for a stream: what a client and a server need for it, and the handshake of either.

mod buffers;
mod drive;
mod layer;
#[cfg(test)]
mod testing;

pub(crate) use layer::Layer;
#[cfg(feature = "blocking")]
pub(crate) use layer::Next as LayerNext;

use crate::{stream::NetStream, timer::LazyTimer};
use agnostic_lite::RuntimeLite;
use agnostic_net::TcpStream;
use fulmar_proto::{
  Bytes, Error, ErrorKind, OptionsError, Phase, RetryClass, TlsInfo, TlsVersion, Version,
};
use fulmar_tls::{
  RecordIo, RecordIoError, quic_client_config, quic_server_config,
  rustls::{
    ClientConfig, HandshakeKind, ServerConfig,
    crypto::Identity,
    enums::{ApplicationProtocol, ProtocolVersion},
    pki_types::ServerName,
  },
};
use std::{
  fmt,
  future::{Future, poll_fn},
  iter,
  net::IpAddr,
  pin::pin,
  sync::{Arc, OnceLock},
  task::{Poll, ready},
  time::Duration,
};

/// What a client needs for TLS: whom it trusts, which sessions it remembers, and its own
/// certificate, if it has one.
///
/// A clone is the same one. The versions of HTTP are offered for each connection, so one value
/// serves HTTP/1.1 and HTTP/2.
#[derive(Clone)]
pub struct TlsClient(Arc<ClientInner>);

struct ClientInner {
  config: Arc<ClientConfig>,
  quic: OnceLock<Arc<ClientConfig>>,
}

impl TlsClient {
  /// Trusts Mozilla's roots, as this crate was built with them, and does not look at the system's.
  ///
  /// The configuration is made once for the process, and so is its copy for HTTP/3. So all such
  /// clients remember the same sessions.
  ///
  /// # Errors
  ///
  /// [`ErrorKind::Tls`] if rustls refuses the crypto provider. It refuses neither of the two that a
  /// feature of this crate brings.
  pub fn default_roots() -> Result<Self, Error> {
    let config = fulmar_tls::default_client_config();
    let quic = fulmar_tls::default_quic_client_config();
    match (config, quic) {
      (Ok(config), Ok(quic)) => Ok(Self(Arc::new(ClientInner {
        config,
        quic: OnceLock::from(quic),
      }))),
      (Err(error), _) | (_, Err(error)) => Err(refused(RecordIoError::Tls(error))),
    }
  }

  /// Trusts the roots of the system, and no others. If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, what
  /// they name takes their place.
  ///
  /// They are read once for the process. One that the system drops later stays trusted until a
  /// restart.
  ///
  /// # Errors
  ///
  /// [`ErrorKind::Tls`] if the system has no root that can be read.
  #[cfg(feature = "platform-roots")]
  #[cfg_attr(docsrs, doc(cfg(feature = "platform-roots")))]
  pub fn platform_roots() -> Result<Self, Error> {
    match fulmar_tls::platform_client_config() {
      Ok(config) => Ok(Self::from_config(config)),
      Err(error) => Err(refused(error)),
    }
  }

  /// With a configuration of your own. Its list of protocols is not used: each connection has its
  /// own.
  pub fn from_config(config: Arc<ClientConfig>) -> Self {
    Self(Arc::new(ClientInner {
      config,
      quic: OnceLock::new(),
    }))
  }

  /// The configuration of every connection.
  pub fn config(&self) -> &Arc<ClientConfig> {
    &self.0.config
  }

  /// The same for HTTP/3: the same trust, the protocol `h3` alone, and **a session store of its own.**
  /// A session that was made over TCP is never taken up over QUIC, nor the other way round.
  ///
  /// It is made once, and all clones have the same one.
  pub fn quic_config(&self) -> &Arc<ClientConfig> {
    let inner = &*self.0;
    inner
      .quic
      .get_or_init(|| Arc::new(quic_client_config(&inner.config)))
  }

  /// Runs a handshake over a stream that is there already: a proxy's tunnel, a unix socket, a test.
  /// It has no time limit of its own.
  ///
  /// `host` is whom the certificate of the server has to be for: a name, or an address without
  /// brackets. `offer` is what the server may choose from by ALPN, the best one first. If it is empty,
  /// nothing is offered.
  ///
  /// # Errors
  ///
  /// Each has the class [`RetryClass::Unprocessed`], because no request has gone out.
  ///
  /// - [`ErrorKind::InvalidMessage`] if `host` is neither a name nor an address, or if `offer` has a
  ///   version that no server speaks over TLS and TCP.
  /// - [`ErrorKind::Protocol`] if bytes wait in the stream. A server says nothing before our hello, so
  ///   they come from somebody on the way, and must not pass for something that came through TLS.
  /// - [`ErrorKind::Closed`] if one side of the stream is closed already.
  /// - [`ErrorKind::OtherVersion`] if the peer refuses every protocol offered by ALPN.
  /// - [`ErrorKind::Tls`] if the handshake fails for any other reason.
  pub async fn connect<T: TcpStream>(
    &self,
    stream: NetStream<T>,
    host: &str,
    offer: &[Version],
  ) -> Result<NetStream<T>, Error> {
    let handshake = ClientHandshake::new(self, host, offer)?;
    handshake.run(stream, false).await
  }
}

impl fmt::Debug for TlsClient {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TlsClient").finish_non_exhaustive()
  }
}

/// A handshake that a client can begin. What can be wrong with it is found before a connection is
/// made.
pub(crate) struct ClientHandshake {
  config: Arc<ClientConfig>,
  name: ServerName<'static>,
  offer: Vec<&'static [u8]>,
}

impl ClientHandshake {
  pub(crate) fn new(client: &TlsClient, host: &str, offer: &[Version]) -> Result<Self, Error> {
    let invalid = || Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed);
    Ok(Self {
      config: Arc::clone(client.config()),
      name: server_name(host).ok_or_else(invalid)?,
      offer: protocols(offer).ok_or_else(invalid)?,
    })
  }

  /// Builds the initial [`RecordIo`] and client hello flight for either async or blocking drivers.
  pub(crate) fn start(self) -> Result<(RecordIo, Vec<u8>), Error> {
    let mut hello = Vec::new();
    let io = RecordIo::client(&self.config, self.name, Some(&self.offer), &mut hello);
    let io = io.map_err(refused)?;
    Ok((io, hello))
  }

  /// `keeps_certificates`: whether the certificates of the server go into the stream's `ConnectInfo`.
  pub(crate) async fn run<T: TcpStream>(
    self,
    stream: NetStream<T>,
    keeps_certificates: bool,
  ) -> Result<NetStream<T>, Error> {
    let (io, hello) = self.start()?;
    stream.secure(io, hello, keeps_certificates).await
  }
}

/// What a server needs for TLS: its certificates, and whether a client has to show one.
///
/// A clone is the same one.
#[derive(Clone)]
pub struct TlsServer(Arc<ServerInner>);

struct ServerInner {
  config: Arc<ServerConfig>,
  quic: OnceLock<Arc<ServerConfig>>,
}

impl TlsServer {
  /// Offers `versions` by ALPN, the best one first. They take the place of the list in `config`.
  ///
  /// A client that names no protocol is let in, unless `config` says otherwise. The version of its
  /// connection is then not known.
  ///
  /// # Errors
  ///
  /// The option `versions` if one of them does not run over TLS and TCP, and the option `config` if
  /// rustls refuses it, or if it allows early data. rustls would drop a request that came in it.
  pub fn from_config(mut config: ServerConfig, versions: &[Version]) -> Result<Self, OptionsError> {
    let versions = protocols(versions).ok_or(OptionsError::new("versions"))?;
    config.alpn_protocols = versions
      .into_iter()
      .map(ApplicationProtocol::from)
      .collect();
    let config = Arc::new(config);
    // It would refuse the same for every client.
    if let Err(error) = RecordIo::server(&config) {
      return Err(OptionsError::new("config").with_source(error));
    }
    Ok(Self(Arc::new(ServerInner {
      config,
      quic: OnceLock::new(),
    })))
  }

  /// The configuration of every connection.
  pub fn config(&self) -> &Arc<ServerConfig> {
    &self.0.config
  }

  /// The same for HTTP/3: the same certificates and the same demands, the protocol `h3` alone, and
  /// **a session store of its own.** A session that was made over TCP is never taken up over QUIC, nor
  /// the other way round.
  ///
  /// It is made once, and all clones have the same one.
  pub fn quic_config(&self) -> &Arc<ServerConfig> {
    let inner = &*self.0;
    inner
      .quic
      .get_or_init(|| Arc::new(quic_server_config(&inner.config)))
  }

  /// Runs a handshake over a stream that a client has opened. It has no time limit of its own.
  ///
  /// It is ready when all that the handshake has to say is out, session tickets included.
  ///
  /// # Errors
  ///
  /// - [`ErrorKind::Protocol`] if bytes wait in the stream: somebody has read them as plaintext.
  /// - [`ErrorKind::Closed`] if one side of the stream is closed already.
  /// - [`ErrorKind::OtherVersion`] if no offered ALPN protocol matches `versions`.
  /// - [`ErrorKind::Tls`] if the handshake fails for any other reason.
  pub async fn accept<T: TcpStream>(&self, stream: NetStream<T>) -> Result<NetStream<T>, Error> {
    let io = RecordIo::server(&self.0.config).map_err(refused)?;
    stream.secure(io, Vec::new(), true).await
  }
}

impl fmt::Debug for TlsServer {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TlsServer").finish_non_exhaustive()
  }
}

/// Runs a handshake for so long at most.
pub(crate) async fn within<R: RuntimeLite, T>(
  limit: Option<Duration>,
  handshake: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
  let deadline = limit.and_then(|limit| LazyTimer::<R>::now().checked_add(limit));
  let mut timer = LazyTimer::<R>::new();
  let mut handshake = pin!(handshake);
  poll_fn(|cx| {
    if let Poll::Ready(done) = handshake.as_mut().poll(cx) {
      return Poll::Ready(done);
    }
    ready!(timer.poll(cx, LazyTimer::<R>::now(), deadline));
    let kind = ErrorKind::Timeout(Phase::Tls);
    Poll::Ready(Err(Error::new(kind, RetryClass::Unprocessed)))
  })
  .await
}

/// What the handshake of `io` has agreed on. `None` as long as it goes on: until then the answers
/// could be an attacker's.
pub(crate) fn agreed(
  io: &RecordIo,
  keeps_certificates: bool,
) -> Option<(Option<Version>, TlsInfo)> {
  if io.is_handshaking() {
    return None;
  }
  let tls = io.as_tls()?;
  let outputs = tls.outputs();
  let version = match outputs.protocol_version()? {
    ProtocolVersion::TLSv1_2 => TlsVersion::Tls12,
    ProtocolVersion::TLSv1_3 => TlsVersion::Tls13,
    _ => return None,
  };
  let suite = outputs.negotiated_cipher_suite()?.suite();
  let is_resumed = matches!(
    outputs.handshake_kind(),
    Some(HandshakeKind::Resumed | HandshakeKind::ResumedWithHelloRetryRequest)
  );
  let mut info = TlsInfo::new(version, suite.into()).with_resumed(is_resumed);
  if let Some(name) = tls.server_name() {
    info = info.with_server_name(name);
  }
  if keeps_certificates
    && let Some(peer) = outputs.peer_identity()
    && let Identity::X509(chain) = &peer.identity
  {
    let chain = iter::once(&chain.end_entity).chain(&chain.intermediates);
    info = info.with_peer_certificates(chain.map(|der| Bytes::from(der.to_vec())));
  }
  let http = io.alpn().and_then(version_of);
  Some((http, info))
}

/// The versions of HTTP that run over TLS and TCP, with their names in ALPN (RFC 7301 §6 and
/// RFC 9113 §3.1).
static PROTOCOLS: [(Version, &[u8]); 2] = [(Version::Http11, b"http/1.1"), (Version::H2, b"h2")];

/// The names of `versions`. `None` if one of them has none here: HTTP/3 has its own transport, and
/// nobody agrees on HTTP/1.0.
fn protocols(versions: &[Version]) -> Option<Vec<&'static [u8]>> {
  let name = |version: &Version| {
    let found = PROTOCOLS.iter().find(|(known, _)| known == version);
    found.map(|(_, name)| *name)
  };
  versions.iter().map(name).collect()
}

fn version_of(name: &[u8]) -> Option<Version> {
  let found = PROTOCOLS.iter().find(|(_, known)| *known == name);
  found.map(|(version, _)| *version)
}

/// Whom the certificate has to be for. An address in any form that the system would dial is one.
fn server_name(host: &str) -> Option<ServerName<'static>> {
  if let Ok(address) = host.parse::<IpAddr>() {
    return Some(ServerName::IpAddress(address.into()));
  }
  ServerName::try_from(host.to_owned()).ok()
}

/// A configuration that rustls refuses, before a byte has gone out.
fn refused(error: RecordIoError) -> Error {
  Error::new(ErrorKind::Tls, RetryClass::Unprocessed).with_source(error)
}

#[cfg(test)]
mod tests;
