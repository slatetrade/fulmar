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
    let offer = protocols(offer)
      .ok_or_else(|| Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed))?;
    self.connect_names(stream, host, offer.as_slice()).await
  }

  /// Runs a handshake over a stream that is there already, offering raw ALPN protocol names, the
  /// best one first. If `names` is empty, nothing is offered.
  ///
  /// Each name must be 1 to 255 octets long, and the deduplicated list must fit within
  /// [`fulmar_tls::MAX_ALPN_BYTES`] encoded octets (one length byte plus the name per entry). A
  /// repeated name is accepted and sent once in its first position. The agreed protocol is
  /// reported by [`TlsInfo::protocol`]; [`ConnectInfo::version`](fulmar_proto::ConnectInfo::version)
  /// is `Some` for `http/1.1` and `h2` alone.
  ///
  /// # Errors
  ///
  /// Each has the class [`RetryClass::Unprocessed`], because no request has gone out.
  ///
  /// - [`ErrorKind::InvalidMessage`] if `host` is neither a name nor an address, or if `names`
  ///   contains an empty or over-long name or exceeds [`fulmar_tls::MAX_ALPN_BYTES`].
  /// - [`ErrorKind::Protocol`] if bytes wait in the stream before the handshake begins.
  /// - [`ErrorKind::Closed`] if one side of the stream is closed already.
  /// - [`ErrorKind::OtherVersion`] if the peer refuses every protocol offered by ALPN.
  /// - [`ErrorKind::Tls`] if the handshake fails for any other reason.
  pub async fn connect_names<T: TcpStream>(
    &self,
    stream: NetStream<T>,
    host: &str,
    names: &[&[u8]],
  ) -> Result<NetStream<T>, Error> {
    let handshake = ClientHandshake::new(self, host, names)?;
    handshake.run(stream, false).await
  }
}

impl fmt::Debug for TlsClient {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TlsClient").finish_non_exhaustive()
  }
}

/// Validated, deduplicated ALPN offer carried by [`ClientHandshake`].
///
/// Lists made only of HTTP's TCP names stay inline without allocating.
enum Offer {
  Static(HttpProtocols),
  Owned { bytes: Box<[u8]>, ends: Box<[u16]> },
}

impl Offer {
  fn from_names(names: &[&[u8]]) -> Option<Self> {
    if names.iter().all(|name| static_http_name(name).is_some()) {
      let mut out = [&b""[..]; 2];
      let mut len = 0usize;
      for name in names {
        let known = static_http_name(name)?;
        if !out.get(..len).unwrap_or_default().contains(&known)
          && let Some(slot) = out.get_mut(len)
        {
          *slot = known;
          len = len.saturating_add(1);
        }
      }
      return Some(Self::Static(HttpProtocols { names: out, len }));
    }

    let mut bytes = Vec::new();
    let mut ends: Vec<u16> = Vec::new();
    let mut encoded = 0usize;
    for &name in names {
      if !(1..=255).contains(&name.len()) {
        return None;
      }
      let mut start = 0usize;
      let mut seen = false;
      for &end in &ends {
        let end = usize::from(end);
        if bytes.get(start..end) == Some(name) {
          seen = true;
          break;
        }
        start = end;
      }
      if seen {
        continue;
      }
      encoded = encoded.saturating_add(name.len()).saturating_add(1);
      if encoded > fulmar_tls::MAX_ALPN_BYTES {
        return None;
      }
      bytes.extend_from_slice(name);
      ends.push(u16::try_from(bytes.len()).ok()?);
    }
    Some(Self::Owned {
      bytes: bytes.into_boxed_slice(),
      ends: ends.into_boxed_slice(),
    })
  }

  fn with_slices<R>(&self, f: impl FnOnce(&[&[u8]]) -> R) -> R {
    match self {
      Self::Static(http) => f(http.as_slice()),
      Self::Owned { bytes, ends } => {
        let mut slices = Vec::with_capacity(ends.len());
        let mut start = 0usize;
        for &end in ends {
          let end = usize::from(end);
          if let Some(slice) = bytes.get(start..end) {
            slices.push(slice);
          }
          start = end;
        }
        f(&slices)
      }
    }
  }

  fn into_application_protocols(self) -> Vec<ApplicationProtocol<'static>> {
    match self {
      Self::Static(http) => http
        .as_slice()
        .iter()
        .copied()
        .map(ApplicationProtocol::from)
        .collect(),
      Self::Owned { bytes, ends } => {
        let mut out = Vec::with_capacity(ends.len());
        let mut start = 0usize;
        for &end in &ends {
          let end = usize::from(end);
          if let Some(slice) = bytes.get(start..end) {
            let proto = match static_http_name(slice) {
              Some(known) => ApplicationProtocol::from(known),
              None => ApplicationProtocol::from(slice.to_vec()),
            };
            out.push(proto);
          }
          start = end;
        }
        out
      }
    }
  }
}

/// A handshake that a client can begin. What can be wrong with it is found before a connection is
/// made.
pub(crate) struct ClientHandshake {
  config: Arc<ClientConfig>,
  name: ServerName<'static>,
  offer: Offer,
}

impl ClientHandshake {
  pub(crate) fn new(client: &TlsClient, host: &str, names: &[&[u8]]) -> Result<Self, Error> {
    let invalid = || Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed);
    Ok(Self {
      config: Arc::clone(client.config()),
      name: server_name(host).ok_or_else(invalid)?,
      offer: Offer::from_names(names).ok_or_else(invalid)?,
    })
  }

  /// Builds the initial [`RecordIo`] and client hello flight for either async or blocking drivers.
  pub(crate) fn start(self) -> Result<(RecordIo, Vec<u8>), Error> {
    let mut hello = Vec::new();
    let io = self
      .offer
      .with_slices(|alpn| RecordIo::client(&self.config, self.name, Some(alpn), &mut hello));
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
  pub fn from_config(config: ServerConfig, versions: &[Version]) -> Result<Self, OptionsError> {
    let versions = protocols(versions).ok_or(OptionsError::new("versions"))?;
    Self::from_config_names(config, versions.as_slice())
  }

  /// Offers raw ALPN protocol `names`, the best one first, taking the place of the list in
  /// `config`. Custom names may be mixed freely with `b"h2"` and `b"http/1.1"`.
  ///
  /// Each name must be 1 to 255 octets long, and the deduplicated list must fit within
  /// [`fulmar_tls::MAX_ALPN_BYTES`] encoded octets (one length byte plus the name per entry). A
  /// repeated name is accepted and stored once in its first position. A client that names no
  /// protocol is let in unless `config` says otherwise, in which case [`TlsInfo::protocol`] is
  /// `None`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"names"` if any name is empty or longer than 255 octets or
  /// the encoded list exceeds [`fulmar_tls::MAX_ALPN_BYTES`], and `"config"` if rustls refuses
  /// `config` or if `config` allows early data.
  pub fn from_config_names(
    mut config: ServerConfig,
    names: &[&[u8]],
  ) -> Result<Self, OptionsError> {
    let offer = Offer::from_names(names).ok_or(OptionsError::new("names"))?;
    config.alpn_protocols = offer.into_application_protocols();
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
  let deadline = limit.map(|limit| LazyTimer::<R>::now().checked_add(limit).unwrap_or_else(LazyTimer::<R>::now));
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
  let alpn = io.alpn();
  if let Some(protocol) = alpn {
    info = info.with_protocol(protocol);
  }
  let http = alpn.and_then(version_of);
  Some((http, info))
}

/// The versions of HTTP that run over TLS and TCP, with their names in ALPN (RFC 7301 §6 and
/// RFC 9113 §3.1).
static PROTOCOLS: [(Version, &[u8]); 2] = [(Version::Http11, b"http/1.1"), (Version::H2, b"h2")];

/// Inline storage for up to two HTTP-over-TCP ALPN names without allocating.
pub(crate) struct HttpProtocols {
  names: [&'static [u8]; 2],
  len: usize,
}

impl HttpProtocols {
  #[inline]
  pub(crate) fn as_slice(&self) -> &[&'static [u8]] {
    self.names.get(..self.len).unwrap_or_default()
  }
}

/// The names of `versions`, deduplicated in caller order. `None` if one of them has none here:
/// HTTP/3 has its own transport, and nobody agrees on HTTP/1.0.
pub(crate) fn protocols(versions: &[Version]) -> Option<HttpProtocols> {
  let mut names = [&b""[..]; 2];
  let mut len = 0usize;
  for version in versions {
    let &(_, name) = PROTOCOLS.iter().find(|(known, _)| known == version)?;
    if !names.get(..len).unwrap_or_default().contains(&name)
      && let Some(slot) = names.get_mut(len)
    {
      *slot = name;
      len = len.saturating_add(1);
    }
  }
  Some(HttpProtocols { names, len })
}

fn static_http_name(name: &[u8]) -> Option<&'static [u8]> {
  PROTOCOLS
    .iter()
    .find(|(_, known)| *known == name)
    .map(|(_, known)| *known)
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
