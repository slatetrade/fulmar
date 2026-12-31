//! TLS for QUIC: the `crypto` traits of quinn-proto over rustls 0.24.
//!
//! quinn-proto has an adapter of its own, `crypto/rustls.rs`, which speaks rustls
//! 0.23 alone. On the day when it speaks 0.24 this file can be deleted. No other
//! file names both crates.
//!
//! **Nothing here decides about trust.** The verifier of the configuration checks
//! the peer's certificate, inside `Connection::read_hs`. rustls has a second way to
//! run a handshake, `quic::NeedsInput`, which hands the certificate to its caller to
//! be checked. It must not be used here.

use crate::engine::keys::ResetKey;
use bytes::BytesMut;
use core::{
  any::Any,
  fmt,
  sync::atomic::{AtomicBool, AtomicUsize, Ordering},
  time::Duration,
};
use fulmar_tls::rustls::{
  self, ClientConfig, ClientSide, CommonState, Connection, KeyingMaterialExporter, ServerConfig,
  ServerSide, TlsInputBuffer,
  crypto::{
    Identity, SecureRandom,
    tls13::{Hkdf, OkmBlock},
  },
  error::{AlertDescription, PeerMisbehaved},
  pki_types::{CertificateDer, ServerName},
  quic::{self, KeyChange, Quic, QuicEvent, Space, Version},
};
use quinn_proto::{
  ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
  crypto::{
    self, CryptoError, ExportKeyingMaterialError, KeyPair, Session as _, UnsupportedVersion,
  },
  transport_parameters::TransportParameters,
};
use std::{
  borrow::Cow,
  collections::VecDeque,
  sync::{Arc, Mutex, PoisonError},
};

/// The most octets of the peer's handshake that wait for the rest of a message.
///
/// rustls takes no message above 64 KiB, and gives the octets of each one back when it is
/// whole. So a flight of any length gets through, and nobody reaches this limit: it
/// bounds our memory should a later rustls keep more. One message and what quinn-proto
/// gives at once by default, 16 KiB, fit.
const MAX_INPUT: usize = 96 * 1024;

/// How many packets were overwritten because they could not be encrypted.
static FAILED_SEALS: AtomicUsize = AtomicUsize::new(0);
/// How many key changes of rustls came out of turn, and were dropped.
static DROPPED_KEYS: AtomicUsize = AtomicUsize::new(0);

/// How many packets this process has sent as zeros, because their encryption failed.
#[allow(dead_code)] // for diagnostics and the test harness
pub(crate) fn failed_seals() -> u64 {
  FAILED_SEALS.load(Ordering::Relaxed) as u64
}

/// How many key changes this process has dropped, because they came out of turn.
#[allow(dead_code)] // for diagnostics and tests
pub(crate) fn dropped_keys() -> u64 {
  DROPPED_KEYS.load(Ordering::Relaxed) as u64
}

/// Where a session leaves the error with which rustls has ended it, for whoever has begun
/// the connection.
///
/// An error of quinn-proto has a number and no place for this. And a session that fails
/// while an endpoint accepts its connection is gone before anybody can ask it.
#[derive(Clone, Default)]
struct Failure(Arc<Mutex<Option<rustls::Error>>>);

impl Failure {
  fn set(&self, error: rustls::Error) {
    *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
  }

  fn take(&self) -> Option<rustls::Error> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
  }
}

/// What all connects of one client share.
pub(crate) struct ClientTls {
  config: Arc<ClientConfig>,
  initial: Arc<Initial>,
}

impl ClientTls {
  /// `early`: whether a connect may send early data, if it has a ticket that allows it. rustls
  /// gives each ticket out once.
  ///
  /// # Errors
  ///
  /// rustls's, when `config` cannot be used for QUIC.
  pub(crate) fn new(
    mut config: Arc<ClientConfig>,
    early: bool,
  ) -> Result<Arc<Self>, rustls::Error> {
    if config.enable_early_data != early {
      Arc::make_mut(&mut config).enable_early_data = early;
    }
    let initial = Initial::new(config.check_quic()?);
    Ok(Arc::new(Self { config, initial }))
  }

  /// For the next connect.
  pub(crate) fn attempt(self: &Arc<Self>) -> Arc<ClientAttempt> {
    Arc::new(ClientAttempt {
      tls: self.clone(),
      failure: Failure::default(),
      is_used: AtomicBool::new(false),
    })
  }

  /// The key derivation of the suite that protects Initial packets, with SHA-256.
  pub(crate) fn hkdf(&self) -> &'static dyn Hkdf {
    self.initial.suite.inner.hkdf_provider
  }

  /// The random source of the provider.
  pub(crate) fn random(&self) -> &'static dyn SecureRandom {
    self.config.provider().secure_random
  }
}

impl fmt::Debug for ClientTls {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientTls").finish_non_exhaustive()
  }
}

/// One connect: `quinn_proto::crypto::ClientConfig`. A second one is refused, or its error
/// would be read as that of the first.
pub(crate) struct ClientAttempt {
  tls: Arc<ClientTls>,
  failure: Failure,
  is_used: AtomicBool,
}

impl ClientAttempt {
  /// The error with which rustls has ended the connection, or has not begun it. It is
  /// here until the connection is over, and is given once.
  ///
  /// Look here first when a connect or a connection fails: quinn-proto has a number at
  /// most, and for a connect that rustls refuses only `EndpointStopping`. `None`: the
  /// peer has ended it, or this module has, and the number says why.
  pub(crate) fn take_failure(&self) -> Option<rustls::Error> {
    self.failure.take()
  }

  fn session(
    &self,
    version: u32,
    server_name: &str,
    params: &TransportParameters,
  ) -> Result<Session, ConnectError> {
    check_version(version)?;
    let name = ServerName::try_from(server_name)
      .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
      .to_owned();
    if self.is_used.swap(true, Ordering::Relaxed) {
      fulmar_trace::error!("an attempt was used for a second connect");
      return Err(ConnectError::EndpointStopping);
    }
    let conn = self
      .tls
      .config
      .connect(name)
      .build_quic(Version::V1, encoded(params));
    match conn {
      Ok(conn) => Ok(Session::new(
        Some(Conn::Client(conn)),
        Side::Client,
        self.tls.initial.clone(),
        self.failure.clone(),
      )),
      Err(error) => {
        fulmar_trace::debug!(error = %error, "TLS could not begin on a client");
        self.failure.set(error);
        Err(ConnectError::EndpointStopping)
      }
    }
  }
}

impl crypto::ClientConfig for ClientAttempt {
  fn start_session(
    self: Arc<Self>,
    version: u32,
    server_name: &str,
    params: &TransportParameters,
  ) -> Result<Box<dyn crypto::Session>, ConnectError> {
    Ok(Box::new(self.session(version, server_name, params)?))
  }
}

impl fmt::Debug for ClientAttempt {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientAttempt").finish_non_exhaustive()
  }
}

/// What all connections of one server share: `quinn_proto::crypto::ServerConfig`, for an
/// endpoint.
pub(crate) struct ServerTls {
  config: Arc<ServerConfig>,
  initial: Arc<Initial>,
}

impl ServerTls {
  /// `early`: whether early data is taken. **Each ticket allows it once:** without a ticketer
  /// rustls remembers the tickets in its session storage, and takes one out before it looks at
  /// what comes with it. So a first flight that comes again finds none.
  ///
  /// # Errors
  ///
  /// rustls's, when `config` cannot be used for QUIC.
  pub(crate) fn new(
    mut config: Arc<ServerConfig>,
    early: bool,
  ) -> Result<Arc<Self>, rustls::Error> {
    // For QUIC there is no other number than these two (RFC 9001 section 4.6.1).
    let size = if early { u32::MAX } else { 0 };
    if config.max_early_data_size != size || (early && config.ticketer.is_some()) {
      let config = Arc::make_mut(&mut config);
      config.max_early_data_size = size;
      if early {
        config.ticketer = None;
      }
    }
    let initial = Initial::new(config.check_quic()?);
    Ok(Arc::new(Self { config, initial }))
  }

  /// For one connection that comes in: `Endpoint::accept` takes a configuration for it
  /// alone.
  pub(crate) fn attempt(self: &Arc<Self>) -> Arc<ServerAttempt> {
    Arc::new(ServerAttempt {
      tls: self.clone(),
      failure: Failure::default(),
      is_used: AtomicBool::new(false),
    })
  }

  /// The key derivation of the suite that protects Initial packets, with SHA-256.
  pub(crate) fn hkdf(&self) -> &'static dyn Hkdf {
    self.initial.suite.inner.hkdf_provider
  }

  /// The random source of the provider.
  pub(crate) fn random(&self) -> &'static dyn SecureRandom {
    self.config.provider().secure_random
  }
}

impl crypto::ServerConfig for ServerTls {
  fn initial_keys(
    &self,
    version: u32,
    dst_cid: &ConnectionId,
  ) -> Result<crypto::Keys, UnsupportedVersion> {
    check_version(version)?;
    Ok(self.initial.keys(dst_cid, Side::Server))
  }

  fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    self
      .initial
      .retry_tag(orig_dst_cid, packet, &[])
      .unwrap_or_else(|| {
        // Zeros are no valid tag, so the client discards the packet.
        fulmar_trace::error!("the tag of a Retry packet could not be made");
        [0; 16]
      })
  }

  /// Nobody can ask why such a session has failed. With an `attempt` one can.
  fn start_session(
    self: Arc<Self>,
    version: u32,
    params: &TransportParameters,
  ) -> Box<dyn crypto::Session> {
    self.attempt().start_session(version, params)
  }
}

impl fmt::Debug for ServerTls {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerTls").finish_non_exhaustive()
  }
}

/// One connection that comes in: `quinn_proto::crypto::ServerConfig`. The session of a
/// second one has failed already, or its error would be read as that of the first.
pub(crate) struct ServerAttempt {
  tls: Arc<ServerTls>,
  failure: Failure,
  is_used: AtomicBool,
}

impl ServerAttempt {
  /// The error with which rustls has ended the connection, or has not begun it. It is
  /// here until the connection is over, and is given once. `None`: the peer has ended
  /// it, or this module has, and the number in quinn-proto's error says why.
  pub(crate) fn take_failure(&self) -> Option<rustls::Error> {
    self.failure.take()
  }

  /// quinn-proto lets no error out of here. `ServerTls::new` has asked `check_quic`, and
  /// rustls can still refuse: then the session is one that has failed already.
  fn session(&self, version: u32, params: &TransportParameters) -> Session {
    let initial = self.tls.initial.clone();
    if self.is_used.swap(true, Ordering::Relaxed) {
      fulmar_trace::error!("an attempt was used for a second connection");
      return Session::new(None, Side::Server, initial, Failure::default());
    }
    let conn = match check_version(version) {
      Ok(()) => Connection::new_quic(self.tls.config.clone(), Version::V1, encoded(params)),
      Err(UnsupportedVersion) => Err(rustls::Error::Unreachable(
        "a QUIC version that was refused",
      )),
    };
    let conn = match conn {
      Ok(conn) => Some(Conn::Server(conn)),
      Err(error) => {
        fulmar_trace::error!(error = %error, "TLS could not begin on a server");
        self.failure.set(error);
        None
      }
    };
    Session::new(conn, Side::Server, initial, self.failure.clone())
  }
}

impl crypto::ServerConfig for ServerAttempt {
  fn initial_keys(
    &self,
    version: u32,
    dst_cid: &ConnectionId,
  ) -> Result<crypto::Keys, UnsupportedVersion> {
    self.tls.initial_keys(version, dst_cid)
  }

  fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    self.tls.retry_tag(version, orig_dst_cid, packet)
  }

  fn start_session(
    self: Arc<Self>,
    version: u32,
    params: &TransportParameters,
  ) -> Box<dyn crypto::Session> {
    Box::new(self.session(version, params))
  }
}

impl fmt::Debug for ServerAttempt {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerAttempt").finish_non_exhaustive()
  }
}

/// Version 1 of QUIC and nothing else, neither its drafts nor version 2.
fn check_version(version: u32) -> Result<(), UnsupportedVersion> {
  match version {
    1 => Ok(()),
    _ => Err(UnsupportedVersion),
  }
}

/// Our transport parameters, as TLS carries them.
fn encoded(params: &TransportParameters) -> Vec<u8> {
  let mut out = Vec::new();
  params.write(&mut out);
  out
}

/// What protects packets before TLS has any key: every octet of it is public.
struct Initial {
  suite: quic::Suite,
  /// For Retry packets.
  retry: Box<dyn quic::PacketKey>,
}

impl Initial {
  fn new(suite: quic::Suite) -> Arc<Self> {
    /// RFC 9001 section 5.8 derives the key and the nonce for Retry packets from this
    /// secret, as those of any other packet.
    const RETRY_SECRET: [u8; 32] = [
      0xd9, 0xc9, 0x94, 0x3e, 0x61, 0x01, 0xfd, 0x20, 0x00, 0x21, 0x50, 0x6b, 0xcc, 0x02, 0x81,
      0x4c, 0x73, 0x03, 0x0f, 0x25, 0xc7, 0x9d, 0x71, 0xce, 0x87, 0x6e, 0xca, 0x87, 0x6e, 0x6f,
      0xca, 0x8e,
    ];
    let secret = OkmBlock::new(&RETRY_SECRET);
    let builder =
      quic::KeyBuilder::new(&secret, Version::V1, suite.quic, suite.inner.hkdf_provider);
    Arc::new(Self {
      suite,
      retry: builder.packet_key(),
    })
  }

  fn keys(&self, dst_cid: &ConnectionId, side: Side) -> crypto::Keys {
    let side = match side {
      Side::Client => quic::Side::Client,
      Side::Server => quic::Side::Server,
    };
    packet_keys(self.suite.keys(dst_cid, side, Version::V1))
  }

  /// The tag of the Retry packet that is `header` and then `rest`, without its tag, in
  /// answer to a packet to `orig_dst_cid`. `None`: the provider has failed.
  fn retry_tag(&self, orig_dst_cid: &ConnectionId, header: &[u8], rest: &[u8]) -> Option<[u8; 16]> {
    // The Retry Pseudo-Packet of RFC 9001 section 5.8.
    let mut pseudo = vec![u8::try_from(orig_dst_cid.len()).ok()?];
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(header);
    pseudo.extend_from_slice(rest);
    // With the packet number 0 the nonce is the derived one, unchanged.
    let tag = self
      .retry
      .encrypt_in_place(0, &pseudo, &mut [], None)
      .ok()?;
    <[u8; 16]>::try_from(tag.as_ref()).ok()
  }
}

/// rustls's connection. A client's and a server's are two types there.
enum Conn {
  Client(Connection<ClientSide, Quic>),
  Server(Connection<ServerSide, Quic>),
}

impl Conn {
  fn state(&self) -> &CommonState {
    match self {
      Self::Client(conn) => conn,
      Self::Server(conn) => conn,
    }
  }

  fn read(&mut self, input: &mut Input, space: Space) -> Result<(), rustls::Error> {
    match self {
      Self::Client(conn) => conn.read_hs(input, space),
      Self::Server(conn) => conn.read_hs(input, space),
    }
  }

  /// Moves what rustls has emitted to the end of `events`.
  fn take_events(&mut self, events: &mut VecDeque<QuicEvent>) {
    match self {
      Self::Client(conn) => events.extend(conn.events()),
      Self::Server(conn) => events.extend(conn.events()),
    }
  }

  fn take_exporter(&mut self) -> Option<KeyingMaterialExporter> {
    match self {
      Self::Client(conn) => conn.exporter().ok(),
      Self::Server(conn) => conn.exporter().ok(),
    }
  }

  fn early_keys(&self) -> Option<quic::DirectionalKeys> {
    match self {
      Self::Client(conn) => conn.zero_rtt_keys(),
      Self::Server(conn) => conn.zero_rtt_keys(),
    }
  }

  /// The peer's transport parameters. On a client that resumes a session they are
  /// those of the ticket, until the server's come.
  fn peer_parameters(&self) -> Option<&[u8]> {
    match self {
      Self::Client(conn) => conn.quic_transport_parameters(),
      Self::Server(conn) => conn.quic_transport_parameters(),
    }
  }

  /// Whether nothing in [`HandshakeData`] can change any more.
  fn is_settled(&self) -> bool {
    match self {
      // The server has chosen everything when it sends its ServerHello. A
      // HelloRetryRequest is none.
      Self::Server(conn) => conn.handshake_kind().is_some(),
      // The server's choice of a protocol and its transport parameters come in one
      // message. Without a protocol the end of the handshake is waited for.
      Self::Client(conn) => conn.alpn_protocol().is_some() || !conn.is_handshaking(),
    }
  }
}

/// `quinn_proto::crypto::Session`. quinn-proto takes a few things for granted about
/// it that its documentation does not say. They stand at the functions below.
struct Session {
  /// `None`: rustls did not begin.
  conn: Option<Conn>,
  /// Which side we are.
  side: Side,
  initial: Arc<Initial>,
  failure: Failure,
  framing: Framing,
  input: Input,
  /// The level at which rustls is told that the next handshake message arrives.
  /// **It moves in `write_handshake` alone,** because there quinn-proto moves too. So
  /// the two always agree.
  space: Space,
  /// What rustls has emitted, in its order.
  events: VecDeque<QuicEvent>,
  /// For the key updates. It is there from the moment in which quinn-proto gets the
  /// first 1-RTT keys, and stays.
  next: Option<quic::Secrets>,
  exporter: Option<KeyingMaterialExporter>,
  /// `read_handshake` has said that the handshake data is there.
  told: bool,
  /// Why the session ended. Nothing goes in or out after that.
  failed: Option<TransportErrorCode>,
}

impl Session {
  /// `conn` is `None` when rustls did not begin. The session has failed then.
  fn new(mut conn: Option<Conn>, side: Side, initial: Arc<Initial>, failure: Failure) -> Self {
    let mut events = VecDeque::new();
    // A client's ClientHello is there before anything was read.
    if let Some(conn) = &mut conn {
      conn.take_events(&mut events);
    }
    Self {
      failed: conn.is_none().then_some(TransportErrorCode::INTERNAL_ERROR),
      conn,
      side,
      initial,
      failure,
      framing: Framing::default(),
      input: Input::default(),
      space: Space::Initial,
      events,
      next: None,
      exporter: None,
      told: false,
    }
  }

  /// Whether it is quinn-proto's turn to call `write_handshake`: TLS has an answer or new
  /// keys that were not handed out, or its handshake is over and nobody has asked since.
  fn is_ahead(&self) -> bool {
    !self.events.is_empty() || (self.space != Space::ApplicationData && !self.is_handshaking())
  }

  /// Ends the session.
  ///
  /// What rustls has emitted is thrown away: it can hold keys also when `read_hs` has
  /// failed. `next` stays, because quinn-proto goes on to update keys that it has.
  fn fail(&mut self, code: TransportErrorCode) -> TransportError {
    if let Some(conn) = &mut self.conn {
      conn.take_events(&mut self.events);
    }
    self.events.clear();
    self.input = Input::default();
    self.failed = Some(code);
    code.into()
  }

  /// The keys of `change`, if it is its turn: first those of the handshake, then the
  /// 1-RTT keys, and nothing after them. quinn-proto takes them in that order without
  /// a look, and panics at a third time.
  ///
  /// Out of turn the change is dropped, and the session ends with it: what TLS has
  /// written behind it is for those keys, and must not go out under the old ones.
  fn install(&mut self, change: KeyChange) -> Option<crypto::Keys> {
    let keys = match change {
      KeyChange::Handshake { keys } if self.space == Space::Initial => {
        self.space = Space::Handshake;
        keys
      }
      // `next` before the keys go out: quinn-proto asks for the next ones while it
      // stores these, and takes `None` for a bug.
      KeyChange::OneRtt { keys, next } if self.space == Space::Handshake && self.next.is_none() => {
        self.next = Some(next);
        keys
      }
      _ => {
        DROPPED_KEYS.fetch_add(1, Ordering::Relaxed);
        fulmar_trace::error!("TLS changed its keys out of turn");
        let _ = self.fail(TransportErrorCode::INTERNAL_ERROR);
        return None;
      }
    };
    Some(packet_keys(keys))
  }

  /// Gives rustls `piece`, in which no message begins but at its start.
  fn read_piece(&mut self, piece: &[u8]) -> Result<(), TransportError> {
    // quinn-proto calls `write_handshake` when it has gone through all frames of a
    // packet. So a packet can hold a message of the next level behind the last one of
    // its own, for example EncryptedExtensions in an Initial packet, which nothing
    // protects. Octets that are left of a level when TLS has the keys of the next one
    // are a PROTOCOL_VIOLATION (RFC 9001 section 4.1.3). An honest peer sends nothing
    // behind a message that it needs an answer to.
    if self.is_ahead() {
      fulmar_trace::debug!("something came behind a handshake message that TLS has answered");
      return Err(self.fail(TransportErrorCode::PROTOCOL_VIOLATION));
    }
    if self.input.len().saturating_add(piece.len()) > MAX_INPUT {
      fulmar_trace::debug!(len = self.input.len(), "too much of a handshake waits");
      return Err(self.fail(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED));
    }
    let Some(conn) = &mut self.conn else {
      return Err(self.fail(TransportErrorCode::INTERNAL_ERROR));
    };

    self.input.append(piece);
    if let Err(error) = conn.read(&mut self.input, self.space) {
      fulmar_trace::debug!(error = %error, "TLS ended the connection");
      let code = error_code(&error);
      self.failure.set(error);
      return Err(self.fail(code));
    }
    conn.take_events(&mut self.events);
    // rustls gives the exporter once, and not before this.
    if self.exporter.is_none() && !conn.state().is_handshaking() {
      self.exporter = conn.take_exporter();
    }
    Ok(())
  }
}

impl crypto::Session for Session {
  fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> crypto::Keys {
    self.initial.keys(dst_cid, side)
  }

  /// A [`HandshakeData`], from the moment in which `read_handshake` says `true`.
  fn handshake_data(&self) -> Option<Box<dyn Any>> {
    let conn = self.conn.as_ref().filter(|_| self.told)?;
    let state = conn.state();
    Some(Box::new(HandshakeData {
      alpn: state
        .alpn_protocol()
        .map(|protocol| protocol.as_ref().to_vec()),
      server_name: match conn {
        Conn::Client(_) => None,
        Conn::Server(conn) => conn
          .side()
          .server_name()
          .map(|name| AsRef::<str>::as_ref(name).to_owned()),
      },
      suite: state
        .negotiated_cipher_suite()
        .map_or(0, |suite| suite.suite().0),
      resumed: matches!(
        state.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed | rustls::HandshakeKind::ResumedWithHelloRetryRequest)
      ),
      may_migrate: conn.peer_parameters().is_some_and(allow_migration),
      idle_timeout: conn.peer_parameters().and_then(idle_timeout),
    }))
  }

  /// [`PeerCertificates`], once the handshake is over.
  fn peer_identity(&self) -> Option<Box<dyn Any>> {
    let identity = self.conn.as_ref()?.state().peer_identity()?;
    let Identity::X509(chain) = &identity.identity else {
      return None;
    };
    let mut certificates = vec![chain.end_entity.clone()];
    certificates.extend(chain.intermediates.iter().cloned());
    Some(Box::new(PeerCertificates(certificates)))
  }

  /// quinn-proto then asks for the server's transport parameters at once, and panics if
  /// a client has none. So without them there is no early data.
  ///
  /// When the handshake is over and the 1-RTT keys are there, these are given no more
  /// (RFC 9001 section 4.9.3). A server has its own 1-RTT keys earlier, and quinn-proto
  /// asks it after that.
  fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
    if self.failed.is_some()
      || self.space == Space::ApplicationData
      || (self.side.is_client() && !matches!(self.transport_parameters(), Ok(Some(_))))
    {
      return None;
    }
    let keys = self.conn.as_ref()?.early_keys()?;
    Some((Box::new(Header(keys.header)), Box::new(Packet(keys.packet))))
  }

  /// Always `Some` on a client: quinn-proto panics otherwise.
  fn early_data_accepted(&self) -> Option<bool> {
    match &self.conn {
      Some(Conn::Client(conn)) => {
        Some(self.failed.is_none() && conn.side().is_early_data_accepted())
      }
      _ => self.side.is_client().then_some(false),
    }
  }

  fn is_handshaking(&self) -> bool {
    self
      .conn
      .as_ref()
      .is_none_or(|conn| conn.state().is_handshaking())
  }

  /// rustls gets one message at a time. It would go through all that `buf` has, and what
  /// stands behind the last message of a level would be read at that level if rustls did
  /// not look. So this is not left to rustls.
  fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
    if let Some(code) = self.failed {
      return Err(code.into());
    }
    let mut rest = buf;
    while !rest.is_empty() {
      let (piece, behind) = self.framing.split(rest);
      self.read_piece(piece)?;
      rest = behind;
    }
    // Once and no more: each time quinn-proto makes an event of it. And not when an error
    // takes its place, because `handshake_data` has nothing before this is said.
    let first = !self.told && self.conn.as_ref().is_some_and(Conn::is_settled);
    self.told |= first;
    Ok(first)
  }

  fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
    if let Some(code) = self.failed {
      return Err(code.into());
    }
    let Some(bytes) = self.conn.as_ref().and_then(Conn::peer_parameters) else {
      return Ok(None);
    };
    let bytes = if self.side.is_client() && self.is_handshaking() {
      Cow::Owned(without_greasing(bytes))
    } else {
      Cow::Borrowed(bytes)
    };
    // The side is that of the reader: a server refuses what only a server may send.
    match TransportParameters::read(self.side, &mut &*bytes) {
      Ok(params) => Ok(Some(params)),
      Err(error) => {
        fulmar_trace::debug!(error = %error, "bad transport parameters");
        Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR.into())
      }
    }
  }

  /// The messages up to the next change of keys, and the new keys. The messages belong
  /// to the level at which quinn-proto still is, so both go out in one call. What comes
  /// behind them belongs to the next one: quinn-proto asks again until nothing comes.
  fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
    if self.failed.is_some() {
      return None;
    }
    let mut keys = None;
    while keys.is_none()
      && let Some(event) = self.events.pop_front()
    {
      match event {
        QuicEvent::Message(message) => buf.extend_from_slice(&message),
        QuicEvent::KeyChange(change) => keys = Some(self.install(change)?),
        _ => {
          fulmar_trace::error!("TLS emitted an event that nobody knows");
          let _ = self.fail(TransportErrorCode::INTERNAL_ERROR);
          return None;
        }
      }
    }
    if !self.is_handshaking() {
      self.space = Space::ApplicationData;
    }
    keys
  }

  /// `Some` as soon as quinn-proto has 1-RTT keys, and for as long as it lives, also
  /// after an error: it panics otherwise.
  fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
    let keys = self.next.as_mut()?.next_packet_keys();
    Some(KeyPair {
      local: Box::new(Packet(keys.local)),
      remote: Box::new(Packet(keys.remote)),
    })
  }

  fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
    let Some((token, tag)) = payload.split_last_chunk() else {
      return false;
    };
    // Not in constant time: the tag is no secret from the one who sent it. Everybody can
    // make the right one, and it only shows who has seen our packet.
    self
      .initial
      .retry_tag(orig_dst_cid, header, token)
      .is_some_and(|expected| expected == *tag)
  }

  fn export_keying_material(
    &self,
    output: &mut [u8],
    label: &[u8],
    context: &[u8],
  ) -> Result<(), ExportKeyingMaterialError> {
    let exporter = self.exporter.as_ref().ok_or(ExportKeyingMaterialError)?;
    exporter
      .derive(label, Some(context), output)
      .map(|_| ())
      .map_err(|_| ExportKeyingMaterialError)
  }
}

impl fmt::Debug for Session {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Session")
      .field("side", &self.side)
      .field("space", &self.space)
      .field("is_handshaking", &self.is_handshaking())
      .field("input", &self.input.len())
      .field("events", &self.events.len())
      .field("failed", &self.failed)
      .finish_non_exhaustive()
  }
}

/// The code that tells the peer why we end the connection.
///
/// An error without an alert is a fault of ours, such as a random source that fails.
/// The text of an error can quote what the peer has sent, and stays with us.
fn error_code(error: &rustls::Error) -> TransportErrorCode {
  // Octets behind the last message of a level. rustls has an alert for them, and QUIC a
  // code of its own (RFC 9001 section 4.1.3).
  if let rustls::Error::PeerMisbehaved(PeerMisbehaved::KeyEpochWithPendingFragment) = error {
    return TransportErrorCode::PROTOCOL_VIOLATION;
  }
  match AlertDescription::try_from(error) {
    Ok(alert) => TransportErrorCode::crypto(alert.0),
    Err(()) => TransportErrorCode::INTERNAL_ERROR,
  }
}

/// How far the handshake message has come that is coming in. Each one has a type, three
/// octets for the length of its body, and the body (RFC 8446 section 4).
#[derive(Default)]
struct Framing {
  /// The octets of the header that have come, as one number.
  header: u32,
  /// How many these are.
  known: u8,
  /// How many octets of the body are still to come, once the header is whole.
  left: usize,
}

impl Framing {
  const HEADER: u8 = 4;

  /// Splits `octets`, the next ones, behind the message to which the first of them
  /// belongs. Nothing is behind it if it does not end in them.
  fn split<'o>(&mut self, octets: &'o [u8]) -> (&'o [u8], &'o [u8]) {
    let mut rest = octets;
    while self.known < Self::HEADER
      && let Some((octet, behind)) = rest.split_first()
    {
      self.header = (self.header << 8) | u32::from(*octet);
      self.known = self.known.saturating_add(1);
      self.left = (self.header & 0x00ff_ffff) as usize;
      rest = behind;
    }
    let body = self.left.min(rest.len());
    self.left = self.left.saturating_sub(body);
    let behind = rest.get(body..).unwrap_or_default();
    if self.known == Self::HEADER && self.left == 0 {
      *self = Self::default();
    }
    let end = octets.len().saturating_sub(behind.len());
    octets.split_at_checked(end).unwrap_or((octets, &[]))
  }
}

/// The handshake octets that rustls has not used up.
///
/// **It is one buffer for the whole session,** because rustls keeps offsets into it from
/// one call to the next. Octets are added at its end, and leave it through `discard`.
#[derive(Default)]
struct Input(Vec<u8>);

impl Input {
  fn len(&self) -> usize {
    self.0.len()
  }

  fn append(&mut self, bytes: &[u8]) {
    self.0.extend_from_slice(bytes);
  }
}

impl TlsInputBuffer for Input {
  fn slice_mut(&mut self) -> &mut [u8] {
    &mut self.0
  }

  fn discard(&mut self, num_bytes: usize) {
    self.0.drain(..num_bytes.min(self.0.len()));
    // An open connection hears from TLS once in an hour, if at all. It holds no memory
    // for that.
    if self.0.is_empty() {
      self.0 = Vec::new();
    }
  }

  // Both are about TLS over TCP.
  fn received_close_notify(&mut self) {}

  fn has_seen_eof(&self) -> bool {
    false
  }
}

/// What `Session::handshake_data` gives as `Any`.
pub(crate) struct HandshakeData {
  alpn: Option<Vec<u8>>,
  server_name: Option<String>,
  suite: u16,
  resumed: bool,
  may_migrate: bool,
  idle_timeout: Option<Duration>,
}

impl HandshakeData {
  /// The protocol that both sides have agreed on. `None`: neither has named one.
  #[allow(dead_code)] // for ALPN checks in later layers and the test harness
  pub(crate) fn alpn(&self) -> Option<&[u8]> {
    self.alpn.as_deref()
  }

  /// The host that a client has asked for. `None` on a client.
  pub(crate) fn server_name(&self) -> Option<&str> {
    self.server_name.as_deref()
  }

  /// The number of the cipher suite.
  pub(crate) fn suite(&self) -> u16 {
    self.suite
  }

  pub(crate) fn is_resumed(&self) -> bool {
    self.resumed
  }

  /// Whether the peer lets us change our own address. A client must not if this is
  /// `false` (RFC 9000 section 9).
  #[allow(dead_code)] // for client connection migration
  pub(crate) fn may_migrate(&self) -> bool {
    self.may_migrate
  }

  /// How long the peer keeps a connection on which nothing comes. `None`: it has set no limit.
  pub(crate) fn idle_timeout(&self) -> Option<Duration> {
    self.idle_timeout
  }
}

impl fmt::Debug for HandshakeData {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HandshakeData")
      .field("alpn", &self.alpn.as_ref().map(Vec::len))
      .field("server_name", &self.server_name.as_ref().map(String::len))
      .field("suite", &self.suite)
      .field("resumed", &self.resumed)
      .field("may_migrate", &self.may_migrate)
      .field("idle_timeout", &self.idle_timeout)
      .finish()
  }
}

/// Whether `parameters` are without `disable_active_migration` (RFC 9000 section 18.2).
/// quinn-proto reads it, and tells nobody.
///
/// Octets that cannot be read allow nothing.
fn allow_migration(mut parameters: &[u8]) -> bool {
  const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;

  while !parameters.is_empty() {
    match parameter(parameters) {
      Some((id, _, rest)) if id != DISABLE_ACTIVE_MIGRATION => parameters = rest,
      _ => return false,
    }
  }
  true
}

/// How long the peer keeps a connection on which nothing comes: `max_idle_timeout` of its
/// `parameters` (RFC 9000 section 18.2). `None`: it has set no limit, or the octets up to it
/// cannot be read. quinn-proto goes by it, and tells nobody.
fn idle_timeout(mut parameters: &[u8]) -> Option<Duration> {
  const MAX_IDLE_TIMEOUT: u64 = 0x01;

  while !parameters.is_empty() {
    let (id, value, rest) = parameter(parameters)?;
    if id == MAX_IDLE_TIMEOUT {
      let (_, millis) = h3_proto::varint::decode(value).ok()?;
      return (millis > 0).then(|| Duration::from_millis(millis));
    }
    parameters = rest;
  }
  None
}

/// What a client remembers of a server's `parameters`, without `grease_quic_bit`.
///
/// Before the server's own have come a client may clear the QUIC bit only if it has a token of that
/// server (RFC 9287 section 3.1). quinn-proto 0.11.19 clears it in half of its first packets as
/// soon as it finds the parameter here, and a server that keeps to the RFC drops those.
fn without_greasing(mut parameters: &[u8]) -> Vec<u8> {
  const GREASE_QUIC_BIT: u64 = 0x2ab2;

  let mut kept = Vec::with_capacity(parameters.len());
  while let Some((id, value, rest)) = parameter(parameters) {
    if id != GREASE_QUIC_BIT || !value.is_empty() {
      let len = parameters.len().saturating_sub(rest.len());
      kept.extend_from_slice(parameters.get(..len).unwrap_or_default());
    }
    parameters = rest;
  }
  // Nothing, or what quinn-proto cannot read either.
  kept.extend_from_slice(parameters);
  kept
}

/// The identifier of the first of `parameters`, its value, and what comes behind it.
fn parameter(parameters: &[u8]) -> Option<(u64, &[u8], &[u8])> {
  let (used, id) = h3_proto::varint::decode(parameters).ok()?;
  let rest = parameters.get(used..)?;
  let (used, len) = h3_proto::varint::decode(rest).ok()?;
  let len = usize::try_from(len).ok()?;
  let (value, rest) = rest.get(used..)?.split_at_checked(len)?;
  Some((id, value, rest))
}

/// What `Session::peer_identity` gives as `Any`: the peer's certificates, its own first.
pub(crate) struct PeerCertificates(pub(crate) Vec<CertificateDer<'static>>);

impl fmt::Debug for PeerCertificates {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let lengths: Vec<_> = self.0.iter().map(|certificate| certificate.len()).collect();
    f.debug_tuple("PeerCertificates").field(&lengths).finish()
  }
}

/// rustls's keys as quinn-proto takes them.
fn packet_keys(keys: quic::Keys) -> crypto::Keys {
  crypto::Keys {
    header: KeyPair {
      local: Box::new(Header(keys.local.header)),
      remote: Box::new(Header(keys.remote.header)),
    },
    packet: KeyPair {
      local: Box::new(Packet(keys.local.packet)),
      remote: Box::new(Packet(keys.remote.packet)),
    },
  }
}

/// Overwrites `packet` from `start` on with zeros, because it could not be protected.
///
/// quinn-proto sends it in any case. The peer finds that it cannot be decrypted and
/// drops it, and quinn-proto sends its frames again. What lies before `start` stays, so
/// that the peer finds the next packet of the same datagram.
fn overwrite(packet: &mut [u8], start: usize) {
  if let Some(rest) = packet.get_mut(start..) {
    rest.fill(0);
  }
  FAILED_SEALS.fetch_add(1, Ordering::Relaxed);
  fulmar_trace::error!("a packet could not be encrypted, and is sent as zeros");
}

/// `quinn_proto::crypto::HeaderKey`.
struct Header(Box<dyn quic::HeaderProtectionKey>);

impl Header {
  /// What header protection works on (RFC 9001 section 5.4): the sample, the first octet,
  /// and the packet number. `None`: `packet` is too short for that.
  fn parts<'p>(
    &self,
    pn_offset: usize,
    packet: &'p mut [u8],
  ) -> Option<(&'p [u8], &'p mut u8, &'p mut [u8])> {
    // The packet number counts as 4 octets, its longest form, whatever it has.
    let (head, rest) = packet.split_at_mut_checked(pn_offset.checked_add(4)?)?;
    let sample = rest.get(..self.0.sample_len())?;
    let (first, head) = head.split_first_mut()?;
    let number = head.get_mut(pn_offset.checked_sub(1)?..)?;
    Some((sample, first, number))
  }
}

impl crypto::HeaderKey for Header {
  fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
    // Without a sample nothing changes, and then the packet cannot be decrypted.
    if let Some((sample, first, number)) = self.parts(pn_offset, packet) {
      let _ = self.0.decrypt_in_place(sample, first, number);
    }
  }

  fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
    let done = self
      .parts(pn_offset, packet)
      .is_some_and(|(sample, first, number)| {
        self.0.encrypt_in_place(sample, first, number).is_ok()
      });
    if !done {
      overwrite(packet, pn_offset);
    }
  }

  fn sample_size(&self) -> usize {
    self.0.sample_len()
  }
}

impl fmt::Debug for Header {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Header(..)")
  }
}

/// `quinn_proto::crypto::PacketKey`.
struct Packet(Box<dyn quic::PacketKey>);

impl Packet {
  /// Encrypts what lies between the header and the place for the tag, and writes the tag.
  /// `None`: it did not, and the payload can be anything, also what it was.
  fn seal(&self, number: u64, packet: &mut [u8], header_len: usize) -> Option<()> {
    let (header, rest) = packet.split_at_mut_checked(header_len)?;
    let payload_len = rest.len().checked_sub(self.0.tag_len())?;
    let (payload, place) = rest.split_at_mut_checked(payload_len)?;
    let tag = self
      .0
      .encrypt_in_place(number, header, payload, None)
      .ok()?;
    let tag: &[u8] = tag.as_ref();
    if tag.len() != place.len() {
      return None;
    }
    place.copy_from_slice(tag);
    Some(())
  }
}

impl crypto::PacketKey for Packet {
  fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
    if self.seal(packet, buf, header_len).is_none() {
      overwrite(buf, header_len);
    }
  }

  fn decrypt(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
    let len = self
      .0
      .decrypt_in_place(packet, header, payload, None)
      .map_err(|_| CryptoError)?
      .len();
    // Without the tag: quinn-proto reads as frames whatever is left.
    payload.truncate(len);
    Ok(())
  }

  fn tag_len(&self) -> usize {
    self.0.tag_len()
  }

  fn confidentiality_limit(&self) -> u64 {
    self.0.confidentiality_limit()
  }

  fn integrity_limit(&self) -> u64 {
    self.0.integrity_limit()
  }
}

impl fmt::Debug for Packet {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Packet(..)")
  }
}

impl crypto::HmacKey for ResetKey {
  fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
    for (to, from) in signature_out.iter_mut().zip(ResetKey::sign(self, data)) {
      *to = from;
    }
  }

  fn signature_len(&self) -> usize {
    Self::LEN
  }

  fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    ResetKey::verify(self, data, signature)
      .then_some(())
      .ok_or(CryptoError)
  }
}

#[cfg(test)]
mod tests;
