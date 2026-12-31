//! Options, limits, and admission control for HTTP/3 endpoints.

use crate::{engine::keys::Secret, quic::Incoming};
use core::{fmt, time::Duration};
use fulmar_proto::Timeouts;
use fulmar_tls::rustls;
use std::{
  net::{IpAddr, SocketAddr},
  sync::Arc,
};

/// Placeholder printed by [`ServerOptions`]'s [`fmt::Debug`] so secret material never appears.
struct Redacted;

impl fmt::Debug for Redacted {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("..")
  }
}

/// Configuration options for a client HTTP/3 endpoint, validated by
/// [`engine::ClientConfig::new`](crate::engine::ClientConfig::new).
#[derive(Clone)]
pub struct ClientOptions {
  pub(crate) tls: Option<Arc<rustls::ClientConfig>>,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) keep_alive: Option<Duration>,
  pub(crate) local_address: Option<IpAddr>,
  pub(crate) early_data: bool,
  pub(crate) rng_seed: Option<[u8; 32]>,
  pub(crate) isolate_panics: bool,
  #[cfg(feature = "__interop")]
  pub(crate) no_mtu_probes: bool,
  #[cfg(test)]
  pub(crate) max_core_events: Option<usize>,
}

/// Without TLS: `H3` takes that of its `DialOptions`. [`ClientConfig::new`](crate::engine::ClientConfig::new)
/// refuses it by the name `tls`.
impl Default for ClientOptions {
  fn default() -> Self {
    Self {
      tls: None,
      limits: Limits::client(),
      timeouts: Timeouts::client(),
      keep_alive: Some(Duration::from_secs(15)),
      local_address: None,
      early_data: false,
      rng_seed: None,
      isolate_panics: true,
      #[cfg(feature = "__interop")]
      no_mtu_probes: false,
      #[cfg(test)]
      max_core_events: None,
    }
  }
}

impl ClientOptions {
  /// Creates client options with `tls` and the default client [`Limits`] and [`Timeouts`].
  pub fn new(tls: Arc<rustls::ClientConfig>) -> Self {
    Self {
      tls: Some(tls),
      ..Self::default()
    }
  }

  /// Replaces the connection and flow-control [`Limits`].
  #[must_use]
  pub fn with_limits(mut self, limits: Limits) -> Self {
    self.limits = limits;
    self
  }

  /// Replaces the protocol [`Timeouts`].
  #[must_use]
  pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.timeouts = timeouts;
    self
  }

  /// Sets how often the client sends a QUIC `PING` while an exchange has an open half and nothing
  /// has been heard from the peer (RFC 9114 §5.1). Defaults to 15 s; `None` disables pings.
  #[must_use]
  pub fn with_keep_alive(mut self, every: Option<Duration>) -> Self {
    self.keep_alive = every;
    self
  }

  /// Sets the local IP address that the client UDP socket binds to.
  #[must_use]
  pub fn with_local_address(mut self, address: IpAddr) -> Self {
    self.local_address = Some(address);
    self
  }

  /// Lets a connection to a server that is known send early data, for the requests that are
  /// [marked for it](fulmar_proto::Request::with_early_data) and for no other. Off by default.
  ///
  /// It takes a ticket of an earlier connection over the same TLS configuration, from a server that
  /// allows it. **Early data can be recorded by anybody on the path, and sent again.**
  #[must_use]
  pub fn with_early_data(mut self, yes: bool) -> Self {
    self.early_data = yes;
    self
  }

  /// Returns the configured [`Limits`].
  pub const fn limits(&self) -> Limits {
    self.limits
  }

  /// Returns the configured [`Timeouts`].
  pub const fn timeouts(&self) -> Timeouts {
    self.timeouts
  }

  /// Returns the active keep-alive `PING` interval, if enabled.
  pub const fn keep_alive(&self) -> Option<Duration> {
    self.keep_alive
  }

  /// Returns the configured local bind IP address, if any.
  pub const fn local_address(&self) -> Option<IpAddr> {
    self.local_address
  }

  /// Returns whether marked requests may go out in early data.
  pub const fn early_data(&self) -> bool {
    self.early_data
  }

  /// Sends no probes for the path's MTU. For interop testing only.
  #[cfg(feature = "__interop")]
  #[doc(hidden)]
  #[must_use]
  pub fn without_mtu_probes(mut self) -> Self {
    self.no_mtu_probes = true;
    self
  }

  /// Returns the TLS client configuration, if explicitly set.
  pub fn tls(&self) -> Option<&Arc<rustls::ClientConfig>> {
    self.tls.as_ref()
  }

  /// Sets a deterministic seed for QUIC and connection-ID randomness. For tests only.
  #[cfg(any(test, feature = "__test-harness"))]
  #[doc(hidden)]
  #[must_use]
  pub fn rng_seed(mut self, seed: [u8; 32]) -> Self {
    self.rng_seed = Some(seed);
    self
  }

  /// Controls whether panics in QUIC calls are isolated per connection. For tests and fuzzing.
  #[cfg(any(test, feature = "__test-harness"))]
  #[doc(hidden)]
  #[must_use]
  pub fn isolate_panics(mut self, isolate: bool) -> Self {
    self.isolate_panics = isolate;
    self
  }
}

impl fmt::Debug for ClientOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientOptions")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("keep_alive", &self.keep_alive)
      .field("local_address", &self.local_address)
      .field("early_data", &self.early_data)
      .finish_non_exhaustive()
  }
}

/// What a server does with early data: what a client sends before its handshake is over.
///
/// **Anybody on the path can record it, and send it again.** The server takes the early data of one
/// ticket once. But the copy can be the first to come. Then the client sends its request again, and
/// the application sees it twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum EarlyData {
  /// Its tickets allow none, and what comes all the same is not decrypted.
  #[default]
  Refuse,
  /// A request with a safe method and without a body may be given out before the handshake is over,
  /// and its `is_early()` says so. The application may answer 425 (Too Early). Any other request
  /// waits until the handshake is over.
  ///
  /// **If several processes share a session store its `take` has to be atomic, and their options
  /// equal.** Otherwise two of them take the same request.
  SafeOnly,
}

/// Configuration options for a server HTTP/3 endpoint, validated by
/// [`engine::ServerConfig::new`](crate::engine::ServerConfig::new).
#[derive(Clone)]
pub struct ServerOptions {
  pub(crate) tls: Arc<rustls::ServerConfig>,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) admission: Option<Arc<dyn Admission>>,
  pub(crate) secret: Option<Arc<Secret>>,
  pub(crate) stateless_resets: Option<bool>,
  pub(crate) session_memory: Option<usize>,
  pub(crate) extended_connect: bool,
  pub(crate) early_data: EarlyData,
  pub(crate) rng_seed: Option<[u8; 32]>,
  pub(crate) isolate_panics: bool,
  #[cfg(test)]
  pub(crate) max_core_events: Option<usize>,
}

/// Default number of TLS sessions remembered per server for resumption.
const DEFAULT_SESSION_MEMORY: usize = 10_240;

impl ServerOptions {
  /// Creates server options with `tls` and the default server [`Limits`] and [`Timeouts`].
  pub fn new(tls: Arc<rustls::ServerConfig>) -> Self {
    Self {
      tls,
      limits: Limits::server(),
      timeouts: Timeouts::server(),
      admission: None,
      secret: None,
      stateless_resets: None,
      session_memory: Some(DEFAULT_SESSION_MEMORY),
      extended_connect: false,
      early_data: EarlyData::Refuse,
      rng_seed: None,
      isolate_panics: true,
      #[cfg(test)]
      max_core_events: None,
    }
  }

  /// Replaces the connection and flow-control [`Limits`].
  #[must_use]
  pub fn with_limits(mut self, limits: Limits) -> Self {
    self.limits = limits;
    self
  }

  /// Replaces the protocol [`Timeouts`].
  #[must_use]
  pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.timeouts = timeouts;
    self
  }

  /// Sets the [`Admission`] policy consulted for incoming connection attempts.
  #[must_use]
  pub fn with_admission(mut self, admission: impl Admission + 'static) -> Self {
    self.admission = Some(Arc::new(admission));
    self
  }

  /// Sets the 32-byte secret used to derive connection-ID signing and stateless-reset keys.
  ///
  /// Per RFC 9000 §21.11, servers must not generate a stateless reset while a connection with the
  /// corresponding connection ID could still be active on any endpoint using the same static key.
  ///
  /// When a secret is configured with this method, stateless resets are disabled by default so
  /// that rolling restarts sharing a secret do not terminate live connections on an older process.
  /// Call [`with_stateless_resets(true)`](Self::with_stateless_resets) only once every other
  /// process that used this secret has stopped.
  #[must_use]
  pub fn with_secret(mut self, secret: [u8; 32]) -> Self {
    self.secret = Some(Arc::new(Secret::from_bytes(secret)));
    self
  }

  /// Explicitly enables or disables sending QUIC stateless resets for unrecognized short-header
  /// packets carrying a valid connection ID.
  ///
  /// With a random secret, resets are enabled by default. With [`with_secret`](Self::with_secret),
  /// resets are disabled unless this is set to `true`.
  #[must_use]
  pub fn with_stateless_resets(mut self, enabled: bool) -> Self {
    self.stateless_resets = Some(enabled);
    self
  }

  /// How many TLS sessions are remembered, to be taken up again: `Some(10_240)` by default, in a
  /// memory of this server alone, which takes the place of the one in the TLS configuration.
  /// `None` leaves that one, for a store that several servers share.
  ///
  /// A configuration that keeps no sessions keeps none here either. `Some(0)` and values above
  /// `1_048_576` are refused by [`engine::ServerConfig::new`](crate::engine::ServerConfig::new)
  /// under the name `session_memory`.
  #[must_use]
  pub fn with_session_memory(mut self, sessions: Option<usize>) -> Self {
    self.session_memory = sessions;
    self
  }

  /// Enables or disables advertising `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3) on
  /// incoming HTTP/3 connections.
  ///
  /// Defaults to `false`. When disabled, incoming extended `CONNECT` requests carrying a
  /// `:protocol` pseudo-header are rejected as malformed (`H3_MESSAGE_ERROR`) and never reach the
  /// application. Plain `CONNECT` requests are always delivered.
  #[must_use]
  pub fn with_extended_connect(mut self, offer: bool) -> Self {
    self.extended_connect = offer;
    self
  }

  /// Sets what is done with early data: [`EarlyData::Refuse`] by default.
  ///
  /// With [`EarlyData::SafeOnly`] the server remembers its tickets itself, and a ticketer of the TLS
  /// configuration is not used. A configuration that keeps no sessions is refused by
  /// [`engine::ServerConfig::new`](crate::engine::ServerConfig::new) under the name `early_data`.
  #[must_use]
  pub fn with_early_data(mut self, what: EarlyData) -> Self {
    self.early_data = what;
    self
  }

  /// Returns the configured [`Limits`].
  pub const fn limits(&self) -> Limits {
    self.limits
  }

  /// Returns the configured [`Timeouts`].
  pub const fn timeouts(&self) -> Timeouts {
    self.timeouts
  }

  /// Returns the TLS server configuration.
  pub fn tls(&self) -> &Arc<rustls::ServerConfig> {
    &self.tls
  }

  /// Returns whether stateless resets will be emitted for unrecognized valid connection IDs.
  pub fn stateless_resets(&self) -> bool {
    self.stateless_resets.unwrap_or(self.secret.is_none())
  }

  /// Returns how many TLS sessions are remembered in this server's own session memory, if any.
  pub const fn session_memory(&self) -> Option<usize> {
    self.session_memory
  }

  /// Returns whether `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3) is advertised to peers.
  pub const fn extended_connect(&self) -> bool {
    self.extended_connect
  }

  /// Returns what is done with early data.
  pub const fn early_data(&self) -> EarlyData {
    self.early_data
  }

  /// Sets a deterministic seed for QUIC and connection-ID randomness. For tests only.
  #[cfg(any(test, feature = "__test-harness"))]
  #[doc(hidden)]
  #[must_use]
  pub fn rng_seed(mut self, seed: [u8; 32]) -> Self {
    self.rng_seed = Some(seed);
    self
  }

  /// Controls whether panics in QUIC calls are isolated per connection. For tests and fuzzing.
  #[cfg(any(test, feature = "__test-harness"))]
  #[doc(hidden)]
  #[must_use]
  pub fn isolate_panics(mut self, isolate: bool) -> Self {
    self.isolate_panics = isolate;
    self
  }

  #[cfg(test)]
  #[must_use]
  pub(crate) fn test_max_core_events(mut self, places: usize) -> Self {
    self.max_core_events = Some(places);
    self
  }
}

impl fmt::Debug for ServerOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerOptions")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("has_admission", &self.admission.is_some())
      .field("secret", &Redacted)
      .field("stateless_resets", &self.stateless_resets())
      .field("session_memory", &self.session_memory)
      .field("extended_connect", &self.extended_connect)
      .field("early_data", &self.early_data)
      .finish_non_exhaustive()
  }
}

/// Connection, stream, and flow-control limits for an HTTP/3 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
  common: fulmar_proto::Limits,
  max_connections: usize,
  max_handshakes: usize,
  max_request_streams: u32,
  max_uni_streams: u32,
  stream_window: u64,
  connection_window: u64,
  send_window: u64,
  body_buffer: usize,
  max_queued: usize,
  qpack_table: usize,
  qpack_blocked: u64,
}

impl Limits {
  /// Default limits for a client endpoint.
  pub const fn client() -> Self {
    Self {
      common: fulmar_proto::Limits::client(),
      max_connections: 65_536,
      max_handshakes: 4_096,
      max_request_streams: 0,
      max_uni_streams: 8,
      stream_window: 4_194_304,
      connection_window: 16_777_216,
      send_window: 8_388_608,
      body_buffer: 256 * 1024,
      max_queued: 1_024,
      qpack_table: 0,
      qpack_blocked: 0,
    }
  }

  /// Default limits for a server endpoint.
  pub const fn server() -> Self {
    Self {
      common: fulmar_proto::Limits::server(),
      max_connections: 65_536,
      max_handshakes: 4_096,
      max_request_streams: 100,
      max_uni_streams: 8,
      stream_window: 524_288,
      connection_window: 2_097_152,
      send_window: 4_194_304,
      body_buffer: 64 * 1024,
      max_queued: 0,
      qpack_table: 0,
      qpack_blocked: 0,
    }
  }

  /// Shared HTTP message limits.
  pub const fn common(&self) -> fulmar_proto::Limits {
    self.common
  }

  /// Sets [`common`](Self::common).
  #[must_use]
  pub const fn with_common(mut self, value: fulmar_proto::Limits) -> Self {
    self.common = value;
    self
  }

  /// Maximum concurrent connections held by one engine.
  pub const fn max_connections(&self) -> usize {
    self.max_connections
  }

  /// Sets [`max_connections`](Self::max_connections). Must be nonzero.
  #[must_use]
  pub const fn with_max_connections(mut self, value: usize) -> Self {
    self.max_connections = value;
    self
  }

  /// Maximum concurrent handshakes in progress in one engine.
  pub const fn max_handshakes(&self) -> usize {
    self.max_handshakes
  }

  /// Sets [`max_handshakes`](Self::max_handshakes). Must be nonzero.
  #[must_use]
  pub const fn with_max_handshakes(mut self, value: usize) -> Self {
    self.max_handshakes = value;
    self
  }

  /// Maximum concurrent peer-initiated bidirectional request streams per connection.
  pub const fn max_request_streams(&self) -> u32 {
    self.max_request_streams
  }

  /// Sets [`max_request_streams`](Self::max_request_streams).
  #[must_use]
  pub const fn with_max_request_streams(mut self, value: u32) -> Self {
    self.max_request_streams = value;
    self
  }

  /// Maximum concurrent peer-initiated unidirectional streams per connection.
  pub const fn max_uni_streams(&self) -> u32 {
    self.max_uni_streams
  }

  /// Sets [`max_uni_streams`](Self::max_uni_streams).
  #[must_use]
  pub const fn with_max_uni_streams(mut self, value: u32) -> Self {
    self.max_uni_streams = value;
    self
  }

  /// Per-stream QUIC receive window in octets. Must fit in a 62-bit QUIC variable-length integer.
  pub const fn stream_window(&self) -> u64 {
    self.stream_window
  }

  /// Sets [`stream_window`](Self::stream_window).
  #[must_use]
  pub const fn with_stream_window(mut self, value: u64) -> Self {
    self.stream_window = value;
    self
  }

  /// Connection-wide QUIC receive window in octets. Must fit in a 62-bit QUIC variable-length
  /// integer.
  pub const fn connection_window(&self) -> u64 {
    self.connection_window
  }

  /// Sets [`connection_window`](Self::connection_window).
  #[must_use]
  pub const fn with_connection_window(mut self, value: u64) -> Self {
    self.connection_window = value;
    self
  }

  /// Connection-wide QUIC send window in octets. Must fit in a 62-bit QUIC variable-length
  /// integer.
  pub const fn send_window(&self) -> u64 {
    self.send_window
  }

  /// Sets [`send_window`](Self::send_window).
  #[must_use]
  pub const fn with_send_window(mut self, value: u64) -> Self {
    self.send_window = value;
    self
  }

  /// Maximum unread body octets buffered per stream between the owner and the reader.
  ///
  /// Defaults to 256 KiB for a client and 64 KiB for a server.
  pub const fn body_buffer(&self) -> usize {
    self.body_buffer
  }

  /// Sets [`body_buffer`](Self::body_buffer).
  #[must_use]
  pub const fn with_body_buffer(mut self, octets: usize) -> Self {
    self.body_buffer = octets;
    self
  }

  /// Maximum queued client requests waiting for a bidirectional stream ID on one connection.
  pub const fn max_queued(&self) -> usize {
    self.max_queued
  }

  /// Sets [`max_queued`](Self::max_queued).
  #[must_use]
  pub const fn with_max_queued(mut self, value: usize) -> Self {
    self.max_queued = value;
    self
  }

  /// Configures QPACK dynamic table capacity (at most 65,536 octets) and maximum blocked streams
  /// (at most 256). Both default to `0` (dynamic table disabled).
  #[must_use]
  pub const fn with_qpack(mut self, table: usize, blocked: u64) -> Self {
    self.qpack_table = table;
    self.qpack_blocked = blocked;
    self
  }

  /// QPACK dynamic table capacity in octets.
  pub const fn qpack_table(&self) -> usize {
    self.qpack_table
  }

  /// Maximum QPACK blocked streams advertised to the peer.
  pub const fn qpack_blocked(&self) -> u64 {
    self.qpack_blocked
  }
}

/// Decides about each new connection attempt, before any work is done for it.
pub trait Admission: Send + Sync {
  /// Returns how the server should handle `attempt`.
  fn decide(&self, attempt: &Attempt<'_>) -> Admit;
}

impl<F> Admission for F
where
  F: Fn(&Attempt<'_>) -> Admit + Send + Sync,
{
  fn decide(&self, attempt: &Attempt<'_>) -> Admit {
    self(attempt)
  }
}

/// Details of an incoming QUIC connection attempt presented to [`Admission::decide`].
pub struct Attempt<'a> {
  incoming: &'a Incoming,
  handshakes: usize,
  connections: usize,
}

impl<'a> Attempt<'a> {
  pub(crate) fn new(incoming: &'a Incoming, handshakes: usize, connections: usize) -> Self {
    Self {
      incoming,
      handshakes,
      connections,
    }
  }

  /// Remote socket address of the peer initiating the connection.
  pub fn remote(&self) -> SocketAddr {
    self.incoming.remote_address()
  }

  /// Whether the peer's address has already been validated (for example, via a Retry token).
  pub fn is_validated(&self) -> bool {
    self.incoming.remote_address_validated()
  }

  /// Number of handshakes currently in progress on this engine.
  pub const fn handshakes(&self) -> usize {
    self.handshakes
  }

  /// Total number of connections currently open or handshaking on this engine.
  pub const fn connections(&self) -> usize {
    self.connections
  }
}

impl fmt::Debug for Attempt<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Attempt")
      .field("is_validated", &self.is_validated())
      .field("handshakes", &self.handshakes)
      .field("connections", &self.connections)
      .finish_non_exhaustive()
  }
}

/// Admission decision for a new incoming connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
  /// Accept the attempt and start a TLS handshake.
  Accept,
  /// Send a stateless QUIC Retry packet to validate the peer's address.
  Retry,
  /// Send a `CONNECTION_REFUSED` close packet and drop the attempt.
  Refuse,
  /// Silently discard the attempt without sending any response.
  Ignore,
}
