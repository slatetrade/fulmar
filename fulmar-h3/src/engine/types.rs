//! Public value types for [`crate::engine`].

use crate::quic::{
  Connection, EcnCodepoint, QuicTransmit,
  tls::{HandshakeData, PeerCertificates},
};
use core::{fmt, time::Duration};
use fulmar_proto::{Bytes, Error, TlsInfo, TlsVersion};
use std::net::{IpAddr, SocketAddr};

/// Generational handle identifying one connection inside an [`Engine`](crate::engine::Engine).
///
/// An old `ConnId` whose connection has closed names nothing, even after its slot index is reused.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId {
  pub(crate) index: usize,
  pub(crate) generation: u64,
}

impl fmt::Debug for ConnId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("ConnId(..)")
  }
}

/// Identifier of one server shard (`0..=255`), embedded masked inside server connection IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShardId(u8);

impl ShardId {
  /// Creates a shard identifier.
  pub const fn new(id: u8) -> Self {
    Self(id)
  }

  /// Returns the numeric shard identifier.
  pub const fn get(self) -> u8 {
    self.0
  }
}

/// Metadata accompanying a received UDP datagram (or GRO batch) passed to
/// [`Engine::handle_datagrams`](crate::engine::Engine::handle_datagrams).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecvMeta {
  remote: SocketAddr,
  local_ip: Option<IpAddr>,
  ecn: Option<Ecn>,
  stride: usize,
  forwarded: bool,
}

impl RecvMeta {
  /// Creates receive metadata for a datagram arriving from `remote`.
  pub const fn new(remote: SocketAddr) -> Self {
    Self {
      remote,
      local_ip: None,
      ecn: None,
      stride: 0,
      forwarded: false,
    }
  }

  /// Sets the local destination IP address reported by the socket.
  #[must_use]
  pub const fn with_local_ip(mut self, local_ip: IpAddr) -> Self {
    self.local_ip = Some(local_ip);
    self
  }

  /// Sets the ECN codepoint received on the datagram.
  #[must_use]
  pub const fn with_ecn(mut self, ecn: Ecn) -> Self {
    self.ecn = Some(ecn);
    self
  }

  /// Sets the GRO segment stride in octets (`0` means the buffer is a single datagram).
  #[must_use]
  pub const fn with_stride(mut self, stride: usize) -> Self {
    self.stride = stride;
    self
  }

  /// Marks whether this datagram was already forwarded from another server shard.
  #[must_use]
  pub const fn with_forwarded(mut self, forwarded: bool) -> Self {
    self.forwarded = forwarded;
    self
  }

  /// Remote socket address that sent the datagram.
  pub const fn remote(&self) -> SocketAddr {
    self.remote
  }

  /// Local destination IP address, if reported by the socket.
  pub const fn local_ip(&self) -> Option<IpAddr> {
    self.local_ip
  }

  /// Received ECN codepoint, if any.
  pub const fn ecn(&self) -> Option<Ecn> {
    self.ecn
  }

  /// GRO segment stride (`0` for a single datagram).
  pub const fn stride(&self) -> usize {
    self.stride
  }

  /// Whether the datagram has already been forwarded from another shard.
  pub const fn is_forwarded(&self) -> bool {
    self.forwarded
  }
}

impl fmt::Debug for RecvMeta {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RecvMeta")
      .field("has_local_ip", &self.local_ip.is_some())
      .field("ecn", &self.ecn)
      .field("stride", &self.stride)
      .field("is_forwarded", &self.forwarded)
      .finish_non_exhaustive()
  }
}

/// Metadata describing an outbound datagram (or GSO batch) written into `out` by
/// [`Engine::poll_transmit`](crate::engine::Engine::poll_transmit).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Transmit {
  destination: SocketAddr,
  source_ip: Option<IpAddr>,
  ecn: Option<Ecn>,
  size: usize,
  segment_size: Option<usize>,
}

impl Transmit {
  pub(crate) fn from_quic(t: QuicTransmit) -> Self {
    Self {
      destination: t.destination,
      source_ip: t.src_ip,
      ecn: t.ecn.map(Ecn::from_quic),
      size: t.size,
      segment_size: t.segment_size,
    }
  }

  /// Destination peer socket address.
  pub const fn destination(&self) -> SocketAddr {
    self.destination
  }

  /// Source IP address to bind the outgoing packet to, if known.
  pub const fn source_ip(&self) -> Option<IpAddr> {
    self.source_ip
  }

  /// ECN codepoint to mark on the outgoing packet, if any.
  pub const fn ecn(&self) -> Option<Ecn> {
    self.ecn
  }

  /// Total number of octets written to `out`.
  pub const fn size(&self) -> usize {
    self.size
  }

  /// Per-datagram GSO segment size when multiple datagrams were batched into `out`.
  pub const fn segment_size(&self) -> Option<usize> {
    self.segment_size
  }
}

impl fmt::Debug for Transmit {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Transmit")
      .field("has_source_ip", &self.source_ip.is_some())
      .field("ecn", &self.ecn)
      .field("size", &self.size)
      .field("segment_size", &self.segment_size)
      .finish_non_exhaustive()
  }
}

/// Explicit Congestion Notification codepoint (RFC 3168).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecn {
  /// ECN-Capable Transport `ECT(0)`.
  Ect0,
  /// ECN-Capable Transport `ECT(1)`.
  Ect1,
  /// Congestion Experienced (`CE`).
  Ce,
}

impl Ecn {
  pub(crate) const fn to_quic(self) -> EcnCodepoint {
    match self {
      Self::Ect0 => EcnCodepoint::Ect0,
      Self::Ect1 => EcnCodepoint::Ect1,
      Self::Ce => EcnCodepoint::Ce,
    }
  }

  pub(crate) const fn from_quic(code: EcnCodepoint) -> Self {
    match code {
      EcnCodepoint::Ect0 => Self::Ect0,
      EcnCodepoint::Ect1 => Self::Ect1,
      EcnCodepoint::Ce => Self::Ce,
    }
  }
}

/// Origin of a path-unreachable signal passed to
/// [`Engine::handle_unreachable`](crate::engine::Engine::handle_unreachable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unreachable {
  /// Local routing or socket send error (`ENETUNREACH`, `EHOSTUNREACH`, `EADDRNOTAVAIL`, `EPERM`).
  Local,
  /// ICMP port/destination unreachable reported on a connected client socket (`ECONNREFUSED`).
  Icmp,
}

/// Lifecycle stage of a connection inside an [`Engine`](crate::engine::Engine).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
  /// QUIC and TLS handshake in progress.
  Handshake,
  /// Handshake complete and connection open.
  Open,
  /// Graceful shutdown in progress.
  Draining,
  /// Closing and waiting for QUIC drain.
  Closing,
  /// Connection is gone or the handle does not name a live connection.
  Closed,
}

/// Read-only snapshot of a live connection returned by
/// [`Engine::info`](crate::engine::Engine::info).
pub struct ConnView<'a> {
  pub(crate) quic: &'a Connection,
  pub(crate) stage: Stage,
  pub(crate) was_connected: bool,
}

impl ConnView<'_> {
  /// Peer socket address for this connection.
  pub fn remote(&self) -> SocketAddr {
    self.quic.remote_address()
  }

  /// Local IP address observed when this connection was established, if known.
  pub fn local_ip(&self) -> Option<IpAddr> {
    self.quic.local_ip()
  }

  /// Current smoothed round-trip time estimate.
  pub fn rtt(&self) -> Duration {
    self.quic.rtt()
  }

  /// Negotiated TLS details. Returns `None` until [`Event::Connected`] has been reached.
  ///
  /// When `certificates` is `true`, includes the peer's DER-encoded certificate chain.
  pub fn tls(&self, certificates: bool) -> Option<TlsInfo> {
    if !self.was_connected {
      return None;
    }
    let session = self.quic.crypto_session();
    let data = session.handshake_data()?.downcast::<HandshakeData>().ok()?;
    let mut info = TlsInfo::new(TlsVersion::Tls13, data.suite()).with_resumed(data.is_resumed());
    if let Some(name) = data.server_name() {
      info = info.with_server_name(name);
    }
    if certificates
      && let Some(identity) = session.peer_identity()
      && let Ok(certs) = identity.downcast::<PeerCertificates>()
    {
      info = info.with_peer_certificates(
        certs
          .0
          .into_iter()
          .map(|cert| Bytes::from(cert.as_ref().to_vec())),
      );
    }
    Some(info)
  }
}

impl fmt::Debug for ConnView<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ConnView")
      .field("stage", &self.stage)
      .field("rtt", &self.rtt())
      .field("has_local_ip", &self.local_ip().is_some())
      .field("has_tls", &self.was_connected)
      .finish_non_exhaustive()
  }
}

/// Counters maintained by an [`Engine`](crate::engine::Engine).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
  pub(crate) datagrams_in: u64,
  pub(crate) datagrams_out: u64,
  pub(crate) bytes_in: u64,
  pub(crate) bytes_out: u64,
  pub(crate) connections: u64,
  pub(crate) accepted: u64,
  pub(crate) retried: u64,
  pub(crate) refused: u64,
  pub(crate) ignored: u64,
  pub(crate) handshakes_failed: u64,
  pub(crate) foreign: u64,
  pub(crate) foreign_dropped: u64,
  pub(crate) answers_dropped: u64,
  pub(crate) panics: u64,
  pub(crate) endpoint_panics: u64,
  pub(crate) unreachable: u64,
  pub(crate) resets_withheld: u64,
}

impl Stats {
  /// Individual UDP datagrams processed by `handle_datagrams`.
  pub const fn datagrams_in(&self) -> u64 {
    self.datagrams_in
  }

  /// Individual UDP datagrams emitted by `poll_transmit` (accounting for GSO segments).
  pub const fn datagrams_out(&self) -> u64 {
    self.datagrams_out
  }

  /// Total inbound UDP payload octets processed.
  pub const fn bytes_in(&self) -> u64 {
    self.bytes_in
  }

  /// Total outbound UDP payload octets emitted.
  pub const fn bytes_out(&self) -> u64 {
    self.bytes_out
  }

  /// Number of connections currently live in this engine.
  pub const fn connections(&self) -> u64 {
    self.connections
  }

  /// Incoming server connections accepted by QUIC.
  pub const fn accepted(&self) -> u64 {
    self.accepted
  }

  /// Incoming server attempts answered with a QUIC Retry packet.
  pub const fn retried(&self) -> u64 {
    self.retried
  }

  /// Incoming server attempts answered with `CONNECTION_REFUSED`.
  pub const fn refused(&self) -> u64 {
    self.refused
  }

  /// Incoming server attempts silently ignored.
  pub const fn ignored(&self) -> u64 {
    self.ignored
  }

  /// Handshakes that failed before reaching `Connected` (including failed accepts).
  pub const fn handshakes_failed(&self) -> u64 {
    self.handshakes_failed
  }

  /// Datagrams queued for forwarding to another server shard.
  pub const fn foreign(&self) -> u64 {
    self.foreign
  }

  /// Foreign-shard datagrams dropped because the 256-slot forwarding queue was full.
  pub const fn foreign_dropped(&self) -> u64 {
    self.foreign_dropped
  }

  /// Endpoint responses dropped because the 64-slot answer queue was full.
  pub const fn answers_dropped(&self) -> u64 {
    self.answers_dropped
  }

  /// Panics isolated inside a single connection or admission callback.
  pub const fn panics(&self) -> u64 {
    self.panics
  }

  /// Panics isolated inside the shared QUIC endpoint.
  pub const fn endpoint_panics(&self) -> u64 {
    self.endpoint_panics
  }

  /// Calls to `handle_unreachable`.
  pub const fn unreachable(&self) -> u64 {
    self.unreachable
  }

  /// Stateless reset responses suppressed because resets are disabled on this server.
  pub const fn resets_withheld(&self) -> u64 {
    self.resets_withheld
  }
}

/// HTTP/3 application error code (RFC 9114 §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Code(u64);

impl Code {
  /// `H3_NO_ERROR` (`0x0100`, RFC 9114 §8.1).
  pub const NO_ERROR: Self = Self(0x0100);
  /// `H3_GENERAL_PROTOCOL_ERROR` (`0x0101`, RFC 9114 §8.1).
  pub const GENERAL_PROTOCOL_ERROR: Self = Self(0x0101);
  /// `H3_INTERNAL_ERROR` (`0x0102`, RFC 9114 §8.1).
  pub const INTERNAL_ERROR: Self = Self(0x0102);
  /// `H3_STREAM_CREATION_ERROR` (`0x0103`, RFC 9114 §8.1).
  pub const STREAM_CREATION_ERROR: Self = Self(0x0103);
  /// `H3_CLOSED_CRITICAL_STREAM` (`0x0104`, RFC 9114 §8.1).
  pub const CLOSED_CRITICAL_STREAM: Self = Self(0x0104);
  /// `H3_FRAME_UNEXPECTED` (`0x0105`, RFC 9114 §8.1).
  pub const FRAME_UNEXPECTED: Self = Self(0x0105);
  /// `H3_FRAME_ERROR` (`0x0106`, RFC 9114 §8.1).
  pub const FRAME_ERROR: Self = Self(0x0106);
  /// `H3_EXCESSIVE_LOAD` (`0x0107`, RFC 9114 §8.1).
  pub const EXCESSIVE_LOAD: Self = Self(0x0107);
  /// `H3_ID_ERROR` (`0x0108`, RFC 9114 §8.1).
  pub const ID_ERROR: Self = Self(0x0108);
  /// `H3_SETTINGS_ERROR` (`0x0109`, RFC 9114 §8.1).
  pub const SETTINGS_ERROR: Self = Self(0x0109);
  /// `H3_MISSING_SETTINGS` (`0x010a`, RFC 9114 §8.1).
  pub const MISSING_SETTINGS: Self = Self(0x010a);
  /// `H3_REQUEST_REJECTED` (`0x010b`, RFC 9114 §8.1).
  pub const REQUEST_REJECTED: Self = Self(0x010b);
  /// `H3_REQUEST_CANCELLED` (`0x010c`, RFC 9114 §8.1).
  pub const REQUEST_CANCELLED: Self = Self(0x010c);
  /// `H3_REQUEST_INCOMPLETE` (`0x010d`, RFC 9114 §8.1).
  pub const REQUEST_INCOMPLETE: Self = Self(0x010d);
  /// `H3_MESSAGE_ERROR` (`0x010e`, RFC 9114 §8.1).
  pub const MESSAGE_ERROR: Self = Self(0x010e);
  /// `H3_CONNECT_ERROR` (`0x010f`, RFC 9114 §8.1).
  pub const CONNECT_ERROR: Self = Self(0x010f);
  /// `H3_VERSION_FALLBACK` (`0x0110`, RFC 9114 §8.1).
  pub const VERSION_FALLBACK: Self = Self(0x0110);

  /// Wraps a raw 64-bit application error code.
  pub const fn new(code: u64) -> Self {
    Self(code)
  }

  /// Returns the numeric code value.
  pub const fn get(self) -> u64 {
    self.0
  }
}

/// Lifecycle event emitted by [`Engine::poll_event`](crate::engine::Engine::poll_event).
#[non_exhaustive]
#[derive(Debug)]
pub enum Event {
  /// The QUIC and TLS handshake completed.
  Connected(ConnId),
  /// The connection is gone, and why. The [`ConnId`] names nothing from now on.
  Closed(ConnId, Error),
}
