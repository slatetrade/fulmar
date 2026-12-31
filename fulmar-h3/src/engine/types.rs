//! Public value types for [`crate::engine`].

use crate::{
  engine::facts::Facts,
  quic::{
    Connection, EcnCodepoint, QuicTransmit,
    tls::{HandshakeData, PeerCertificates},
  },
};
use core::{fmt, time::Duration};
use fulmar_proto::{
  Bytes, Error, ErrorKind, RequestHead, RequestOptions, ResponseHead, RetryClass, TlsInfo,
  TlsVersion, Wait, pool::Lane,
};
use http_semantics::priority::Priority;
use std::{
  error::Error as StdError,
  net::{IpAddr, SocketAddr},
  time::Instant,
};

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

/// Generational handle identifying one HTTP/3 exchange inside an
/// [`Engine`](crate::engine::Engine).
///
/// It stays unique after the exchange ends: an old key yields an error or `None`, never another
/// stream.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamKey {
  pub(crate) conn: ConnId,
  pub(crate) index: u32,
  pub(crate) generation: u32,
}

impl StreamKey {
  /// Returns the [`ConnId`] of the connection that owns this exchange.
  pub const fn conn(self) -> ConnId {
    self.conn
  }
}

impl fmt::Debug for StreamKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("StreamKey(..)")
  }
}

/// Outcome of [`Engine::read_body`](crate::engine::Engine::read_body) or
/// [`Engine::read_body_into`](crate::engine::Engine::read_body_into).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRead {
  /// No further body octets are currently available; [`Event::Readable`] will follow.
  Wait,
  /// More body octets remain in QUIC beyond the caller's `room`.
  More,
  /// The message body has ended cleanly.
  End,
}

/// Whether a response carries a message body (RFC 9110 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRule {
  /// Body chunks and trailers are encoded and sent on the wire.
  Send,
  /// This answer has no body (`HEAD`, `204`, `304`); subsequent chunks are accepted and discarded.
  Omit,
}

/// Reason an outbound HTTP/3 send operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendRefused {
  /// The exchange has failed, or the local send half has already ended.
  Gone,
  /// Call is out of order (for example, a second final head or a body chunk before the head).
  NotNow,
  /// The protocol core rejected the supplied head or fields; nothing changed and another answer
  /// may be given.
  Invalid,
}

impl From<SendRefused> for Error {
  fn from(reason: SendRefused) -> Self {
    let kind = match reason {
      SendRefused::Gone => ErrorKind::Closed,
      SendRefused::NotNow | SendRefused::Invalid => ErrorKind::InvalidMessage,
    };
    Self::new(kind, RetryClass::Unknown)
  }
}

/// Why an outbound head cannot be sent, attached as the source of an
/// [`ErrorKind::InvalidMessage`] error.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidHead {
  /// A reserved transport/framing field (`content-length`, `transfer-encoding`, `expect`, or
  /// `upgrade`) was supplied directly in the field list.
  Reserved,
  /// Missing or invalid authority / `host` field: absent, duplicate, empty, or present on a
  /// non-extended `CONNECT`.
  Host,
  /// `:protocol` was specified with a method other than `CONNECT`.
  Protocol,
  /// The HTTP/3 core rejected the field section.
  Core(h3_proto::Error),
}

impl fmt::Display for InvalidHead {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Reserved => f.write_str("reserved framing field in request headers"),
      Self::Host => f.write_str("missing or invalid authority or host header"),
      Self::Protocol => f.write_str("protocol is only valid on CONNECT"),
      Self::Core(err) => fmt::Display::fmt(err, f),
    }
  }
}

impl StdError for InvalidHead {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    match self {
      Self::Core(err) => Some(err),
      Self::Reserved | Self::Host | Self::Protocol => None,
    }
  }
}

/// Per-request scheduling and framing settings passed to
/// [`Engine::request`](crate::engine::Engine::request).
#[derive(Debug, Clone)]
pub struct RequestSettings {
  lane: Lane,
  priority: Option<Priority>,
  expects_continue: bool,
  after_refusal: bool,
  deadline: Option<Instant>,
  response_head_limit: Option<Option<Duration>>,
  body_limit: Option<Option<Duration>>,
  write_limit: Option<Option<Duration>>,
  max_body: Option<Option<u64>>,
}

impl Default for RequestSettings {
  fn default() -> Self {
    Self::new()
  }
}

impl RequestSettings {
  /// Creates default request settings.
  pub const fn new() -> Self {
    Self {
      lane: Lane::Normal,
      priority: None,
      expects_continue: false,
      after_refusal: false,
      deadline: None,
      response_head_limit: None,
      body_limit: None,
      write_limit: None,
      max_body: None,
    }
  }

  /// Sets the scheduling [`Lane`].
  #[must_use]
  pub const fn with_lane(mut self, lane: Lane) -> Self {
    self.lane = lane;
    self
  }

  /// Sets the RFC 9218 [`Priority`].
  #[must_use]
  pub const fn with_priority(mut self, priority: Option<Priority>) -> Self {
    self.priority = priority;
    self
  }

  /// Sets whether to send `expect: 100-continue` and hold the request body until a `100` arrives.
  #[must_use]
  pub const fn with_expects_continue(mut self, yes: bool) -> Self {
    self.expects_continue = yes;
    self
  }

  /// Marks this request as retrying after a stream refusal (`H3_REQUEST_REJECTED`).
  #[must_use]
  pub const fn with_after_refusal(mut self, yes: bool) -> Self {
    self.after_refusal = yes;
    self
  }

  /// Sets the total exchange deadline after which a queued request is never opened.
  #[must_use]
  pub const fn with_deadline(mut self, deadline: Instant) -> Self {
    self.deadline = Some(deadline);
    self
  }

  /// Overrides one per-exchange timeout limit (`None` disables that clock).
  #[must_use]
  pub fn with_limit_for(mut self, wait: Wait, limit: Option<Duration>) -> Self {
    match wait {
      Wait::ResponseHead => self.response_head_limit = Some(limit),
      Wait::Body => self.body_limit = Some(limit),
      Wait::Write => self.write_limit = Some(limit),
      _ => {}
    }
    self
  }

  /// Overrides the maximum response body length in octets (`None` disables the limit).
  #[must_use]
  pub const fn with_max_body(mut self, bytes: Option<u64>) -> Self {
    self.max_body = Some(bytes);
    self
  }

  /// Returns the scheduling [`Lane`].
  pub const fn lane(&self) -> Lane {
    self.lane
  }

  /// Returns the configured [`Priority`], if any.
  pub const fn priority(&self) -> Option<Priority> {
    self.priority
  }

  /// Returns whether the request waits for a `100 Continue` before sending its body.
  pub const fn expects_continue(&self) -> bool {
    self.expects_continue
  }

  /// Returns whether this request is marked `after_refusal`.
  pub const fn after_refusal(&self) -> bool {
    self.after_refusal
  }

  /// Returns the total deadline, if set.
  pub const fn deadline(&self) -> Option<Instant> {
    self.deadline
  }

  /// Returns any per-exchange timeout override for `wait`.
  pub fn limit_for(&self, wait: Wait) -> Option<Option<Duration>> {
    match wait {
      Wait::ResponseHead => self.response_head_limit,
      Wait::Body => self.body_limit,
      Wait::Write => self.write_limit,
      _ => None,
    }
  }

  /// Returns any per-exchange response body length override.
  pub const fn max_body(&self) -> Option<Option<u64>> {
    self.max_body
  }
}

impl From<&RequestOptions> for RequestSettings {
  fn from(options: &RequestOptions) -> Self {
    Self {
      lane: options.lane(),
      priority: options.priority(),
      expects_continue: options.expects_continue(),
      after_refusal: options.after_refusal(),
      deadline: None,
      response_head_limit: options.limit_for(Wait::ResponseHead),
      body_limit: options.limit_for(Wait::Body),
      write_limit: options.limit_for(Wait::Write),
      max_body: options.max_body(),
    }
  }
}

/// Refusal returned by [`Engine::request`](crate::engine::Engine::request), returning ownership of
/// the unsent [`RequestHead`].
#[derive(Debug)]
pub struct OpenRefused {
  inner: Box<(Error, RequestHead)>,
}

impl OpenRefused {
  pub(crate) fn new(error: Error, head: RequestHead) -> Self {
    Self {
      inner: Box::new((error, head)),
    }
  }

  /// Returns the error describing why the request was refused.
  pub fn error(&self) -> &Error {
    &self.inner.0
  }

  /// Consumes the refusal and returns `(error, head)`.
  pub fn into_parts(self) -> (Error, RequestHead) {
    *self.inner
  }
}

/// Failure details returned by [`Engine::failure`](crate::engine::Engine::failure) after
/// [`Event::Failed`].
#[derive(Debug)]
pub struct StreamFailure {
  error: Error,
  head: Option<RequestHead>,
  #[allow(dead_code)] // for the class of a failure
  facts: Option<Facts>,
}

impl StreamFailure {
  pub(crate) const fn new(error: Error, head: Option<RequestHead>, facts: Option<Facts>) -> Self {
    Self { error, head, facts }
  }

  /// Returns the exchange error.
  pub const fn error(&self) -> &Error {
    &self.error
  }

  /// Takes back the client's [`RequestHead`], if retained for retry.
  pub fn take_head(&mut self) -> Option<RequestHead> {
    self.head.take()
  }

  #[cfg(test)]
  pub(crate) const fn facts(&self) -> Option<Facts> {
    self.facts
  }
}

/// Decoded inbound HTTP/3 request returned by
/// [`Engine::take_request`](crate::engine::Engine::take_request).
#[derive(Debug)]
pub struct InboundRequest {
  head: RequestHead,
  expects_continue: bool,
  is_end: bool,
}

impl InboundRequest {
  pub(crate) const fn new(head: RequestHead, expects_continue: bool, is_end: bool) -> Self {
    Self {
      head,
      expects_continue,
      is_end,
    }
  }

  /// Borrows the decoded [`RequestHead`].
  pub const fn head(&self) -> &RequestHead {
    &self.head
  }

  /// Consumes the wrapper and returns the [`RequestHead`].
  pub fn into_head(self) -> RequestHead {
    self.head
  }

  /// Whether the request carried `expect: 100-continue`.
  pub const fn expects_continue(&self) -> bool {
    self.expects_continue
  }

  /// Whether the request stream has already ended with no body following.
  pub const fn is_end(&self) -> bool {
    self.is_end
  }
}

/// Decoded inbound HTTP/3 response (interim `1xx` or final) returned by
/// [`Engine::take_response`](crate::engine::Engine::take_response).
#[derive(Debug)]
pub struct InboundResponse {
  head: ResponseHead,
  is_interim: bool,
  is_end: bool,
}

impl InboundResponse {
  pub(crate) const fn new(head: ResponseHead, is_interim: bool, is_end: bool) -> Self {
    Self {
      head,
      is_interim,
      is_end,
    }
  }

  /// Borrows the decoded [`ResponseHead`].
  pub const fn head(&self) -> &ResponseHead {
    &self.head
  }

  /// Consumes the wrapper and returns the [`ResponseHead`].
  pub fn into_head(self) -> ResponseHead {
    self.head
  }

  /// Whether this is an interim `1xx` response head.
  pub const fn is_interim(&self) -> bool {
    self.is_interim
  }

  /// Whether the response stream has already ended with no body following.
  pub const fn is_end(&self) -> bool {
    self.is_end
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
  pub(crate) streams: u64,
  pub(crate) opened: u64,
  pub(crate) failed: u64,
  pub(crate) queued: u64,
  pub(crate) body_in: u64,
  pub(crate) body_out: u64,
  pub(crate) surprises: u64,
  pub(crate) http_datagrams_in: u64,
  pub(crate) http_datagrams_out: u64,
  pub(crate) http_datagrams_dropped_in: u64,
  pub(crate) http_datagrams_dropped_out: u64,
}

impl Stats {
  /// Individual UDP datagrams processed by `handle_datagrams`.
  ///
  /// When summed across server shards, a datagram forwarded from another shard counts once on the
  /// shard that received it and once on the shard that handled it.
  pub const fn datagrams_in(&self) -> u64 {
    self.datagrams_in
  }

  /// Individual UDP datagrams emitted by `poll_transmit` (accounting for GSO segments).
  pub const fn datagrams_out(&self) -> u64 {
    self.datagrams_out
  }

  /// Total inbound UDP payload octets processed.
  ///
  /// When summed across server shards, a datagram forwarded from another shard counts in both
  /// shards.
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

  /// Foreign-shard datagrams dropped because the datagram exceeded the endpoint's maximum UDP
  /// payload size, the engine's 256-slot forwarding queue was full, or the target shard's
  /// forwarding queue was full or absent.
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

  /// Number of HTTP/3 request streams currently open.
  pub const fn streams(&self) -> u64 {
    self.streams
  }

  /// Total HTTP/3 request streams opened or accepted.
  pub const fn opened(&self) -> u64 {
    self.opened
  }

  /// Total HTTP/3 exchanges that ended in failure.
  pub const fn failed(&self) -> u64 {
    self.failed
  }

  /// Number of client requests currently waiting in queues for a stream ID.
  pub const fn queued(&self) -> u64 {
    self.queued
  }

  /// Total inbound HTTP/3 body octets decoded.
  pub const fn body_in(&self) -> u64 {
    self.body_in
  }

  /// Total outbound HTTP/3 body octets queued for transmission.
  pub const fn body_out(&self) -> u64 {
    self.body_out
  }

  /// Unexpected QUIC or HTTP/3 core state transitions caught defensively.
  pub const fn surprises(&self) -> u64 {
    self.surprises
  }

  /// QUIC `DATAGRAM` frames received on connections with HTTP datagrams enabled.
  pub const fn http_datagrams_in(&self) -> u64 {
    self.http_datagrams_in
  }

  /// QUIC `DATAGRAM` frames transmitted on connections with HTTP datagrams enabled.
  pub const fn http_datagrams_out(&self) -> u64 {
    self.http_datagrams_out
  }

  /// Inbound HTTP datagrams dropped because QUIC's receive buffer overflowed, the target stream
  /// did not accept them, a tunnel's receive queue overflowed, or unread datagrams remained on
  /// release.
  pub const fn http_datagrams_dropped_in(&self) -> u64 {
    self.http_datagrams_dropped_in
  }

  /// Outbound HTTP datagrams dropped because a tunnel's send queue overflowed, the path MTU shrank
  /// below a queued payload, or the stream ended before transmission.
  pub const fn http_datagrams_dropped_out(&self) -> u64 {
    self.http_datagrams_dropped_out
  }

  /// Sums every counter in `self` and `other` with saturating addition.
  #[cfg(feature = "net")]
  pub(crate) const fn plus(self, other: Self) -> Self {
    Self {
      datagrams_in: self.datagrams_in.saturating_add(other.datagrams_in),
      datagrams_out: self.datagrams_out.saturating_add(other.datagrams_out),
      bytes_in: self.bytes_in.saturating_add(other.bytes_in),
      bytes_out: self.bytes_out.saturating_add(other.bytes_out),
      connections: self.connections.saturating_add(other.connections),
      accepted: self.accepted.saturating_add(other.accepted),
      retried: self.retried.saturating_add(other.retried),
      refused: self.refused.saturating_add(other.refused),
      ignored: self.ignored.saturating_add(other.ignored),
      handshakes_failed: self
        .handshakes_failed
        .saturating_add(other.handshakes_failed),
      foreign: self.foreign.saturating_add(other.foreign),
      foreign_dropped: self.foreign_dropped.saturating_add(other.foreign_dropped),
      answers_dropped: self.answers_dropped.saturating_add(other.answers_dropped),
      panics: self.panics.saturating_add(other.panics),
      endpoint_panics: self.endpoint_panics.saturating_add(other.endpoint_panics),
      unreachable: self.unreachable.saturating_add(other.unreachable),
      resets_withheld: self.resets_withheld.saturating_add(other.resets_withheld),
      streams: self.streams.saturating_add(other.streams),
      opened: self.opened.saturating_add(other.opened),
      failed: self.failed.saturating_add(other.failed),
      queued: self.queued.saturating_add(other.queued),
      body_in: self.body_in.saturating_add(other.body_in),
      body_out: self.body_out.saturating_add(other.body_out),
      surprises: self.surprises.saturating_add(other.surprises),
      http_datagrams_in: self
        .http_datagrams_in
        .saturating_add(other.http_datagrams_in),
      http_datagrams_out: self
        .http_datagrams_out
        .saturating_add(other.http_datagrams_out),
      http_datagrams_dropped_in: self
        .http_datagrams_dropped_in
        .saturating_add(other.http_datagrams_dropped_in),
      http_datagrams_dropped_out: self
        .http_datagrams_dropped_out
        .saturating_add(other.http_datagrams_dropped_out),
    }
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

/// Lifecycle and stream event emitted by [`Engine::poll_event`](crate::engine::Engine::poll_event).
#[non_exhaustive]
#[derive(Debug)]
pub enum Event {
  /// The QUIC and TLS handshake completed and the three critical HTTP/3 streams are open.
  Connected(ConnId),
  /// On a server, the client's current address changed (or reverted after an unconfirmed migration).
  Moved(ConnId),
  /// The connection is gone, and why. The [`ConnId`] and all of its keys name nothing from now on.
  Closed(ConnId, Error),
  /// A request head (on a server) or interim/final response head (on a client) is ready to take.
  Head(StreamKey),
  /// Body octets, stream completion, or a read error are ready from `read_body`.
  Readable(StreamKey),
  /// Outbound queued bytes fell below 32 KiB after `send` returned `false`.
  Writable(StreamKey),
  /// The peer acknowledged our outbound half of the exchange.
  Sent(StreamKey),
  /// On a client, the peer wants no more of the request body; the response may still arrive.
  Stopped(StreamKey),
  /// Nothing of the body has arrived for as long as [`Wait::Body`] allows and nothing waits to be
  /// read; only the caller knows whether a reader is waiting.
  BodyLate(StreamKey),
  /// One or more HTTP datagrams arrived on this stream, or [`Engine::max_datagram`](crate::engine::Engine::max_datagram)
  /// changed. Drain with [`Engine::take_datagram`](crate::engine::Engine::take_datagram) until `None`.
  Datagram(StreamKey),
  /// The exchange failed; inspect [`Engine::failure`](crate::engine::Engine::failure).
  Failed(StreamKey),
}

/// Reason an outbound HTTP datagram could not be accepted.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramError {
  /// The payload exceeds the current maximum datagram payload length on this stream.
  TooLarge,
  /// Datagrams are disabled locally, not negotiated with the peer, or unsupported on this stream.
  Unsupported,
  /// The connection or stream's send half has ended, or a server has not sent its final head yet.
  Closed,
}

impl fmt::Display for DatagramError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::TooLarge => f.write_str("HTTP datagram payload exceeds current maximum size"),
      Self::Unsupported => f.write_str("HTTP datagrams are not supported on this tunnel"),
      Self::Closed => f.write_str("HTTP datagram tunnel is closed"),
    }
  }
}

impl StdError for DatagramError {}
