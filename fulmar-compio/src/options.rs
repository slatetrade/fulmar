//! Connection options for [`connect`](crate::connect) and
//! [`accept`](crate::accept).

use core::time::Duration;
use smol_str::SmolStr;

/// Client options for [`connect`](crate::connect) / [`client`](crate::client).
///
/// `Debug` prints counts and flags: how many subprotocols and extra headers are
/// set, the timers and the cap, and whether a deflate offer and a TLS connector
/// are set. It prints no subprotocol name and no header, because the extra
/// headers are the caller's `Authorization` and `Cookie`.
#[derive(Clone)]
pub struct ClientOptions {
  pub(crate) subprotocols: Vec<SmolStr>,
  pub(crate) extra_headers: Vec<(SmolStr, SmolStr)>,
  pub(crate) keepalive: Option<Duration>,
  pub(crate) close_timeout: Option<Duration>,
  pub(crate) max_message_size: Option<usize>,
  pub(crate) nodelay: bool,
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<websocket_proto::negotiation::DeflateOffer>,
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  pub(crate) tls: Option<compio_tls::TlsConnector>,
}

impl Default for ClientOptions {
  /// Every knob at its default: `TCP_NODELAY` on, everything else unset.
  fn default() -> Self {
    Self {
      subprotocols: Vec::new(),
      extra_headers: Vec::new(),
      keepalive: None,
      close_timeout: None,
      max_message_size: None,
      nodelay: true,
      #[cfg(feature = "deflate")]
      deflate: None,
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      tls: None,
    }
  }
}

impl core::fmt::Debug for ClientOptions {
  /// The subprotocol and extra-header counts, the timers and the cap, and
  /// whether a deflate offer and a TLS connector are set; never a name or a
  /// header.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut debug = f.debug_struct("ClientOptions");
    debug
      .field("subprotocol_count", &self.subprotocols.len())
      .field("extra_header_count", &self.extra_headers.len())
      .field("keepalive", &self.keepalive)
      .field("close_timeout", &self.close_timeout)
      .field("max_message_size", &self.max_message_size);
    #[cfg(feature = "deflate")]
    debug.field("deflate_offered", &self.deflate.is_some());
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    debug.field("tls", &self.tls.is_some());
    debug.finish_non_exhaustive()
  }
}

impl ClientOptions {
  /// Options with every knob at its default (no subprotocols, no extras,
  /// proto's default timers, 64 MiB message cap, `TCP_NODELAY` on).
  pub fn new() -> Self {
    Self::default()
  }

  /// Subprotocols to offer, in preference order.
  #[must_use]
  pub fn with_subprotocols<I>(mut self, subprotocols: I) -> Self
  where
    I: IntoIterator,
    I::Item: Into<SmolStr>,
  {
    self.subprotocols = subprotocols.into_iter().map(Into::into).collect();
    self
  }

  /// Appends one extra request header (auth, origin, cookies). Names and
  /// values are validated by the handshake builder at connect time, and the
  /// complete encoded request head is bounded by
  /// [`MAX_HEAD_BYTES`](crate::proto::h1_proto::MAX_HEAD_BYTES) (16 KiB).
  #[must_use]
  pub fn with_extra_header(mut self, name: impl Into<SmolStr>, value: impl Into<SmolStr>) -> Self {
    self.extra_headers.push((name.into(), value.into()));
    self
  }

  /// Keepalive ping interval (`None` disables; the default is disabled).
  ///
  /// Keepalive Pings are sent while [`WebSocket::next`](crate::WebSocket::next)
  /// (or [`ReadHalf::next`](crate::ReadHalf::next)) is polled and are never
  /// checked by the driver for an answer; Pongs received in reply still
  /// advance [`WebSocket::last_pong`](crate::WebSocket::last_pong) and
  /// [`WebSocket::last_received`](crate::WebSocket::last_received).
  #[must_use]
  pub fn with_keepalive(mut self, interval: Option<Duration>) -> Self {
    self.keepalive = interval;
    self
  }

  /// The close-handshake budget: it bounds flushing our Close, waiting
  /// for the peer's echo (counted from the flush), and the transport
  /// shutdown — each individually, so a close takes at most a small
  /// multiple of it. The default is the protocol's (10 s).
  ///
  /// **A budget the clock cannot represent is no budget.** Each of those
  /// deadlines is computed as `anchor.checked_add(timeout)`, and a `timeout`
  /// large enough to overflow — `Duration::MAX`, say — answers `None`, which
  /// the pump reads as "no deadline" and parks on. That is what asking for an
  /// unbounded wait means, and it is honoured rather than clamped; what it
  /// costs is that the post-Close wait for the peer's echo has no end, and each
  /// pass of the flush loop registers a doorbell listener and a timer
  /// (~600 bytes, freed at the end of the pass). So a peer that keeps the loop
  /// re-entering drives unbounded allocation CHURN for unbounded time.
  /// Retention is not affected: it stays one read chunk plus the protocol's own
  /// buffers, whatever the budget.
  #[must_use]
  pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
    self.close_timeout = Some(timeout);
    self
  }

  /// Maximum assembled inbound message size in bytes.
  #[must_use]
  pub fn with_max_message_size(mut self, max: usize) -> Self {
    self.max_message_size = Some(max);
    self
  }

  /// Whether [`connect`](crate::connect) sets `TCP_NODELAY` on the socket it
  /// dials; on by default.
  ///
  /// On, each write goes to the wire as soon as it is made. Off keeps Nagle's
  /// algorithm, which holds a small write back while an earlier segment is
  /// unacknowledged; against a peer's delayed ACK that stalls a small frame
  /// for tens to hundreds of milliseconds.
  ///
  /// Best effort: a socket that refuses the option is reported as a warning
  /// (under the `tracing` feature) and the connection goes on, because a
  /// slower socket is not a failed connection. A transport the caller dials
  /// and hands to [`client`](crate::client) is the caller's to configure;
  /// this option does not touch it.
  #[must_use]
  pub fn with_nodelay(mut self, nodelay: bool) -> Self {
    self.nodelay = nodelay;
    self
  }

  /// Whether [`connect`](crate::connect) sets `TCP_NODELAY` on the socket it
  /// dials; `true` unless [`with_nodelay`](Self::with_nodelay) turned it off.
  pub fn nodelay(&self) -> bool {
    self.nodelay
  }

  /// Offer permessage-deflate.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  #[must_use]
  pub fn with_deflate(mut self, offer: websocket_proto::negotiation::DeflateOffer) -> Self {
    self.deflate = Some(offer);
    self
  }

  /// TLS connector for `wss://`, in place of the default.
  ///
  /// The default trusts the webpki (Mozilla) roots over the crypto provider
  /// [`connect`](crate::connect) describes, and is one configuration shared by
  /// every default connection in the process. A connector of the caller's own
  /// is how to trust other roots, use another provider, or keep this
  /// connection's TLS sessions apart from the others.
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))))]
  #[must_use]
  pub fn with_tls_connector(mut self, connector: compio_tls::TlsConnector) -> Self {
    self.tls = Some(connector);
    self
  }
}

/// Server options for [`accept`](crate::accept).
///
/// `Debug` prints counts and flags: how many subprotocols and extra response
/// headers are set, the timers and the cap, and whether a deflate policy is set.
/// It prints no subprotocol name and no header, because the extras can carry a
/// `Set-Cookie`.
#[derive(Clone, Default)]
pub struct AcceptOptions {
  pub(crate) supported_subprotocols: Vec<SmolStr>,
  pub(crate) extra_headers: Vec<(SmolStr, SmolStr)>,
  pub(crate) keepalive: Option<Duration>,
  pub(crate) close_timeout: Option<Duration>,
  pub(crate) max_message_size: Option<usize>,
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<websocket_proto::negotiation::ServerDeflateConfig>,
}

impl core::fmt::Debug for AcceptOptions {
  /// The supported-subprotocol and extra-header counts, the timers and the cap,
  /// and whether a deflate policy is set; never a name or a header.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut debug = f.debug_struct("AcceptOptions");
    debug
      .field(
        "supported_subprotocol_count",
        &self.supported_subprotocols.len(),
      )
      .field("extra_header_count", &self.extra_headers.len())
      .field("keepalive", &self.keepalive)
      .field("close_timeout", &self.close_timeout)
      .field("max_message_size", &self.max_message_size);
    #[cfg(feature = "deflate")]
    debug.field("deflate_configured", &self.deflate.is_some());
    debug.finish_non_exhaustive()
  }
}

impl AcceptOptions {
  /// Options with every knob at its default.
  pub fn new() -> Self {
    Self::default()
  }

  /// Subprotocols this server supports; the first CLIENT offer that matches
  /// wins ([`select_subprotocol`](websocket_proto::negotiation::select_subprotocol)).
  #[must_use]
  pub fn with_supported_subprotocols<I>(mut self, subprotocols: I) -> Self
  where
    I: IntoIterator,
    I::Item: Into<SmolStr>,
  {
    self.supported_subprotocols = subprotocols.into_iter().map(Into::into).collect();
    self
  }

  /// Appends one extra response header.
  #[must_use]
  pub fn with_extra_header(mut self, name: impl Into<SmolStr>, value: impl Into<SmolStr>) -> Self {
    self.extra_headers.push((name.into(), value.into()));
    self
  }

  /// Keepalive ping interval (`None` disables; the default is disabled).
  ///
  /// Keepalive Pings are sent while [`WebSocket::next`](crate::WebSocket::next)
  /// (or [`ReadHalf::next`](crate::ReadHalf::next)) is polled and are never
  /// checked by the driver for an answer; Pongs received in reply still
  /// advance [`WebSocket::last_pong`](crate::WebSocket::last_pong) and
  /// [`WebSocket::last_received`](crate::WebSocket::last_received).
  #[must_use]
  pub fn with_keepalive(mut self, interval: Option<Duration>) -> Self {
    self.keepalive = interval;
    self
  }

  /// The close-handshake budget: it bounds flushing our Close, waiting
  /// for the peer's echo (counted from the flush), and the transport
  /// shutdown — each individually, so a close takes at most a small
  /// multiple of it. The default is the protocol's (10 s).
  ///
  /// **A budget the clock cannot represent is no budget.** Each of those
  /// deadlines is computed as `anchor.checked_add(timeout)`, and a `timeout`
  /// large enough to overflow — `Duration::MAX`, say — answers `None`, which
  /// the pump reads as "no deadline" and parks on. That is what asking for an
  /// unbounded wait means, and it is honoured rather than clamped; what it
  /// costs is that the post-Close wait for the peer's echo has no end, and each
  /// pass of the flush loop registers a doorbell listener and a timer
  /// (~600 bytes, freed at the end of the pass). So a peer that keeps the loop
  /// re-entering drives unbounded allocation CHURN for unbounded time.
  /// Retention is not affected: it stays one read chunk plus the protocol's own
  /// buffers, whatever the budget.
  #[must_use]
  pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
    self.close_timeout = Some(timeout);
    self
  }

  /// Maximum assembled inbound message size in bytes.
  #[must_use]
  pub fn with_max_message_size(mut self, max: usize) -> Self {
    self.max_message_size = Some(max);
    self
  }

  /// Accept permessage-deflate offers under this policy.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  #[must_use]
  pub fn with_deflate(mut self, config: websocket_proto::negotiation::ServerDeflateConfig) -> Self {
    self.deflate = Some(config);
    self
  }

  /// What this server answers to an offer: the subprotocol, and compression if
  /// both sides want it.
  pub(crate) fn answer_to<'a>(
    &'a self,
    request: &websocket_proto::handshake::h1::RequestView<'_>,
  ) -> websocket_proto::handshake::h1::Accept<'a> {
    let supported: Vec<&'a str> = self
      .supported_subprotocols
      .iter()
      .map(SmolStr::as_str)
      .collect();
    let subprotocol =
      websocket_proto::negotiation::select_subprotocol(request.subprotocols(), &supported);
    #[allow(unused_mut)]
    let mut accept = websocket_proto::handshake::h1::Accept::new().with_subprotocol(subprotocol);
    #[cfg(feature = "deflate")]
    if let Some(config) = &self.deflate {
      let granted =
        websocket_proto::negotiation::accept_deflate_offer(request.extensions(), config);
      accept = accept.with_deflate(granted.map(|(_, response)| response));
    }
    accept
  }
}

#[cfg(test)]
mod tests;
