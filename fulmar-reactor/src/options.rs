//! Connection options for [`connect`](crate::connect) and
//! [`accept`](crate::accept).
//!
//! Parity contract: the library imposes no autonomous liveness, write, or close
//! deadlines — the caller bounds those with `timeout(..)`, a ping loop reading
//! [`WebSocket::last_received`](crate::WebSocket::last_received) and
//! [`WebSocket::last_pong`](crate::WebSocket::last_pong) (also exposed on
//! [`ReadHalf`](crate::ReadHalf) and [`WriteHalf`](crate::WriteHalf)), or OS TCP
//! keepalive. So these options carry only negotiation + sizing knobs, plus the
//! `TCP_NODELAY` choice for the socket [`connect`](crate::connect) dials.

use smol_str::SmolStr;

/// Client options for [`connect`](crate::connect) / [`client`](crate::client).
///
/// `Debug` prints counts and flags: how many subprotocols and extra headers are
/// set, the cap, and whether a deflate offer and a TLS connector are set. It
/// prints no subprotocol name and no header, because the extra headers are the
/// caller's `Authorization` and `Cookie`.
#[derive(Clone)]
pub struct ClientOptions {
  pub(crate) subprotocols: Vec<SmolStr>,
  pub(crate) extra_headers: Vec<(SmolStr, SmolStr)>,
  pub(crate) max_message_size: Option<usize>,
  pub(crate) nodelay: bool,
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<websocket_proto::negotiation::DeflateOffer>,
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  pub(crate) tls: Option<futures_rustls::TlsConnector>,
}

impl Default for ClientOptions {
  /// Every knob at its default: `TCP_NODELAY` on, everything else unset.
  fn default() -> Self {
    Self {
      subprotocols: Vec::new(),
      extra_headers: Vec::new(),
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
  /// The subprotocol and extra-header counts, the cap, and whether a deflate
  /// offer and a TLS connector are set; never a name or a header.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut debug = f.debug_struct("ClientOptions");
    debug
      .field("subprotocol_count", &self.subprotocols.len())
      .field("extra_header_count", &self.extra_headers.len())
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
  /// 64 MiB cap, `TCP_NODELAY` on).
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
  /// slower socket is not a failed connection. A stream the caller dials and
  /// hands to [`client`](crate::client) is the caller's to configure; this
  /// option does not touch it.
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
  pub fn with_tls_connector(mut self, connector: futures_rustls::TlsConnector) -> Self {
    self.tls = Some(connector);
    self
  }
}

/// Server options for [`accept`](crate::accept).
///
/// `Debug` prints counts and flags: how many subprotocols and extra response
/// headers are set, the cap, and whether a deflate policy is set. It prints no
/// subprotocol name and no header, because the extras can carry a `Set-Cookie`.
#[derive(Clone, Default)]
pub struct AcceptOptions {
  pub(crate) supported_subprotocols: Vec<SmolStr>,
  pub(crate) extra_headers: Vec<(SmolStr, SmolStr)>,
  pub(crate) max_message_size: Option<usize>,
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<websocket_proto::negotiation::ServerDeflateConfig>,
}

impl core::fmt::Debug for AcceptOptions {
  /// The supported-subprotocol and extra-header counts, the cap, and whether a
  /// deflate policy is set; never a name or a header.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut debug = f.debug_struct("AcceptOptions");
    debug
      .field(
        "supported_subprotocol_count",
        &self.supported_subprotocols.len(),
      )
      .field("extra_header_count", &self.extra_headers.len())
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
}

#[cfg(test)]
mod tests;
