//! Connection options for [`connect`](crate::connect) and
//! [`accept`](crate::accept).
//!
//! Parity contract: on an established connection (and during the WebSocket
//! opening handshake itself), the library imposes no autonomous liveness,
//! write, or close deadlines — the caller bounds those with `timeout(..)`, a
//! ping loop reading [`WebSocket::last_received`](crate::WebSocket::last_received)
//! and [`WebSocket::last_pong`](crate::WebSocket::last_pong) (also exposed on
//! [`ReadHalf`](crate::ReadHalf) and [`WriteHalf`](crate::WriteHalf)), or OS TCP
//! keepalive. Dialing in [`connect`](crate::connect) uses [`DialOptions`] from
//! `fulmar-net`, which applies per-step resolve, connect, and TLS limits by
//! default.

use fulmar_net::DialOptions;
use smol_str::SmolStr;
use websocket_proto::{
  handshake::{
    connect::{ConnectAccept, ConnectRequestView},
    h1,
  },
  negotiation::select_subprotocol,
};

/// Client options for [`connect`](crate::connect) / [`client`](crate::client).
///
/// `Debug` prints counts, flags, and [`DialOptions`]'s redacted summary: how
/// many subprotocols and extra headers are set, the cap, the dial options, and
/// whether a deflate offer is set. It prints no subprotocol name and no header,
/// because the extra headers are the caller's `Authorization` and `Cookie`.
#[derive(Clone)]
pub struct ClientOptions {
  pub(crate) subprotocols: Vec<SmolStr>,
  pub(crate) extra_headers: Vec<(SmolStr, SmolStr)>,
  pub(crate) max_message_size: Option<usize>,
  pub(crate) dial: DialOptions,
  #[cfg(feature = "deflate")]
  pub(crate) deflate: Option<websocket_proto::negotiation::DeflateOffer>,
}

impl Default for ClientOptions {
  /// Every knob at its default: [`DialOptions::new`], 64 MiB cap, everything
  /// else unset.
  fn default() -> Self {
    Self {
      subprotocols: Vec::new(),
      extra_headers: Vec::new(),
      max_message_size: None,
      dial: DialOptions::new(),
      #[cfg(feature = "deflate")]
      deflate: None,
    }
  }
}

impl core::fmt::Debug for ClientOptions {
  /// The subprotocol and extra-header counts, the cap, the dial options, and
  /// whether a deflate offer is set; never a name or a header.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut debug = f.debug_struct("ClientOptions");
    debug
      .field("subprotocol_count", &self.subprotocols.len())
      .field("extra_header_count", &self.extra_headers.len())
      .field("max_message_size", &self.max_message_size)
      .field("dial", &self.dial);
    #[cfg(feature = "deflate")]
    debug.field("deflate_offered", &self.deflate.is_some());
    debug.finish_non_exhaustive()
  }
}

impl ClientOptions {
  /// Options with every knob at its default (no subprotocols, no extras,
  /// 64 MiB cap, [`DialOptions::new`]).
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

  /// How to dial: TCP options, resolver, TLS, and a limit for each step.
  /// Default: [`DialOptions::new`].
  ///
  /// Applies only to [`connect`](crate::connect); a stream the caller dials and
  /// hands to [`client`](crate::client) is used as given.
  #[must_use]
  pub fn with_dial(mut self, options: DialOptions) -> Self {
    self.dial = options;
    self
  }

  /// Offer permessage-deflate.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  #[must_use]
  pub fn with_deflate(mut self, offer: websocket_proto::negotiation::DeflateOffer) -> Self {
    self.deflate = Some(offer);
    self
  }

  /// Subprotocols this client offers, in preference order.
  ///
  /// For drivers that send the WebSocket opening offer themselves.
  pub fn subprotocols(&self) -> impl Iterator<Item = &str> {
    self.subprotocols.iter().map(SmolStr::as_str)
  }

  /// Extra request headers appended to the opening offer, in order.
  ///
  /// For drivers that send the WebSocket opening offer themselves.
  pub fn extra_headers(&self) -> impl Iterator<Item = (&str, &str)> {
    self
      .extra_headers
      .iter()
      .map(|(name, value)| (name.as_str(), value.as_str()))
  }

  /// The configured permessage-deflate offer, if any.
  ///
  /// For drivers that send the WebSocket opening offer themselves.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub fn deflate(&self) -> Option<websocket_proto::negotiation::DeflateOffer> {
    self.deflate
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

/// Transport-independent server negotiation choice shared by HTTP/1.1 upgrade
/// and extended-CONNECT answers.
struct Decided<'a> {
  subprotocol: Option<&'a str>,
  #[cfg(feature = "deflate")]
  deflate: Option<websocket_proto::negotiation::DeflateResponse>,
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

  /// Chooses the subprotocol (first client offer this server supports) and
  /// permessage-deflate grant (via `accept_deflate_offer`) from one request's
  /// offer iterators.
  // Anonymous lifetimes in `impl Trait` argument position are unstable when
  // `deflate` is off, leaving `'r` used once.
  #[allow(single_use_lifetimes)]
  fn decide<'a, 'r>(
    &'a self,
    offered_subprotocols: impl IntoIterator<Item = &'r str>,
    #[cfg(feature = "deflate")] offered_extensions: impl IntoIterator<Item = &'r [u8]>,
  ) -> Decided<'a> {
    let supported: Vec<&'a str> = self
      .supported_subprotocols
      .iter()
      .map(SmolStr::as_str)
      .collect();
    let subprotocol = select_subprotocol(offered_subprotocols, &supported);
    #[cfg(feature = "deflate")]
    let deflate = self.deflate.as_ref().and_then(|config| {
      websocket_proto::negotiation::accept_deflate_offer(offered_extensions, config)
        .map(|(_, response)| response)
    });
    Decided {
      subprotocol,
      #[cfg(feature = "deflate")]
      deflate,
    }
  }

  /// What this server answers to an offer: the subprotocol, and compression if
  /// both sides want it. For drivers that write the 101 themselves.
  pub fn answer_to<'a>(&'a self, request: &h1::RequestView<'_>) -> h1::Accept<'a> {
    let decided = self.decide(
      request.subprotocols(),
      #[cfg(feature = "deflate")]
      request.extensions(),
    );
    #[cfg(feature = "deflate")]
    {
      h1::Accept::new()
        .with_subprotocol(decided.subprotocol)
        .with_deflate(decided.deflate)
    }
    #[cfg(not(feature = "deflate"))]
    {
      h1::Accept::new().with_subprotocol(decided.subprotocol)
    }
  }

  /// What this server answers to an extended-CONNECT offer: the subprotocol,
  /// and compression if both sides want it.
  pub fn answer_to_connect<'a>(&'a self, request: &ConnectRequestView<'_>) -> ConnectAccept<'a> {
    let decided = self.decide(
      request.subprotocols(),
      #[cfg(feature = "deflate")]
      request.extensions().map(str::as_bytes),
    );
    #[cfg(feature = "deflate")]
    {
      ConnectAccept::new()
        .with_subprotocol(decided.subprotocol)
        .with_deflate(decided.deflate)
    }
    #[cfg(not(feature = "deflate"))]
    {
      ConnectAccept::new().with_subprotocol(decided.subprotocol)
    }
  }

  /// Extra response headers appended to the upgrade answer, in order.
  ///
  /// For drivers that write the upgrade response themselves.
  pub fn extra_headers(&self) -> impl Iterator<Item = (&str, &str)> {
    self
      .extra_headers
      .iter()
      .map(|(name, value)| (name.as_str(), value.as_str()))
  }
}

#[cfg(test)]
mod tests;
