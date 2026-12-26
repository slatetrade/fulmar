//! Client connection options shared between the async and blocking HTTP/1.1 drivers.

use fulmar_proto::{Bytes, Limits, Timeouts};
use std::fmt;

/// Limits, timeouts, and forward-proxy mode for an HTTP/1.1 client connection.
///
/// The default is the client's: [`Limits::client`], [`Timeouts::client`], and direct origin-form
/// requests. `Debug` never prints proxy authorization credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientOptions {
  limits: Limits,
  timeouts: Timeouts,
  forward_proxy: bool,
  proxy_authorization: Option<Bytes>,
}

impl ClientOptions {
  /// Creates client options with [`Limits::client`] and [`Timeouts::client`].
  pub const fn new() -> Self {
    Self {
      limits: Limits::client(),
      timeouts: Timeouts::client(),
      forward_proxy: false,
      proxy_authorization: None,
    }
  }

  /// Replaces the connection limits.
  #[must_use]
  pub const fn with_limits(mut self, limits: Limits) -> Self {
    self.limits = limits;
    self
  }

  /// Replaces the connection timeouts.
  #[must_use]
  pub const fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.timeouts = timeouts;
    self
  }

  /// Marks this connection as ending at an HTTP forward proxy: every request goes out in
  /// absolute-form (RFC 9112 §3.2.2) with `authorization` as `proxy-authorization` when the
  /// request does not already supply one.
  #[must_use]
  pub fn with_forward_proxy(mut self, authorization: Option<Bytes>) -> Self {
    self.forward_proxy = true;
    self.proxy_authorization = authorization;
    self
  }

  /// The configured connection limits.
  pub const fn limits(&self) -> &Limits {
    &self.limits
  }

  /// The configured connection timeouts.
  pub const fn timeouts(&self) -> &Timeouts {
    &self.timeouts
  }

  pub(crate) const fn is_forward_proxy(&self) -> bool {
    self.forward_proxy
  }

  pub(crate) fn proxy_authorization(&self) -> Option<Bytes> {
    self.proxy_authorization.clone()
  }
}

impl fmt::Debug for ClientOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientOptions")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("forward_proxy", &self.forward_proxy)
      .field(
        "has_proxy_authorization",
        &self.proxy_authorization.is_some(),
      )
      .finish()
  }
}

impl Default for ClientOptions {
  fn default() -> Self {
    Self::new()
  }
}
