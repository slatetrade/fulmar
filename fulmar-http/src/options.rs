//! Client configuration, option validation, and conversion into dial options.

use fulmar_net::DialOptions;
use fulmar_proto::{Fields, InvalidField, Limits, OptionsError, Timeouts, pool::PoolLimits};
use std::{fmt, time::Duration};

/// Request header names controlled by dedicated [`fulmar_proto::Request`] setters and therefore
/// refused as default fields.
const RESERVED_REQUEST_FIELDS: [&str; 4] =
  ["content-length", "transfer-encoding", "expect", "upgrade"];

/// Configuration for [`ClientHandle`](crate::ClientHandle).
///
/// Defaults: [`Limits::client`], [`Timeouts::client`] (no `total` timeout),
/// [`PoolLimits::default`], decompression enabled when the `decompress` feature is on, no
/// `User-Agent`, plain `http` origins allowed, and automatic redirects disabled (`0`).
///
/// `Debug` prints counts, flags, and lengths — never field values or the `User-Agent` text.
#[derive(Clone)]
pub struct ClientOptions {
  dial: DialOptions,
  pool: PoolLimits,
  limits: Limits,
  timeouts: Timeouts,
  default_fields: Fields,
  user_agent: Option<String>,
  decompress: bool,
  https_only: bool,
  redirects: u32,
}

impl ClientOptions {
  /// Default client options.
  pub fn new() -> Self {
    Self {
      dial: DialOptions::new(),
      pool: PoolLimits::default(),
      limits: Limits::client(),
      timeouts: Timeouts::client(),
      default_fields: Fields::new(),
      user_agent: None,
      decompress: cfg!(feature = "decompress"),
      https_only: false,
      redirects: 0,
    }
  }

  /// Configured dial options (TLS, resolver, TCP socket options, and address family).
  pub const fn dial(&self) -> &DialOptions {
    &self.dial
  }

  /// Configured connection-pool limits.
  pub const fn pool(&self) -> &PoolLimits {
    &self.pool
  }

  /// Configured message and decompression limits.
  pub const fn limits(&self) -> &Limits {
    &self.limits
  }

  /// Configured exchange and transport timeouts.
  pub const fn timeouts(&self) -> &Timeouts {
    &self.timeouts
  }

  /// Default fields sent with every request that does not already carry a field of the same name.
  pub const fn default_fields(&self) -> &Fields {
    &self.default_fields
  }

  /// Default `User-Agent` value, if configured.
  pub fn user_agent(&self) -> Option<&str> {
    self.user_agent.as_deref()
  }

  /// Whether automatic response decompression (`gzip`, `deflate`) is enabled.
  #[cfg(feature = "decompress")]
  #[cfg_attr(docsrs, doc(cfg(feature = "decompress")))]
  pub const fn decompress(&self) -> bool {
    self.decompress
  }

  /// Whether plain `http` origins are refused before name resolution.
  pub const fn https_only(&self) -> bool {
    self.https_only
  }

  /// Maximum number of redirects followed automatically (default: `0`).
  pub const fn redirects(&self) -> u32 {
    self.redirects
  }

  /// Sets dial options (TLS, resolver, TCP socket options, address family).
  ///
  /// The timeouts inside `options` are replaced by [`timeouts`](Self::timeouts) when the client is
  /// constructed.
  #[must_use]
  pub fn with_dial(mut self, options: DialOptions) -> Self {
    self.dial = options;
    self
  }

  /// Sets connection-pool limits.
  #[must_use]
  pub fn with_pool(mut self, limits: PoolLimits) -> Self {
    self.pool = limits;
    self
  }

  /// Sets message and decompression limits.
  #[must_use]
  pub fn with_limits(mut self, limits: Limits) -> Self {
    self.limits = limits;
    self
  }

  /// Sets timeouts for dialling, pool waiting, and exchanges.
  #[must_use]
  pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.timeouts = timeouts;
    self
  }

  /// Sets the total per-exchange timeout (shorthand for [`Timeouts::with_total`]).
  #[must_use]
  pub fn with_total_timeout(mut self, limit: Duration) -> Self {
    self.timeouts = self.timeouts.with_total(Some(limit));
    self
  }

  /// Sets default fields sent with every request that has no field of that name.
  ///
  /// Sensitive marks on fields are preserved on every request they are added to. Reserved request
  /// fields (`content-length`, `transfer-encoding`, `expect`, `upgrade`) are refused by
  /// [`ClientHandle::new`](crate::ClientHandle::new).
  #[must_use]
  pub fn with_default_fields(mut self, fields: Fields) -> Self {
    self.default_fields = fields;
    self
  }

  /// Sets the `User-Agent` header sent with every request that has no `user-agent` field.
  ///
  /// # Errors
  ///
  /// Returns [`InvalidField`] if `value` is not a valid HTTP field value or begins/ends with
  /// whitespace.
  pub fn with_user_agent(mut self, value: &str) -> Result<Self, InvalidField> {
    let mut check = Fields::new();
    check.append("user-agent", value)?;
    self.user_agent = Some(value.to_owned());
    Ok(self)
  }

  /// Enables or disables automatic `Accept-Encoding: gzip, deflate` injection and response
  /// decompression (default: `true`).
  #[cfg(feature = "decompress")]
  #[cfg_attr(docsrs, doc(cfg(feature = "decompress")))]
  #[must_use]
  pub fn with_decompress(mut self, yes: bool) -> Self {
    self.decompress = yes;
    self
  }

  /// Refuses plain `http` origins with [`ErrorKind::InvalidMessage`](fulmar_proto::ErrorKind::InvalidMessage)
  /// before any name lookup when `yes` is `true` (default: `false`).
  #[must_use]
  pub fn with_https_only(mut self, yes: bool) -> Self {
    self.https_only = yes;
    self
  }

  /// Sets the maximum number of redirects to follow automatically (default: `0`).
  ///
  /// Redirects are off by default because a server that may redirect decides whom this client
  /// talks to: a signed request or one carrying credentials belongs to one origin unless the
  /// caller explicitly opts in. With `0`, every `3xx` answer is returned directly without copying
  /// the request. When one or more redirects are followed,
  /// [`Response::redirected_to`](crate::Response::redirected_to) names the last URI that
  /// answered.
  #[must_use]
  pub fn with_redirects(mut self, most: u32) -> Self {
    self.redirects = most;
    self
  }

  /// Validates all client options and decomposes them into dial, pool, protocol, and client config.
  pub(crate) fn validate_and_split(
    self,
  ) -> Result<(DialOptions, PoolLimits, Limits, Timeouts, ClientConfig), OptionsError> {
    validate_timeouts(&self.timeouts)?;
    if self.pool.max_connections_per_origin() == 0 {
      return Err(OptionsError::new("max_connections_per_origin"));
    }
    if self.pool.max_connections() == 0 {
      return Err(OptionsError::new("max_connections"));
    }
    if self.pool.urgent_reserve() >= self.pool.max_connections_per_origin() {
      return Err(OptionsError::new("urgent_reserve"));
    }
    if self.limits.max_expansion() == Some(0) {
      return Err(OptionsError::new("max_expansion"));
    }
    for field in self.default_fields.iter() {
      if RESERVED_REQUEST_FIELDS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(field.name()))
      {
        return Err(OptionsError::new("default_fields"));
      }
    }

    let dial = self.dial.with_timeouts(self.timeouts);
    let config = ClientConfig {
      #[cfg(feature = "decompress")]
      limits: self.limits,
      total_timeout: self.timeouts.total(),
      default_fields: self.default_fields,
      user_agent: self.user_agent,
      decompress: self.decompress,
      https_only: self.https_only,
      redirects: self.redirects,
    };
    Ok((dial, self.pool, self.limits, self.timeouts, config))
  }
}

impl Default for ClientOptions {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for ClientOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientOptions")
      .field("dial", &self.dial)
      .field("pool", &self.pool)
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("default_fields", &self.default_fields)
      .field("user_agent_len", &self.user_agent.as_ref().map(String::len))
      .field("decompress", &self.decompress)
      .field("https_only", &self.https_only)
      .field("redirects", &self.redirects)
      .finish()
  }
}

/// Validated, immutable client settings kept inside the shared [`Client`](crate::client::Client).
pub(crate) struct ClientConfig {
  #[cfg(feature = "decompress")]
  pub(crate) limits: Limits,
  pub(crate) total_timeout: Option<Duration>,
  pub(crate) default_fields: Fields,
  pub(crate) user_agent: Option<String>,
  pub(crate) decompress: bool,
  pub(crate) https_only: bool,
  pub(crate) redirects: u32,
}

fn validate_timeouts(timeouts: &Timeouts) -> Result<(), OptionsError> {
  let checks: [(&'static str, Option<Duration>); 14] = [
    ("resolve", timeouts.resolve()),
    ("connect", timeouts.connect()),
    ("proxy", timeouts.proxy()),
    ("tls", timeouts.tls()),
    ("pool_wait", timeouts.pool_wait()),
    ("request_head", timeouts.request_head()),
    ("continue_wait", timeouts.continue_wait()),
    ("response_head", timeouts.response_head()),
    ("body", timeouts.body()),
    ("write", timeouts.write()),
    ("idle", timeouts.idle()),
    ("linger", timeouts.linger()),
    ("drain", timeouts.drain()),
    ("total", timeouts.total()),
  ];
  for (name, limit) in checks {
    if limit.is_some_and(|duration| duration.is_zero()) {
      return Err(OptionsError::new(name));
    }
  }
  Ok(())
}
