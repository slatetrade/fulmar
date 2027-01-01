//! Client configuration, option validation, and conversion into dial options.

use fulmar_net::DialOptions;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use fulmar_proto::Origin;
use fulmar_proto::{
  Fields, InvalidField, Limits, OptionsError, Timeouts, Version, pool::PoolLimits,
};
use std::{fmt, time::Duration};

/// Compact ordered list of up to two HTTP versions (`HTTP/2` and/or `HTTP/1.1`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SmallVersions {
  items: [Version; 2],
  len: u8,
}

impl SmallVersions {
  #[cfg(not(feature = "h2"))]
  pub(crate) const fn http11_only() -> Self {
    Self {
      items: [Version::Http11, Version::Http11],
      len: 1,
    }
  }

  #[cfg(feature = "h2")]
  pub(crate) fn from_validated(slice: &[Version]) -> Self {
    let mut items = [Version::Http11; 2];
    let mut len = 0u8;
    for &version in slice {
      if let Some(slot) = items.get_mut(usize::from(len)) {
        *slot = version;
        len = len.saturating_add(1);
      }
    }
    Self { items, len }
  }

  pub(crate) fn as_slice(&self) -> &[Version] {
    self.items.get(..usize::from(self.len)).unwrap_or_default()
  }

  #[cfg(feature = "h2")]
  pub(crate) fn contains(&self, version: Version) -> bool {
    self.as_slice().contains(&version)
  }

  /// Copies every version `<= at_most` into `out` in configured order and returns the prefix.
  #[cfg(feature = "h2")]
  pub(crate) fn at_most<'a>(&self, at_most: Version, out: &'a mut [Version; 2]) -> &'a [Version] {
    let mut n = 0usize;
    for &version in self.as_slice() {
      if version <= at_most
        && let Some(slot) = out.get_mut(n)
      {
        *slot = version;
        n = n.saturating_add(1);
      }
    }
    out.get(..n).unwrap_or_default()
  }
}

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
  #[cfg(feature = "h2")]
  versions: Vec<Version>,
  #[cfg(feature = "h2")]
  h2_prior_knowledge: bool,
  #[cfg(feature = "h2")]
  h2: fulmar_h2::Options,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  http3: bool,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  http3_at: Vec<Origin>,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  h3: fulmar_h3::ClientOptions,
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
      #[cfg(feature = "h2")]
      versions: vec![Version::H2, Version::Http11],
      #[cfg(feature = "h2")]
      h2_prior_knowledge: false,
      #[cfg(feature = "h2")]
      h2: fulmar_h2::Options::client(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      http3: false,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      http3_at: Vec::new(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      h3: fulmar_h3::ClientOptions::default(),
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

  /// Configured HTTP versions offered by ALPN in preference order (default: `[H2, Http11]`).
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  pub fn versions(&self) -> &[Version] {
    &self.versions
  }

  /// Whether plain `http` origins are spoken to in HTTP/2 with prior knowledge (default: `false`).
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  pub const fn h2_prior_knowledge(&self) -> bool {
    self.h2_prior_knowledge
  }

  /// Configured HTTP/2-specific connection options.
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  pub const fn h2(&self) -> &fulmar_h2::Options {
    &self.h2
  }

  /// Whether HTTP/3 is discovered where a server offers it in `Alt-Svc` (default: `false`).
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  pub const fn http3(&self) -> bool {
    self.http3
  }

  /// The origins that this client tries over HTTP/3 (default: none).
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  pub fn http3_at(&self) -> &[Origin] {
    &self.http3_at
  }

  /// Configured HTTP/3-specific connection options.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  pub const fn h3(&self) -> &fulmar_h3::ClientOptions {
    &self.h3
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

  /// The versions that this client speaks.
  ///
  /// An `https` origin is offered them by ALPN, the first one first. Default: HTTP/2, then
  /// HTTP/1.1.
  ///
  /// Cargo turns a feature on for every crate in the dependency graph. A program that must not
  /// change its HTTP version because another crate enables `h2` names its versions here.
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  #[must_use]
  pub fn with_versions(mut self, versions: &[Version]) -> Self {
    self.versions = versions.to_vec();
    self
  }

  /// `http` origins are spoken to in HTTP/2 without asking (RFC 9113 section 3.3).
  ///
  /// Default: `false`, and `http` origins get HTTP/1.1.
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  #[must_use]
  pub fn with_h2_prior_knowledge(mut self, yes: bool) -> Self {
    self.h2_prior_knowledge = yes;
    self
  }

  /// What only HTTP/2 has: windows, keepalive, the size of a burst.
  ///
  /// Its limits and timeouts are replaced by those of this client, and its `max_queued` is taken
  /// from [`PoolLimits::max_waiters_per_origin`].
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  #[must_use]
  pub fn with_h2(mut self, options: fulmar_h2::Options) -> Self {
    self.h2 = options;
    self
  }

  /// HTTP/3 where a server offers it in `Alt-Svc`. Off by default. It stands beside
  /// [`with_versions`](Self::with_versions), which says what is spoken over TCP.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  #[must_use]
  pub fn with_http3(mut self, yes: bool) -> Self {
    self.http3 = yes;
    self
  }

  /// Origins that speak HTTP/3, on the UDP port of the same number. Nobody has to wait for a first
  /// answer over TCP there.
  ///
  /// None by default, and then this client sends no UDP packet. An origin where HTTP/3 has failed is
  /// left alone from then on. That does not hold for a closed UDP port: anybody can send the message
  /// that says so, and each dial asks the port again.
  ///
  /// A connection is made over HTTP/3 first, and over TCP beside it if that has failed or takes too
  /// long. Both begin at once if the dial before ended with its request. If TCP is ready first,
  /// HTTP/3 goes on for as long as `connect` allows, or for 10 s if that has no limit, and is there
  /// for the next request. Nothing goes over UDP to an origin behind a proxy.
  ///
  /// [`with_versions`](Self::with_versions) says what is spoken over TCP, and does not name HTTP/3.
  ///
  /// [`ClientHandle::new`](crate::ClientHandle::new) refuses an origin that is not https, and any on
  /// a network without HTTP/3. The blocking client has no HTTP/3, and does not look at them.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  #[must_use]
  pub fn with_http3_at(mut self, origins: impl IntoIterator<Item = Origin>) -> Self {
    self.http3_at = origins.into_iter().collect();
    self
  }

  /// What only HTTP/3 has: windows, keep-alive, the local address.
  ///
  /// The limits on messages, the timeouts and `max_queued` are those of this client. TLS too, unless
  /// `options` has one. `options` is checked only if [`with_http3`](Self::with_http3) is on or
  /// [`with_http3_at`](Self::with_http3_at) names an origin.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  #[must_use]
  pub fn with_h3(mut self, options: fulmar_h3::ClientOptions) -> Self {
    self.h3 = options;
    self
  }

  /// Validates all client options and decomposes them into dial, pool, protocol, and client config.
  pub(crate) fn validate_and_split(self) -> Result<SplitClientOptions, OptionsError> {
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

    #[cfg(feature = "h2")]
    let (versions, h2) = {
      if self.versions.is_empty() {
        return Err(OptionsError::new("versions"));
      }
      let mut seen_h1 = false;
      let mut seen_h2 = false;
      for &version in &self.versions {
        match version {
          Version::Http11 => {
            if seen_h1 {
              return Err(OptionsError::new("versions"));
            }
            seen_h1 = true;
          }
          Version::H2 => {
            if seen_h2 {
              return Err(OptionsError::new("versions"));
            }
            seen_h2 = true;
          }
          _ => return Err(OptionsError::new("versions")),
        }
      }
      if self.h2_prior_knowledge && !seen_h2 {
        return Err(OptionsError::new("h2_prior_knowledge"));
      }
      let h2 = self
        .h2
        .with_limits(self.limits)
        .with_timeouts(self.timeouts)
        .with_max_queued(self.pool.max_waiters_per_origin().max(1));
      h2.check()?;
      (SmallVersions::from_validated(&self.versions), h2)
    };
    #[cfg(not(feature = "h2"))]
    let versions = SmallVersions::http11_only();
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let h3 = {
      let limits = self
        .h3
        .limits()
        .with_common(self.limits)
        .with_max_queued(self.pool.max_waiters_per_origin().max(1));
      self.h3.with_limits(limits).with_timeouts(self.timeouts)
    };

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
      versions,
    };
    Ok(SplitClientOptions {
      dial,
      pool: self.pool,
      limits: self.limits,
      timeouts: self.timeouts,
      config,
      #[cfg(feature = "h2")]
      h2,
      #[cfg(feature = "h2")]
      h2_prior_knowledge: self.h2_prior_knowledge,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      http3: self.http3,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      http3_at: self.http3_at,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      h3,
    })
  }
}

impl Default for ClientOptions {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for ClientOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut s = f.debug_struct("ClientOptions");
    s.field("dial", &self.dial)
      .field("pool", &self.pool)
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("default_fields", &self.default_fields)
      .field("user_agent_len", &self.user_agent.as_ref().map(String::len))
      .field("decompress", &self.decompress)
      .field("https_only", &self.https_only)
      .field("redirects", &self.redirects);
    #[cfg(feature = "h2")]
    s.field("versions", &self.versions)
      .field("h2_prior_knowledge", &self.h2_prior_knowledge)
      .field("h2", &self.h2);
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    s.field("http3", &self.http3)
      .field("http3_at", &self.http3_at.len())
      .field("h3", &self.h3);
    s.finish()
  }
}

/// Validated parts produced by [`ClientOptions::validate_and_split`].
pub(crate) struct SplitClientOptions {
  pub(crate) dial: DialOptions,
  pub(crate) pool: PoolLimits,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) config: ClientConfig,
  #[cfg(feature = "h2")]
  pub(crate) h2: fulmar_h2::Options,
  #[cfg(feature = "h2")]
  pub(crate) h2_prior_knowledge: bool,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  pub(crate) http3: bool,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  pub(crate) http3_at: Vec<Origin>,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  pub(crate) h3: fulmar_h3::ClientOptions,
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
  pub(crate) versions: SmallVersions,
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
