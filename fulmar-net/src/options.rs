//! Options for dialling, accepting, and configuring TCP sockets.

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use crate::tls::{TlsClient, TlsServer};
use crate::{eyeballs::MIN_ATTEMPT_DELAY, proxy::ProxyOptions, resolve::Resolve};
use fulmar_proto::{OptionsError, Timeouts};
use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

/// Default Happy Eyeballs attempt delay (RFC 8305 §5).
const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Default TCP socket options returned by [`DialOptions::tcp`] and [`AcceptorOptions::tcp`] when
/// the caller has not installed an override.
const DEFAULT_TCP: TcpOptions = TcpOptions::new();

/// Which IP address families a [`Dialer`](crate::Dialer) considers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Family {
  /// Both IPv4 and IPv6 addresses.
  #[default]
  Any,
  /// IPv4 addresses only.
  Ipv4,
  /// IPv6 addresses only.
  Ipv6,
}

impl Family {
  pub(crate) const fn matches(self, addr: SocketAddr) -> bool {
    match self {
      Self::Any => true,
      Self::Ipv4 => addr.is_ipv4(),
      Self::Ipv6 => addr.is_ipv6(),
    }
  }
}

/// TCP keepalive parameters applied to connected or accepted sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
  idle: Duration,
  interval: Option<Duration>,
  count: Option<u32>,
}

impl Keepalive {
  /// Enables keepalive probes after `idle` without traffic.
  pub const fn new(idle: Duration) -> Self {
    Self {
      idle,
      interval: None,
      count: None,
    }
  }

  /// Idle duration before the first keepalive probe is sent.
  pub const fn idle(&self) -> Duration {
    self.idle
  }

  /// Time between consecutive keepalive probes, if configured.
  pub const fn interval(&self) -> Option<Duration> {
    self.interval
  }

  /// Maximum number of unanswered probes before dropping the connection, if configured.
  pub const fn count(&self) -> Option<u32> {
    self.count
  }

  /// Sets the interval between consecutive keepalive probes.
  #[must_use]
  pub const fn with_interval(mut self, interval: Duration) -> Self {
    self.interval = Some(interval);
    self
  }

  /// Sets the maximum number of unanswered keepalive probes.
  #[must_use]
  pub const fn with_count(mut self, count: u32) -> Self {
    self.count = Some(count);
    self
  }
}

/// TCP socket options applied after connecting or accepting.
///
/// An option that the operating system refuses is logged as a warning in the trace, and never
/// causes the connection to fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpOptions {
  nodelay: bool,
  keepalive: Option<Keepalive>,
  user_timeout: Option<Duration>,
  notsent_lowat: Option<u32>,
}

impl TcpOptions {
  /// Default TCP options: `TCP_NODELAY` enabled, keepalive and Linux-specific options unset.
  pub const fn new() -> Self {
    Self {
      nodelay: true,
      keepalive: None,
      user_timeout: None,
      notsent_lowat: None,
    }
  }

  /// Whether `TCP_NODELAY` is enabled (default: `true`).
  pub const fn nodelay(&self) -> bool {
    self.nodelay
  }

  /// Configured TCP keepalive parameters, if any (default: `None`).
  pub const fn keepalive(&self) -> Option<Keepalive> {
    self.keepalive
  }

  /// Linux and Android `TCP_USER_TIMEOUT`, if any (default: `None`).
  pub const fn user_timeout(&self) -> Option<Duration> {
    self.user_timeout
  }

  /// Linux and Android `TCP_NOTSENT_LOWAT`, if any (default: `None`).
  pub const fn notsent_lowat(&self) -> Option<u32> {
    self.notsent_lowat
  }

  /// Sets `TCP_NODELAY` (default: `true`).
  #[must_use]
  pub const fn with_nodelay(mut self, yes: bool) -> Self {
    self.nodelay = yes;
    self
  }

  /// Sets TCP keepalive parameters (default: `None`).
  #[must_use]
  pub const fn with_keepalive(mut self, keepalive: Option<Keepalive>) -> Self {
    self.keepalive = keepalive;
    self
  }

  /// Linux and Android: how long sent bytes may stay unacknowledged before the connection fails.
  /// No effect elsewhere. Default: `None`.
  #[must_use]
  pub const fn with_user_timeout(mut self, limit: Option<Duration>) -> Self {
    self.user_timeout = limit;
    self
  }

  /// Linux and Android: how many bytes may lie in the kernel that it cannot send yet. No effect
  /// elsewhere. Default: `None`.
  #[must_use]
  pub const fn with_notsent_lowat(mut self, bytes: Option<u32>) -> Self {
    self.notsent_lowat = bytes;
    self
  }

  pub(crate) fn validate(&self) -> Result<(), OptionsError> {
    if let Some(keepalive) = self.keepalive
      && (keepalive.idle.is_zero()
        || keepalive.interval.is_some_and(|limit| limit.is_zero())
        || keepalive.count == Some(0))
    {
      return Err(OptionsError::new("keepalive"));
    }
    Ok(())
  }

  /// Applies the configured options to `tcp`, logging a warning on any system refusal.
  pub(crate) fn apply<T: agnostic_net::TcpStream>(&self, tcp: &T) {
    if let Err(err) = agnostic_net::TcpStream::set_nodelay(tcp, self.nodelay) {
      fulmar_trace::warn!(
        option = "tcp_nodelay",
        error = %err,
        "could not set TCP option"
      );
    }

    #[cfg(any(unix, windows))]
    self.apply_socket_options(socket2::SockRef::from(tcp));

    #[cfg(not(any(unix, windows)))]
    {
      let _ = (self.keepalive, self.user_timeout, self.notsent_lowat);
    }
  }

  /// Applies the optional probe `SO_SNDBUF` override to a dialled client socket and records the
  /// kernel-reported buffer size.
  pub(crate) fn apply_client_probe_sndbuf<T: agnostic_net::TcpStream>(tcp: &T) {
    #[cfg(any(unix, windows))]
    {
      let sock = socket2::SockRef::from(tcp);
      if let Some(size) = crate::probe::so_sndbuf_override() {
        let _ = sock.set_send_buffer_size(size);
      }
      if let Ok(actual) = sock.send_buffer_size() {
        crate::probe::record_actual_so_sndbuf(actual);
      }
    }
    #[cfg(not(any(unix, windows)))]
    {
      let _ = tcp;
    }
  }

  /// Applies the configured options to a blocking TCP stream, logging a warning on any refusal.
  #[cfg(feature = "blocking")]
  pub(crate) fn apply_std(&self, tcp: &std::net::TcpStream) {
    if let Err(err) = tcp.set_nodelay(self.nodelay) {
      fulmar_trace::warn!(
        option = "tcp_nodelay",
        error = %err,
        "could not set TCP option"
      );
    }

    #[cfg(any(unix, windows))]
    self.apply_socket_options(socket2::SockRef::from(tcp));

    #[cfg(not(any(unix, windows)))]
    {
      let _ = (self.keepalive, self.user_timeout, self.notsent_lowat);
    }
  }

  #[cfg(any(unix, windows))]
  fn apply_socket_options(&self, sock: socket2::SockRef<'_>) {
    if let Some(keepalive) = self.keepalive {
      let params = build_keepalive(keepalive);
      if let Err(err) = sock.set_tcp_keepalive(&params) {
        fulmar_trace::warn!(
          option = "tcp_keepalive",
          error = %err,
          "could not set TCP option"
        );
      }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
      if let Some(limit) = self.user_timeout
        && let Err(err) = sock.set_tcp_user_timeout(Some(limit))
      {
        fulmar_trace::warn!(
          option = "tcp_user_timeout",
          error = %err,
          "could not set TCP option"
        );
      }
      if let Some(bytes) = self.notsent_lowat
        && let Err(err) = sock.set_tcp_notsent_lowat(bytes)
      {
        fulmar_trace::warn!(
          option = "tcp_notsent_lowat",
          error = %err,
          "could not set TCP option"
        );
      }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
      let _ = (self.user_timeout, self.notsent_lowat);
    }
  }
}

#[cfg(any(
  target_os = "android",
  target_os = "dragonfly",
  target_os = "freebsd",
  target_os = "fuchsia",
  target_os = "illumos",
  target_os = "ios",
  target_os = "linux",
  target_os = "macos",
  target_os = "netbsd",
  target_os = "windows",
))]
fn build_keepalive(keepalive: Keepalive) -> socket2::TcpKeepalive {
  let mut params = socket2::TcpKeepalive::new().with_time(keepalive.idle);
  if let Some(interval) = keepalive.interval {
    params = params.with_interval(interval);
  }
  if let Some(count) = keepalive.count {
    params = params.with_retries(count);
  }
  params
}

#[cfg(all(
  any(unix, windows),
  not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "windows",
  ))
))]
fn build_keepalive(keepalive: Keepalive) -> socket2::TcpKeepalive {
  let _ = (keepalive.interval, keepalive.count);
  socket2::TcpKeepalive::new().with_time(keepalive.idle)
}

impl Default for TcpOptions {
  fn default() -> Self {
    Self::new()
  }
}

/// Configuration for [`Dialer`](crate::Dialer).
///
/// `Debug` prints flags, durations, and whether a custom resolver is installed, never a host or a
/// resolver's contents.
#[derive(Clone)]
pub struct DialOptions {
  tcp: Option<TcpOptions>,
  resolver: Option<Arc<dyn Resolve>>,
  proxy: Option<ProxyOptions>,
  family: Family,
  attempt_delay: Duration,
  timeouts: Timeouts,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: Option<TlsClient>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  peer_certificates: bool,
}

impl DialOptions {
  /// Default dial options: default [`TcpOptions`], system resolver, [`Family::Any`], 250 ms
  /// attempt delay, and [`Timeouts::client`].
  pub fn new() -> Self {
    Self {
      tcp: None,
      resolver: None,
      proxy: None,
      family: Family::Any,
      attempt_delay: DEFAULT_ATTEMPT_DELAY,
      timeouts: Timeouts::client(),
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      tls: None,
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      peer_certificates: false,
    }
  }

  /// Effective TCP socket options (the caller's override or [`TcpOptions::new`]).
  pub const fn tcp(&self) -> &TcpOptions {
    match &self.tcp {
      Some(tcp) => tcp,
      None => &DEFAULT_TCP,
    }
  }

  /// TCP socket options explicitly set through [`with_tcp`](Self::with_tcp), or `None` when none
  /// were set.
  pub const fn tcp_override(&self) -> Option<&TcpOptions> {
    self.tcp.as_ref()
  }

  /// Configured custom resolver, or `None` when [`SystemResolver`](crate::SystemResolver) is used.
  pub fn resolver(&self) -> Option<&Arc<dyn Resolve>> {
    self.resolver.as_ref()
  }

  /// Configured HTTP proxy options, if any.
  pub const fn proxy(&self) -> Option<&ProxyOptions> {
    self.proxy.as_ref()
  }

  /// Configured IP address family filter.
  pub const fn family(&self) -> Family {
    self.family
  }

  /// Configured Happy Eyeballs attempt delay.
  pub const fn attempt_delay(&self) -> Duration {
    self.attempt_delay
  }

  /// Configured timeouts (of which dialling uses `resolve`, `connect` and `tls`).
  pub const fn timeouts(&self) -> &Timeouts {
    &self.timeouts
  }

  /// Sets [`tcp`](Self::tcp).
  #[must_use]
  pub fn with_tcp(mut self, tcp: TcpOptions) -> Self {
    self.tcp = Some(tcp);
    self
  }

  /// Sets a custom [`Resolve`] implementation (default: [`SystemResolver`](crate::SystemResolver)).
  #[must_use]
  pub fn with_resolver(mut self, resolver: Arc<dyn Resolve>) -> Self {
    self.resolver = Some(resolver);
    self
  }

  /// Sets [`proxy`](Self::proxy) options for routing origins through an HTTP proxy.
  #[must_use]
  pub fn with_proxy(mut self, proxy: ProxyOptions) -> Self {
    self.proxy = Some(proxy);
    self
  }

  /// Sets [`family`](Self::family) (default: [`Family::Any`]).
  #[must_use]
  pub fn with_family(mut self, family: Family) -> Self {
    self.family = family;
    self
  }

  /// Sets [`attempt_delay`](Self::attempt_delay) (default: 250 ms; must be at least 10 ms).
  #[must_use]
  pub fn with_attempt_delay(mut self, delay: Duration) -> Self {
    self.attempt_delay = delay;
    self
  }

  /// Sets [`timeouts`](Self::timeouts) (default: [`Timeouts::client`]). Of these, dialling uses
  /// `resolve`, `connect` and `tls`.
  #[must_use]
  pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.timeouts = timeouts;
    self
  }

  /// What an `https` origin is dialled with. `None`: the first one takes
  /// [`TlsClient::default_roots`].
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  pub const fn tls(&self) -> Option<&TlsClient> {
    self.tls.as_ref()
  }

  /// Sets [`tls`](Self::tls).
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  #[must_use]
  pub fn with_tls(mut self, tls: TlsClient) -> Self {
    self.tls = Some(tls);
    self
  }

  /// Whether the certificates of a server are copied into the stream's
  /// [`ConnectInfo`](crate::ConnectInfo) (default: `false`).
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  pub const fn peer_certificates(&self) -> bool {
    self.peer_certificates
  }

  /// Sets [`peer_certificates`](Self::peer_certificates).
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  #[must_use]
  pub fn with_peer_certificates(mut self, yes: bool) -> Self {
    self.peer_certificates = yes;
    self
  }

  pub(crate) fn validate(&self) -> Result<(), OptionsError> {
    if self.attempt_delay < MIN_ATTEMPT_DELAY {
      return Err(OptionsError::new("attempt_delay"));
    }
    if self.timeouts.resolve().is_some_and(|limit| limit.is_zero()) {
      return Err(OptionsError::new("resolve"));
    }
    if self.timeouts.connect().is_some_and(|limit| limit.is_zero()) {
      return Err(OptionsError::new("connect"));
    }
    if self.timeouts.proxy().is_some_and(|limit| limit.is_zero()) {
      return Err(OptionsError::new("proxy"));
    }
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if self.timeouts.tls().is_some_and(|limit| limit.is_zero()) {
      return Err(OptionsError::new("tls"));
    }
    if let Some(tcp) = &self.tcp {
      tcp.validate()?;
    }
    Ok(())
  }

  pub(crate) fn into_parts(self) -> DialParts {
    DialParts {
      tcp: self.tcp.unwrap_or(DEFAULT_TCP),
      resolver: self.resolver,
      proxy: self.proxy,
      family: self.family,
      attempt_delay: self.attempt_delay,
      timeouts: self.timeouts,
    }
  }
}

pub(crate) struct DialParts {
  pub(crate) tcp: TcpOptions,
  pub(crate) resolver: Option<Arc<dyn Resolve>>,
  pub(crate) proxy: Option<ProxyOptions>,
  pub(crate) family: Family,
  pub(crate) attempt_delay: Duration,
  pub(crate) timeouts: Timeouts,
}

impl Default for DialOptions {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for DialOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut f = f.debug_struct("DialOptions");
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    f.field("has_tls", &self.tls.is_some())
      .field("peer_certificates", &self.peer_certificates);
    f.field("tcp", self.tcp())
      .field("has_custom_resolver", &self.resolver.is_some())
      .field("proxy", &self.proxy)
      .field("family", &self.family)
      .field("attempt_delay", &self.attempt_delay)
      .field("timeouts", &self.timeouts)
      .finish()
  }
}

/// Configuration for [`Acceptor`](crate::Acceptor).
#[derive(Clone)]
pub struct AcceptorOptions {
  tcp: Option<TcpOptions>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: Option<TlsServer>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls_timeout: Option<Duration>,
}

impl AcceptorOptions {
  /// Default acceptor options with default [`TcpOptions`], and without TLS.
  pub fn new() -> Self {
    Self {
      tcp: None,
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      tls: None,
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      tls_timeout: Timeouts::server().tls(),
    }
  }

  /// Effective TCP socket options (the caller's override or [`TcpOptions::new`]).
  pub const fn tcp(&self) -> &TcpOptions {
    match &self.tcp {
      Some(tcp) => tcp,
      None => &DEFAULT_TCP,
    }
  }

  /// TCP socket options explicitly set through [`with_tcp`](Self::with_tcp), or `None` when none
  /// were set.
  pub const fn tcp_override(&self) -> Option<&TcpOptions> {
    self.tcp.as_ref()
  }

  /// Sets [`tcp`](Self::tcp).
  #[must_use]
  pub fn with_tcp(mut self, tcp: TcpOptions) -> Self {
    self.tcp = Some(tcp);
    self
  }

  /// What every client is served with. `None`: clients speak without TLS.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  pub const fn tls(&self) -> Option<&TlsServer> {
    self.tls.as_ref()
  }

  /// Sets [`tls`](Self::tls).
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  #[must_use]
  pub fn with_tls(mut self, tls: TlsServer) -> Self {
    self.tls = Some(tls);
    self
  }

  /// How long a handshake may take: 10 s. `None`: as long as it likes.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  pub const fn tls_timeout(&self) -> Option<Duration> {
    self.tls_timeout
  }

  /// Sets [`tls_timeout`](Self::tls_timeout).
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  #[must_use]
  pub fn with_tls_timeout(mut self, limit: Option<Duration>) -> Self {
    self.tls_timeout = limit;
    self
  }
}

impl Default for AcceptorOptions {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for AcceptorOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut f = f.debug_struct("AcceptorOptions");
    f.field("tcp", self.tcp());
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    f.field("tls", &self.tls)
      .field("tls_timeout", &self.tls_timeout);
    f.finish()
  }
}

#[cfg(test)]
mod tests;
