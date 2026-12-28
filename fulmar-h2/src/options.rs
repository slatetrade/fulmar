//! HTTP/2 connection options, scheduling modes, and keepalive settings.

use fulmar_proto::{Limits, OptionsError, Timeouts};
use std::{fmt, time::Duration};

const MIN_CONNECTION_WINDOW: u32 = 65_535;
const MAX_WINDOW: u32 = 0x7fff_ffff;
const MIN_STREAM_WINDOW: u32 = 16 * 1024;
const MIN_WRITE_BURST: usize = 16 * 1024;
const MAX_WRITE_BURST: usize = 1024 * 1024;
const HEADER_FIELD_OVERHEAD: usize = 32;
const DEFAULT_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// How outbound `DATA` frames of the same urgency are scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheduling {
  /// Uses RFC 9218 ordering once the client sends a priority signal, and [`Share`](Self::Share)
  /// until then.
  Auto,
  /// Streams of the same urgency share bandwidth in round-robin order.
  Share,
  /// Uses RFC 9218 defaults even for clients that send no priority signal.
  Rfc9218,
}

/// Settings for HTTP/2 `PING` keepalives on quiet connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeepAlive {
  interval: Duration,
  timeout: Duration,
  while_idle: bool,
}

impl KeepAlive {
  /// Sends a `PING` after `interval` without an octet from the peer.
  ///
  /// The timeout defaults to 20 seconds and keepalives do not run while idle.
  #[inline]
  pub const fn new(interval: Duration) -> Self {
    Self {
      interval,
      timeout: DEFAULT_KEEP_ALIVE_TIMEOUT,
      while_idle: false,
    }
  }

  /// Sets how long to wait for any octet from the peer after sending a keepalive `PING`.
  #[must_use]
  #[inline]
  pub const fn with_timeout(mut self, timeout: Duration) -> Self {
    self.timeout = timeout;
    self
  }

  /// Sets whether keepalive `PING`s are also sent when no stream is open.
  #[must_use]
  #[inline]
  pub const fn with_while_idle(mut self, on: bool) -> Self {
    self.while_idle = on;
    self
  }

  /// How long a connection stays quiet before a keepalive `PING` is sent.
  #[inline]
  pub const fn interval(&self) -> Duration {
    self.interval
  }

  /// How long to wait for any octet after a keepalive `PING` before closing the connection.
  #[inline]
  pub const fn timeout(&self) -> Duration {
    self.timeout
  }

  /// Whether keepalive `PING`s are also sent when no stream is open.
  #[inline]
  pub const fn while_idle(&self) -> bool {
    self.while_idle
  }
}

/// Configuration for an HTTP/2 client or server connection.
///
/// Start from [`Options::client`] or [`Options::server`], adjust individual settings with the
/// `with_*` builders, and call [`Options::check`] to validate that the combination is consistent.
#[derive(Clone, PartialEq, Eq)]
pub struct Options {
  is_client: bool,
  limits: Limits,
  timeouts: Timeouts,
  max_concurrent_streams: u32,
  max_queued: usize,
  connection_window: u32,
  stream_window: u32,
  max_stream_window: u32,
  write_burst: usize,
  handshake: Option<Duration>,
  max_age: Option<Duration>,
  keep_alive: Option<KeepAlive>,
  scheduling: Scheduling,
  extended_connect: bool,
}

impl Options {
  /// Defaults for an HTTP/2 client connection.
  pub const fn client() -> Self {
    Self {
      is_client: true,
      limits: Limits::client(),
      timeouts: Timeouts::client(),
      max_concurrent_streams: 1_024,
      max_queued: 1_024,
      connection_window: 8 * 1024 * 1024,
      stream_window: 1024 * 1024,
      max_stream_window: 4 * 1024 * 1024,
      write_burst: 64 * 1024,
      handshake: Some(Duration::from_secs(10)),
      max_age: None,
      keep_alive: None,
      scheduling: Scheduling::Share,
      extended_connect: false,
    }
  }

  /// Defaults for an HTTP/2 server connection.
  pub const fn server() -> Self {
    Self {
      is_client: false,
      limits: Limits::server(),
      timeouts: Timeouts::server(),
      max_concurrent_streams: 128,
      max_queued: 0,
      connection_window: 2 * 1024 * 1024,
      stream_window: 65_535,
      max_stream_window: 1024 * 1024,
      write_burst: 64 * 1024,
      handshake: Some(Duration::from_secs(10)),
      max_age: None,
      keep_alive: Some(KeepAlive::new(Duration::from_secs(60))),
      scheduling: Scheduling::Auto,
      extended_connect: false,
    }
  }

  /// Shared message and head limits.
  #[inline]
  pub const fn limits(&self) -> &Limits {
    &self.limits
  }

  /// Sets [`limits`](Self::limits).
  #[must_use]
  #[inline]
  pub const fn with_limits(mut self, limits: Limits) -> Self {
    self.limits = limits;
    self
  }

  /// Shared connection and exchange timeouts.
  ///
  /// [`Timeouts::write`] also bounds what the transport has taken and not flushed. A boxed
  /// transport shows no progress before its flush is done, so it must pass on one batch of up to
  /// [`write_burst`](Self::write_burst) octets within that time. Without that limit a flush that
  /// hangs keeps the connection for ever: `linger` begins only behind it.
  #[inline]
  pub const fn timeouts(&self) -> &Timeouts {
    &self.timeouts
  }

  /// Sets [`timeouts`](Self::timeouts).
  #[must_use]
  #[inline]
  pub const fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.timeouts = timeouts;
    self
  }

  /// Maximum number of concurrent streams.
  ///
  /// On a server this is the limit announced in `SETTINGS_MAX_CONCURRENT_STREAMS` (default 128).
  /// On a client it caps how many requests are open at once even if the server advertises more
  /// (default 1,024), so memory held on this side is never decided by the peer.
  ///
  /// For servers, raising this very high carries a CPU cost: a peer can keep one core busy with
  /// 1 MB/s of `SETTINGS` frames if 10,000 streams are open.
  #[inline]
  pub const fn max_concurrent_streams(&self) -> u32 {
    self.max_concurrent_streams
  }

  /// Sets [`max_concurrent_streams`](Self::max_concurrent_streams).
  #[must_use]
  #[inline]
  pub const fn with_max_concurrent_streams(mut self, max_concurrent_streams: u32) -> Self {
    self.max_concurrent_streams = max_concurrent_streams;
    self
  }

  /// Maximum number of client requests waiting for a stream slot.
  ///
  /// Default is 1,024 on a client; unused (0) on a server.
  #[inline]
  pub const fn max_queued(&self) -> usize {
    self.max_queued
  }

  /// Sets [`max_queued`](Self::max_queued).
  #[must_use]
  #[inline]
  pub const fn with_max_queued(mut self, max_queued: usize) -> Self {
    self.max_queued = max_queued;
    self
  }

  /// Connection-level receive flow-control window in octets.
  ///
  /// Default is 2 MiB on a server and 8 MiB on a client.
  #[inline]
  pub const fn connection_window(&self) -> u32 {
    self.connection_window
  }

  /// Sets [`connection_window`](Self::connection_window).
  #[must_use]
  #[inline]
  pub const fn with_connection_window(mut self, connection_window: u32) -> Self {
    self.connection_window = connection_window;
    self
  }

  /// Initial per-stream receive flow-control window in octets.
  ///
  /// Default is 65,535 on a server and 1 MiB on a client.
  #[inline]
  pub const fn stream_window(&self) -> u32 {
    self.stream_window
  }

  /// Sets [`stream_window`](Self::stream_window).
  #[must_use]
  #[inline]
  pub const fn with_stream_window(mut self, stream_window: u32) -> Self {
    self.stream_window = stream_window;
    self
  }

  /// Upper bound to which a per-stream receive flow-control window may grow, in octets.
  ///
  /// Default is 1 MiB on a server and 4 MiB on a client.
  #[inline]
  pub const fn max_stream_window(&self) -> u32 {
    self.max_stream_window
  }

  /// Sets [`max_stream_window`](Self::max_stream_window).
  #[must_use]
  #[inline]
  pub const fn with_max_stream_window(mut self, max_stream_window: u32) -> Self {
    self.max_stream_window = max_stream_window;
    self
  }

  /// Maximum outbound batch size in octets assembled ahead of the transport.
  ///
  /// Default is 64 KiB on both clients and servers.
  #[inline]
  pub const fn write_burst(&self) -> usize {
    self.write_burst
  }

  /// Sets [`write_burst`](Self::write_burst).
  #[must_use]
  #[inline]
  pub const fn with_write_burst(mut self, write_burst: usize) -> Self {
    self.write_burst = write_burst;
    self
  }

  /// Maximum time to complete the initial `SETTINGS` exchange.
  ///
  /// Default is 10 seconds on both clients and servers.
  #[inline]
  pub const fn handshake(&self) -> Option<Duration> {
    self.handshake
  }

  /// Sets [`handshake`](Self::handshake).
  #[must_use]
  #[inline]
  pub const fn with_handshake(mut self, handshake: Option<Duration>) -> Self {
    self.handshake = handshake;
    self
  }

  /// Maximum lifetime of a connection before graceful shutdown begins.
  ///
  /// Off (`None`) by default on both clients and servers.
  #[inline]
  pub const fn max_age(&self) -> Option<Duration> {
    self.max_age
  }

  /// Sets [`max_age`](Self::max_age).
  #[must_use]
  #[inline]
  pub const fn with_max_age(mut self, max_age: Option<Duration>) -> Self {
    self.max_age = max_age;
    self
  }

  /// Keepalive `PING` configuration.
  ///
  /// Default is 60 s interval, 20 s timeout, not while idle on a server, and `None` on a client.
  #[inline]
  pub const fn keep_alive(&self) -> Option<KeepAlive> {
    self.keep_alive
  }

  /// Sets [`keep_alive`](Self::keep_alive).
  #[must_use]
  #[inline]
  pub const fn with_keep_alive(mut self, keep_alive: Option<KeepAlive>) -> Self {
    self.keep_alive = keep_alive;
    self
  }

  /// Outbound `DATA` frame scheduling mode.
  ///
  /// Default is [`Scheduling::Auto`] on a server and [`Scheduling::Share`] on a client.
  #[inline]
  pub const fn scheduling(&self) -> Scheduling {
    self.scheduling
  }

  /// Sets [`scheduling`](Self::scheduling).
  #[must_use]
  #[inline]
  pub const fn with_scheduling(mut self, scheduling: Scheduling) -> Self {
    self.scheduling = scheduling;
    self
  }

  /// Whether a server advertises RFC 8441 Extended `CONNECT`.
  ///
  /// Off (`false`) by default on both clients and servers.
  #[inline]
  pub const fn extended_connect(&self) -> bool {
    self.extended_connect
  }

  /// Sets [`extended_connect`](Self::extended_connect).
  #[must_use]
  #[inline]
  pub const fn with_extended_connect(mut self, extended_connect: bool) -> Self {
    self.extended_connect = extended_connect;
    self
  }

  /// Checks every setting for invalid or contradictory values, returning the first offending option
  /// name in declaration order.
  pub fn check(&self) -> Result<(), OptionsError> {
    if self.max_concurrent_streams == 0 {
      return Err(OptionsError::new("max_concurrent_streams"));
    }
    if self.is_client && self.max_queued == 0 {
      return Err(OptionsError::new("max_queued"));
    }
    if self.connection_window < MIN_CONNECTION_WINDOW || self.connection_window > MAX_WINDOW {
      return Err(OptionsError::new("connection_window"));
    }
    if self.stream_window < MIN_STREAM_WINDOW || self.stream_window > self.max_stream_window {
      return Err(OptionsError::new("stream_window"));
    }
    if self.max_stream_window > self.connection_window / 2 {
      return Err(OptionsError::new("max_stream_window"));
    }
    if self.write_burst < MIN_WRITE_BURST || self.write_burst > MAX_WRITE_BURST {
      return Err(OptionsError::new("write_burst"));
    }
    if let Some(ka) = self.keep_alive
      && (ka.interval.is_zero() || ka.timeout.is_zero())
    {
      return Err(OptionsError::new("keep_alive"));
    }
    let announced = self
      .limits
      .max_fields()
      .checked_mul(HEADER_FIELD_OVERHEAD)
      .and_then(|overhead| self.limits.max_head_bytes().checked_add(overhead));
    if !announced.is_some_and(|total| u32::try_from(total).is_ok()) {
      return Err(OptionsError::new("limits"));
    }
    Ok(())
  }
}

impl fmt::Debug for Options {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Options")
      .field("role", if self.is_client { &"client" } else { &"server" })
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("max_concurrent_streams", &self.max_concurrent_streams)
      .field("max_queued", &self.max_queued)
      .field("connection_window", &self.connection_window)
      .field("stream_window", &self.stream_window)
      .field("max_stream_window", &self.max_stream_window)
      .field("write_burst", &self.write_burst)
      .field("handshake", &self.handshake)
      .field("max_age", &self.max_age)
      .field("keep_alive", &self.keep_alive)
      .field("scheduling", &self.scheduling)
      .field("extended_connect", &self.extended_connect)
      .finish()
  }
}

#[cfg(test)]
mod tests;
