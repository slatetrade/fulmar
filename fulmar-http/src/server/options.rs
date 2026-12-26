//! Server configuration types: [`ServerOptions`] and [`ServeOptions`].

use agnostic_net::Net;
#[cfg(all(test, feature = "tokio"))]
use fulmar_net::NetStream;
#[cfg(all(
  test,
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
use fulmar_net::TlsServer;
use fulmar_net::{Acceptor, AcceptorOptions};
#[cfg(all(test, feature = "tokio"))]
use fulmar_proto::Error;
#[cfg(all(
  test,
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
use fulmar_proto::{ErrorKind, Phase, RetryClass};
use fulmar_proto::{Limits, OptionsError, Timeouts};
use std::fmt;
#[cfg(all(
  test,
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
use std::time::Duration;

/// Default maximum concurrent connections accepted by [`serve`](crate::serve).
const DEFAULT_MAX_CONNECTIONS: usize = 10_000;

/// Configuration shared across every connection of a server.
///
/// Construct once and lend to every [`ServerConnection::accept`](crate::ServerConnection::accept),
/// or wrap in [`ServeOptions`] for [`serve`](crate::serve). Cloning is cheap.
///
/// To serve TLS over HTTP/1.1, configure `TlsServer::from_config` with `&[Version::Http11]`:
///
/// ```rust,no_run
/// # #[cfg(all(feature = "tokio", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
/// # fn configure(
/// #   config: fulmar_net::rustls::ServerConfig,
/// # ) -> Result<fulmar_http::tokio::ServerOptions, fulmar_http::OptionsError> {
/// use fulmar_http::{AcceptorOptions, TlsServer, Version, tokio::ServerOptions};
///
/// let tls = TlsServer::from_config(config, &[Version::Http11])?;
/// let accept = AcceptorOptions::new().with_tls(tls);
/// ServerOptions::new(accept)
/// # }
/// # fn main() {
/// #   #[cfg(all(feature = "tokio", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
/// #   let _ = configure;
/// # }
/// ```
pub struct ServerOptions<N: Net> {
  acceptor: Acceptor<N>,
  h1: fulmar_h1::ServerOptions,
  #[cfg(all(
    test,
    feature = "tokio",
    any(feature = "tls-aws-lc-rs", feature = "tls-ring")
  ))]
  tls_for_sim: Option<(TlsServer, Option<Duration>)>,
}

impl<N: Net> ServerOptions<N> {
  /// Creates server options from `accept`, with [`Limits::server`] and [`Timeouts::server`].
  ///
  /// `accept` carries TCP socket options, optional TLS configuration, and the TLS handshake time
  /// limit. The HTTP `request_head` timeout begins once the TLS handshake completes.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `accept` has invalid TCP keepalive settings or a zero TLS
  /// handshake timeout.
  pub fn new(accept: AcceptorOptions) -> Result<Self, OptionsError> {
    #[cfg(all(
      test,
      feature = "tokio",
      any(feature = "tls-aws-lc-rs", feature = "tls-ring")
    ))]
    let tls_for_sim = accept.tls().cloned().map(|tls| (tls, accept.tls_timeout()));
    let acceptor = Acceptor::new(accept)?;
    Ok(Self {
      acceptor,
      h1: fulmar_h1::ServerOptions::new(),
      #[cfg(all(
        test,
        feature = "tokio",
        any(feature = "tls-aws-lc-rs", feature = "tls-ring")
      ))]
      tls_for_sim,
    })
  }

  /// Replaces the HTTP connection limits (default: [`Limits::server`]).
  #[must_use]
  pub fn with_limits(mut self, limits: Limits) -> Self {
    self.h1 = self.h1.with_limits(limits);
    self
  }

  /// Replaces the HTTP connection timeouts (default: [`Timeouts::server`]).
  ///
  /// The TLS handshake limit comes from [`AcceptorOptions`], not from `timeouts.tls()`.
  #[must_use]
  pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.h1 = self.h1.with_timeouts(timeouts);
    self
  }

  /// Configured HTTP connection limits.
  pub fn limits(&self) -> &Limits {
    self.h1.limits()
  }

  /// Configured HTTP connection timeouts.
  pub fn timeouts(&self) -> &Timeouts {
    self.h1.timeouts()
  }

  pub(crate) fn acceptor(&self) -> &Acceptor<N> {
    &self.acceptor
  }

  pub(crate) fn h1(&self) -> &fulmar_h1::ServerOptions {
    &self.h1
  }

  /// Accepts a pre-boxed stream in tests, applying the configured TLS server and handshake timeout
  /// identically to [`Acceptor::accept`].
  #[cfg(all(test, feature = "tokio"))]
  pub(crate) async fn accept_boxed(
    &self,
    stream: NetStream<N::TcpStream>,
  ) -> Result<super::ServerConnection<N>, Error> {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    let stream = if let Some((tls, limit)) = &self.tls_for_sim {
      within_tls_timeout::<N::Runtime, _>(*limit, tls.accept(stream)).await?
    } else {
      stream
    };
    super::ServerConnection::from_stream(stream, self)
  }
}

#[cfg(all(
  test,
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
async fn within_tls_timeout<R: agnostic_lite::RuntimeLite, T>(
  limit: Option<Duration>,
  handshake: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
  use fulmar_net::LazyTimer;
  use std::{
    future::poll_fn,
    pin::pin,
    task::{Poll, ready},
  };

  let deadline = limit.and_then(|d| LazyTimer::<R>::now().checked_add(d));
  let mut timer = LazyTimer::<R>::new();
  let mut handshake = pin!(handshake);
  poll_fn(|cx| {
    if let Poll::Ready(done) = handshake.as_mut().poll(cx) {
      return Poll::Ready(done);
    }
    ready!(timer.poll(cx, LazyTimer::<R>::now(), deadline));
    Poll::Ready(Err(Error::new(
      ErrorKind::Timeout(Phase::Tls),
      RetryClass::Unprocessed,
    )))
  })
  .await
}

impl<N: Net> Clone for ServerOptions<N> {
  fn clone(&self) -> Self {
    Self {
      acceptor: self.acceptor.clone(),
      h1: self.h1.clone(),
      #[cfg(all(
        test,
        feature = "tokio",
        any(feature = "tls-aws-lc-rs", feature = "tls-ring")
      ))]
      tls_for_sim: self.tls_for_sim.clone(),
    }
  }
}

impl<N: Net> fmt::Debug for ServerOptions<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerOptions")
      .field("acceptor", &self.acceptor)
      .field("limits", self.h1.limits())
      .field("timeouts", self.h1.timeouts())
      .finish()
  }
}

/// Configuration for [`serve`](crate::serve).
///
/// Wraps [`ServerOptions`] with accept-loop concurrency bounds: `max_connections` (default:
/// 10,000) and an optional `max_per_address` cap (default: no limit).
pub struct ServeOptions<N: Net> {
  server: ServerOptions<N>,
  max_connections: usize,
  max_per_address: Option<usize>,
}

impl<N: Net> ServeOptions<N> {
  /// Creates [`serve`](crate::serve) options wrapping `server`, with `max_connections` set to
  /// 10,000 and no per-address limit.
  pub fn new(server: ServerOptions<N>) -> Self {
    Self {
      server,
      max_connections: DEFAULT_MAX_CONNECTIONS,
      max_per_address: None,
    }
  }

  /// Sets the maximum number of concurrent connections held open at once (default: 10,000).
  ///
  /// When the limit is reached, [`serve`](crate::serve) stops calling `accept` until an open
  /// connection finishes closing (including any lingering phase). A value of `0` is clamped to `1`
  /// so [`serve`](crate::serve) can always accept connections.
  #[must_use]
  pub fn with_max_connections(mut self, max: usize) -> Self {
    self.max_connections = max.max(1);
    self
  }

  /// Sets the maximum number of concurrent connections allowed from one client address (default:
  /// no limit).
  ///
  /// An IPv4 address counts by itself (including IPv4-mapped IPv6 addresses normalized with
  /// [`IpAddr::to_canonical`](std::net::IpAddr::to_canonical)), and an IPv6 address counts by its
  /// first 64 bits (`/64` prefix). Connections above the limit are closed immediately without an
  /// HTTP response. A value of `0` is clamped to `1`.
  ///
  /// Keep two caveats in mind: behind a reverse proxy all connections share one peer address; and
  /// without this limit on an internet-facing listener, one client can hold every connection place
  /// with silent connections for `request_head` at a time.
  #[must_use]
  pub fn with_max_per_address(mut self, max: usize) -> Self {
    self.max_per_address = Some(max.max(1));
    self
  }

  /// Underlying per-connection server options.
  pub fn server(&self) -> &ServerOptions<N> {
    &self.server
  }

  /// Maximum concurrent connections allowed.
  pub fn max_connections(&self) -> usize {
    self.max_connections
  }

  /// Optional maximum concurrent connections allowed per canonical IPv4 address or IPv6 `/64`.
  pub fn max_per_address(&self) -> Option<usize> {
    self.max_per_address
  }
}

impl<N: Net> Clone for ServeOptions<N> {
  fn clone(&self) -> Self {
    Self {
      server: self.server.clone(),
      max_connections: self.max_connections,
      max_per_address: self.max_per_address,
    }
  }
}

impl<N: Net> fmt::Debug for ServeOptions<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServeOptions")
      .field("server", &self.server)
      .field("max_connections", &self.max_connections)
      .field("max_per_address", &self.max_per_address)
      .finish()
  }
}
