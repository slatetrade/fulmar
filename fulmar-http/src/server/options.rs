//! Server configuration types: [`ServerOptions`] and [`ServeOptions`].

use agnostic_net::Net;
#[cfg(any(feature = "h2", all(test, feature = "tokio")))]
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
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use std::sync::Arc;
#[cfg(any(
  all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")),
  all(
    test,
    feature = "tokio",
    any(feature = "tls-aws-lc-rs", feature = "tls-ring")
  )
))]
use std::time::Duration;

/// Shared `alt-svc` header value propagated from [`ServerOptions`] to HTTP/1.1 and HTTP/2
/// responses (zero-sized when HTTP/3 is not enabled).
#[derive(Clone)]
pub(crate) struct AltSvc(
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  Option<Arc<String>>,
);

impl AltSvc {
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  pub(crate) const fn none() -> Self {
    Self(None)
  }

  pub(crate) fn append_to<B>(&self, response: &mut fulmar_proto::Response<B>) {
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    if let Some(value) = &self.0
      && !response.fields().contains("alt-svc")
    {
      let _ = response
        .head_mut()
        .fields_mut()
        .append("alt-svc", value.as_str());
    }
    #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
    let _ = response;
  }
}

/// Default maximum concurrent connections accepted by [`serve`](crate::serve).
const DEFAULT_MAX_CONNECTIONS: usize = 10_000;

/// Configuration shared across every connection of a server.
///
/// Construct once and lend to every [`ServerConnection::accept`](crate::ServerConnection::accept),
/// or wrap in [`ServeOptions`] for [`serve`](crate::serve). Cloning is cheap.
///
/// To serve TLS over HTTP/2 (when the `h2` feature is enabled) and HTTP/1.1, pass
/// `&[Version::H2, Version::Http11]` to `TlsServer::from_config`:
///
/// ```rust,no_run
/// # #[cfg(all(feature = "tokio", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
/// # fn configure(
/// #   config: fulmar_net::rustls::ServerConfig,
/// # ) -> Result<fulmar_http::tokio::ServerOptions, fulmar_http::OptionsError> {
/// use fulmar_http::{AcceptorOptions, TlsServer, Version, tokio::ServerOptions};
///
/// let tls = TlsServer::from_config(config, &[Version::H2, Version::Http11])?;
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
  #[cfg(feature = "h2")]
  h2: fulmar_h2::Options,
  #[cfg(feature = "h2")]
  h2_prior_knowledge: bool,
  #[cfg(feature = "h2")]
  apply_h2_lowat: bool,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  alt_svc: Option<Arc<String>>,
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
  /// When the `h2` feature is enabled and `accept` did not configure TCP options explicitly,
  /// the HTTP/2 `TCP_NOTSENT_LOWAT` default from `fulmar_h2::tcp_options` is applied on Linux
  /// and Android once a connection negotiates HTTP/2, leaving HTTP/1.1 connections with the
  /// acceptor's default TCP options.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `accept` has invalid TCP keepalive settings or a zero TLS
  /// handshake timeout.
  pub fn new(accept: AcceptorOptions) -> Result<Self, OptionsError> {
    #[cfg(feature = "h2")]
    let apply_h2_lowat = accept.tcp_override().is_none();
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
      #[cfg(feature = "h2")]
      h2: fulmar_h2::Options::server(),
      #[cfg(feature = "h2")]
      h2_prior_knowledge: true,
      #[cfg(feature = "h2")]
      apply_h2_lowat,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      alt_svc: None,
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
    #[cfg(feature = "h2")]
    {
      self.h2 = self.h2.with_limits(clamp_h2_limits(limits));
    }
    self
  }

  /// Replaces the HTTP connection timeouts (default: [`Timeouts::server`]).
  ///
  /// The TLS handshake limit comes from [`AcceptorOptions`], not from `timeouts.tls()`.
  #[must_use]
  pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
    self.h1 = self.h1.with_timeouts(timeouts);
    #[cfg(feature = "h2")]
    {
      self.h2 = self.h2.with_timeouts(timeouts);
    }
    self
  }

  /// Whether a plain connection that opens with the HTTP/2 preface is spoken to in HTTP/2 without
  /// asking (RFC 9113 §3.3, default: `true`).
  ///
  /// When `false`, an HTTP/2 preface on a plain connection is handed to HTTP/1.1 and answered with
  /// `505 HTTP Version Not Supported`.
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  #[must_use]
  pub fn with_h2_prior_knowledge(mut self, yes: bool) -> Self {
    self.h2_prior_knowledge = yes;
    self
  }

  /// Whether plain connections accept HTTP/2 with prior knowledge (default: `true`).
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  pub const fn h2_prior_knowledge(&self) -> bool {
    self.h2_prior_knowledge
  }

  /// Replaces the HTTP/2-specific connection options.
  ///
  /// Its limits and timeouts are replaced by [`limits`](Self::limits) and
  /// [`timeouts`](Self::timeouts), and the result is validated before being accepted.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `options` fails validation.
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  pub fn with_h2(mut self, options: fulmar_h2::Options) -> Result<Self, OptionsError> {
    let options = options
      .with_limits(clamp_h2_limits(*self.h1.limits()))
      .with_timeouts(*self.h1.timeouts());
    options.check()?;
    self.h2 = options;
    Ok(self)
  }

  /// Configured HTTP/2-specific connection options.
  #[cfg(feature = "h2")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
  pub const fn h2(&self) -> &fulmar_h2::Options {
    &self.h2
  }

  /// Every answer over HTTP/1.1 and HTTP/2 says `alt-svc: h3=":<port>"; ma=<seconds>`, unless it
  /// has such a field. Off by default; port 0 turns it off.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  #[must_use]
  pub fn with_alt_svc(mut self, port: u16, max_age: Duration) -> Self {
    self.alt_svc =
      (port != 0).then(|| Arc::new(format!("h3=\":{port}\"; ma={}", max_age.as_secs())));
    self
  }

  /// Configured `alt-svc` header value advertised on HTTP/1.1 and HTTP/2 responses, if any.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  pub fn alt_svc(&self) -> Option<&str> {
    self.alt_svc.as_deref().map(String::as_str)
  }

  pub(crate) fn alt_svc_header(&self) -> AltSvc {
    AltSvc(
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      self.alt_svc.clone(),
    )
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

  /// Applies the default HTTP/2 `TCP_NOTSENT_LOWAT` option when the caller did not override TCP
  /// options on `AcceptorOptions`.
  #[cfg(feature = "h2")]
  pub(crate) fn apply_h2_tcp_options(&self, stream: &NetStream<N::TcpStream>) {
    if self.apply_h2_lowat
      && let Some(bytes) = fulmar_h2::tcp_options().notsent_lowat()
    {
      stream.__set_tcp_notsent_lowat(bytes);
    }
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
    super::ServerConnection::from_stream(stream, self).await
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
      #[cfg(feature = "h2")]
      h2: self.h2.clone(),
      #[cfg(feature = "h2")]
      h2_prior_knowledge: self.h2_prior_knowledge,
      #[cfg(feature = "h2")]
      apply_h2_lowat: self.apply_h2_lowat,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      alt_svc: self.alt_svc.clone(),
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
    let mut s = f.debug_struct("ServerOptions");
    s.field("acceptor", &self.acceptor)
      .field("limits", self.h1.limits())
      .field("timeouts", self.h1.timeouts());
    #[cfg(feature = "h2")]
    s.field("h2_prior_knowledge", &self.h2_prior_knowledge)
      .field("h2", &self.h2);
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    s.field("alt_svc", &self.alt_svc.as_deref());
    s.finish()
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

/// Clamps `max_head_bytes` and `max_fields` on `limits` so `max_head_bytes + 32 * max_fields`
/// fits in `u32` as required by HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE` (RFC 9113 §6.5.2).
#[cfg(feature = "h2")]
fn clamp_h2_limits(limits: Limits) -> Limits {
  const HEADER_FIELD_OVERHEAD: usize = 32;
  const MAX_HEADER_LIST_SIZE: usize = u32::MAX as usize;
  const HALF_MAX_FIELDS: usize = (MAX_HEADER_LIST_SIZE / 2) / HEADER_FIELD_OVERHEAD;

  let fits = limits
    .max_fields()
    .checked_mul(HEADER_FIELD_OVERHEAD)
    .and_then(|overhead| limits.max_head_bytes().checked_add(overhead))
    .is_some_and(|total| u32::try_from(total).is_ok());
  if fits {
    return limits;
  }

  let fields = limits.max_fields().min(HALF_MAX_FIELDS);
  let head_cap = MAX_HEADER_LIST_SIZE.saturating_sub(fields.saturating_mul(HEADER_FIELD_OVERHEAD));
  let head = limits.max_head_bytes().min(head_cap);
  limits.with_max_head_bytes(head).with_max_fields(fields)
}

#[cfg(all(test, feature = "h2", feature = "tokio"))]
mod tests {
  use super::*;
  use fulmar_net::TcpOptions;

  #[test]
  fn apply_h2_lowat_respects_tcp_override() {
    let default_opts =
      ServerOptions::<agnostic_net::tokio::Net>::new(AcceptorOptions::new()).unwrap();
    assert!(default_opts.apply_h2_lowat);

    let custom_opts = ServerOptions::<agnostic_net::tokio::Net>::new(
      AcceptorOptions::new().with_tcp(TcpOptions::new()),
    )
    .unwrap();
    assert!(!custom_opts.apply_h2_lowat);
  }
}
