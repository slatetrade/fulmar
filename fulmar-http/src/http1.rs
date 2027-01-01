//! HTTP protocol adapter bridging a dialer, [`fulmar_h1::H1Connection`], and (behind `h2`)
//! [`fulmar_h2::ClientConnection`], with `fulmar_h3::ClientConnection` beside them (behind `h3`).

#[cfg(feature = "h2")]
use crate::options::SmallVersions;
use crate::wire::Wire;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use crate::{
  http3::Http3,
  race::{Other, Race, Won},
};
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use agnostic_lite::RuntimeLite as _;
use agnostic_net::Net;
use fulmar_h1::{ClientOptions as H1ClientOptions, H1Connection};
#[cfg(feature = "h2")]
use fulmar_h2::{ClientConnection as H2ClientConnection, H2};
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use fulmar_net::ClientPool;
use fulmar_net::{
  Change, Dialer, Established, Forward, Home, Lease, NetStream, Protocol, SharedConnection,
};
use fulmar_proto::{
  Error, Limits, Origin, Request, Response, SendError, Timeouts, Version, pool::Shared,
};
#[cfg(feature = "h2")]
use fulmar_proto::{ErrorKind, OptionsError, RetryClass};
#[cfg(not(feature = "h2"))]
use std::marker::PhantomData;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use std::sync::Arc;
#[cfg(feature = "h2")]
use std::task::Waker;
use std::{
  future::Future,
  pin::Pin,
  task::{Context, Poll},
  time::Instant,
};

/// Private dialler seam so tests can drive [`Http::connect`] and [`Http::exchange`] over
/// simulated links with controlled ALPN versions.
pub(crate) trait Connector<N: Net>: Clone + Send + Sync + 'static {
  fn dial(
    &self,
    origin: &Origin,
    alpn: &[Version],
  ) -> impl Future<Output = Result<NetStream<N::TcpStream>, Error>> + Send;

  fn dial_forward(
    &self,
    origin: &Origin,
  ) -> impl Future<Output = Result<Option<Forward<N>>, Error>> + Send;

  /// Whether a proxy stands before `to`.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn is_proxied(&self, to: &Origin) -> bool;
}

impl<N: Net> Connector<N> for Dialer<N> {
  fn dial(
    &self,
    origin: &Origin,
    alpn: &[Version],
  ) -> impl Future<Output = Result<NetStream<N::TcpStream>, Error>> + Send {
    Dialer::dial(self, origin, alpn)
  }

  fn dial_forward(
    &self,
    origin: &Origin,
  ) -> impl Future<Output = Result<Option<Forward<N>>, Error>> + Send {
    Dialer::dial_forward(self, origin)
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn is_proxied(&self, to: &Origin) -> bool {
    Dialer::is_proxied(self, to)
  }
}

/// Uninhabited shared-connection type used while only HTTP/1.1 is spoken.
#[cfg(not(feature = "h2"))]
#[derive(Clone)]
pub(crate) enum NoShared {}

#[cfg(not(feature = "h2"))]
impl Shared for NoShared {
  fn version(&self) -> Version {
    match *self {}
  }

  fn is_open(&self) -> bool {
    match *self {}
  }

  fn free_streams(&self) -> usize {
    match *self {}
  }

  fn queued(&self) -> usize {
    match *self {}
  }
}

#[cfg(not(feature = "h2"))]
impl SharedConnection for NoShared {
  fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
    match *self {}
  }
}

/// A connection that many requests share.
#[cfg(feature = "h2")]
#[derive(Clone)]
pub(crate) enum SharedClient {
  H2(H2ClientConnection),
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3(fulmar_h3::ClientConnection),
}

#[cfg(feature = "h2")]
impl Shared for SharedClient {
  fn version(&self) -> Version {
    match self {
      Self::H2(connection) => connection.version(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      Self::H3(connection) => connection.version(),
    }
  }

  fn is_open(&self) -> bool {
    match self {
      Self::H2(connection) => connection.is_open(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      Self::H3(connection) => connection.is_open(),
    }
  }

  fn free_streams(&self) -> usize {
    match self {
      Self::H2(connection) => connection.free_streams(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      Self::H3(connection) => connection.free_streams(),
    }
  }

  fn queued(&self) -> usize {
    match self {
      Self::H2(connection) => connection.queued(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      Self::H3(connection) => connection.queued(),
    }
  }
}

#[cfg(feature = "h2")]
impl SharedConnection for SharedClient {
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    match self {
      Self::H2(connection) => connection.poll_change(cx),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      Self::H3(connection) => connection.poll_change(cx),
    }
  }
}

/// The [`Protocol`] and [`Wire`] implementation speaking HTTP/1.1, (behind `h2`) HTTP/2 and (behind
/// `h3`) HTTP/3.
pub(crate) struct Http<N: Net, D: Connector<N> = Dialer<N>> {
  dialer: D,
  h1: H1ClientOptions,
  #[cfg(feature = "h2")]
  h2: H2<N>,
  #[cfg(feature = "h2")]
  versions: SmallVersions,
  #[cfg(feature = "h2")]
  prior_knowledge: bool,
  #[cfg(feature = "h2")]
  apply_h2_lowat: bool,
  /// `None` if nobody has named an origin that speaks HTTP/3.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  h3: Option<Arc<Http3>>,
  #[cfg(not(feature = "h2"))]
  _net: PhantomData<fn() -> N>,
}

#[cfg(not(feature = "h2"))]
impl<N: Net, D: Connector<N>> Http<N, D> {
  /// Creates an HTTP/1.1 protocol adapter from a validated dialer, limits, and timeouts.
  pub(crate) fn new(dialer: D, limits: Limits, timeouts: Timeouts) -> Self {
    let h1 = H1ClientOptions::new()
      .with_limits(limits)
      .with_timeouts(timeouts);
    Self {
      dialer,
      h1,
      _net: PhantomData,
    }
  }
}

#[cfg(feature = "h2")]
impl<N: Net> Http<N, Dialer<N>> {
  /// Creates an HTTP/2 + HTTP/1.1 protocol adapter from a validated dialer and options.
  pub(crate) fn new(
    dialer: Dialer<N>,
    limits: Limits,
    timeouts: Timeouts,
    h2_options: fulmar_h2::Options,
    versions: SmallVersions,
    prior_knowledge: bool,
  ) -> Result<Self, OptionsError> {
    let h2 = H2::new(dialer.clone(), h2_options)?;
    Ok(Self::with_connector(
      dialer,
      h2,
      limits,
      timeouts,
      versions,
      prior_knowledge,
    ))
  }
}

#[cfg(feature = "h2")]
impl<N: Net, D: Connector<N>> Http<N, D> {
  /// Creates an HTTP/2 + HTTP/1.1 protocol adapter over any [`Connector`].
  pub(crate) fn with_connector(
    dialer: D,
    h2: H2<N>,
    limits: Limits,
    timeouts: Timeouts,
    versions: SmallVersions,
    prior_knowledge: bool,
  ) -> Self {
    let h1 = H1ClientOptions::new()
      .with_limits(limits)
      .with_timeouts(timeouts);
    Self {
      dialer,
      h1,
      h2,
      versions,
      prior_knowledge,
      apply_h2_lowat: false,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      h3: None,
    }
  }

  /// Controls whether the default HTTP/2 `TCP_NOTSENT_LOWAT` option is applied when adopting an
  /// HTTP/2 stream (disabled when the caller supplied explicit `DialOptions::with_tcp`).
  pub(crate) const fn with_h2_lowat(mut self, yes: bool) -> Self {
    self.apply_h2_lowat = yes;
    self
  }
}

#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
impl<N: Net, D: Connector<N>> Http<N, D> {
  /// Sets what the client has for HTTP/3.
  pub(crate) fn with_h3(mut self, h3: Option<Arc<Http3>>) -> Self {
    self.h3 = h3;
    self
  }

  /// What there is for HTTP/3 to `to`: nothing for an http origin, and nothing past a proxy.
  fn h3_to(&self, to: &Origin) -> Option<&Arc<Http3>> {
    let h3 = self.h3.as_ref()?;
    (to.is_tls() && !self.dialer.is_proxied(to)).then_some(h3)
  }
}

/// Lets a connection over HTTP/3 that is ready behind TCP go to `pool`, as long as that is there.
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
pub(crate) fn offer_late_to<N: Net, D: Connector<N>>(pool: &ClientPool<N::Runtime, Http<N, D>>) {
  let Some(h3) = &pool.protocol().h3 else {
    return;
  };
  let pool = pool.downgrade();
  h3.offer_to(move |to, connection| {
    if let Some(pool) = pool.upgrade() {
      pool.offer(to, Established::Shared(SharedClient::H3(connection)));
    }
  });
}

#[cfg(not(feature = "h2"))]
impl<N: Net, D: Connector<N>> Protocol for Http<N, D> {
  type Exclusive = H1Connection<N, Home<Self>>;
  type Shared = NoShared;

  fn connect(
    &self,
    to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let dialer = self.dialer.clone();
    let h1 = self.h1.clone();
    let origin = to.clone();
    Box::pin(async move {
      if let Some(forward) = dialer.dial_forward(&origin).await? {
        let (stream, authorization) = forward.into_parts();
        let h1 = h1.with_forward_proxy(authorization);
        return Ok(Established::Exclusive(H1Connection::new(stream, &h1)));
      }
      let stream = dialer.dial(&origin, &[Version::Http11]).await?;
      Ok(Established::Exclusive(H1Connection::new(stream, &h1)))
    })
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    true
  }
}

#[cfg(feature = "h2")]
impl<N: Net, D: Connector<N>> Http<N, D> {
  /// Dials over TCP. `at_most` above HTTP/2 means nothing here.
  fn connect_over_tcp(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let mut allowed_buf = [Version::Http11; 2];
    let allowed_len = self.versions.at_most(at_most, &mut allowed_buf).len();
    let allowed = allowed_buf.get(..allowed_len).unwrap_or_default();
    let has_h2 = allowed.contains(&Version::H2);
    let has_h1 = allowed.contains(&Version::Http11);

    // Nothing left (or plain `http` origin with HTTP/2 alone and prior knowledge disabled).
    if (!has_h2 && !has_h1) || (!to.is_tls() && !has_h1 && !self.prior_knowledge) {
      return Box::pin(std::future::ready(Err(Error::new(
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
      ))));
    }

    let dialer = self.dialer.clone();
    let h1 = self.h1.clone();
    let h2 = self.h2.clone();
    let prior_knowledge = self.prior_knowledge;
    let apply_h2_lowat = self.apply_h2_lowat;
    let origin = to.clone();

    Box::pin(async move {
      let allowed = allowed_buf.get(..allowed_len).unwrap_or_default();
      if origin.is_tls() {
        let stream = dialer.dial(&origin, allowed).await?;
        let negotiated = stream.info().version();
        if has_h2 && has_h1 {
          match negotiated {
            Some(Version::H2) => {
              apply_h2_tcp_options(&stream, apply_h2_lowat);
              Ok(Established::Shared(SharedClient::H2(h2.adopt(stream))))
            }
            Some(Version::Http11) | None => {
              Ok(Established::Exclusive(H1Connection::new(stream, &h1)))
            }
            Some(_) => {
              close_unwanted(stream);
              Err(Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed))
            }
          }
        } else if has_h2 {
          if negotiated == Some(Version::H2) {
            apply_h2_tcp_options(&stream, apply_h2_lowat);
            Ok(Established::Shared(SharedClient::H2(h2.adopt(stream))))
          } else {
            close_unwanted(stream);
            Err(Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed))
          }
        } else {
          Ok(Established::Exclusive(H1Connection::new(stream, &h1)))
        }
      } else if has_h2 && prior_knowledge {
        // Prior-knowledge HTTP/2 over `http` tunnels through CONNECT when proxied; never uses
        // `dial_forward`.
        let stream = dialer.dial(&origin, &[]).await?;
        apply_h2_tcp_options(&stream, apply_h2_lowat);
        Ok(Established::Shared(SharedClient::H2(h2.adopt(stream))))
      } else {
        if let Some(forward) = dialer.dial_forward(&origin).await? {
          let (stream, authorization) = forward.into_parts();
          let h1 = h1.with_forward_proxy(authorization);
          return Ok(Established::Exclusive(H1Connection::new(stream, &h1)));
        }
        let stream = dialer.dial(&origin, &[Version::Http11]).await?;
        Ok(Established::Exclusive(H1Connection::new(stream, &h1)))
      }
    })
  }
}

#[cfg(feature = "h2")]
impl<N: Net, D: Connector<N>> Protocol for Http<N, D> {
  type Exclusive = H1Connection<N, Home<Self>>;
  type Shared = SharedClient;

  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let tcp = self.connect_over_tcp(to, at_most);
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    if at_most == Version::H3
      && let Some(h3) = self.h3_to(to)
      && let Some((quic, has_start)) = h3.dial(to)
    {
      let mut race = Race::<N::Runtime, _, _, _>::new(quic, move || tcp);
      if !has_start {
        race = race.without_start();
      }
      let (h3, to) = (Arc::clone(h3), to.clone());
      return Box::pin(async move {
        let (connection, other) = match race.await? {
          Won::Quic(connection) => return Ok(Established::Shared(SharedClient::H3(connection))),
          Won::Tcp(connection, other) => (connection, other),
        };
        match other {
          Other::Nothing => {}
          Other::Failed => h3.failed(&to),
          Other::UnderWay(quic) => N::Runtime::spawn_detach(h3.late::<N::Runtime>(quic, to)),
        }
        Ok(connection)
      });
    }
    tcp
  }

  fn only_exclusive(&self, to: &Origin) -> bool {
    // A dial over HTTP/3 may bring a shared connection, whatever TCP offers.
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    if self.h3_to(to).is_some() {
      return false;
    }
    !self.versions.contains(Version::H2) || (!to.is_tls() && !self.prior_knowledge)
  }
}

#[cfg(feature = "h2")]
fn apply_h2_tcp_options<T: agnostic_net::TcpStream>(stream: &NetStream<T>, apply_h2_lowat: bool) {
  if apply_h2_lowat && let Some(bytes) = fulmar_h2::tcp_options().notsent_lowat() {
    stream.__set_tcp_notsent_lowat(bytes);
  }
}

#[cfg(feature = "h2")]
fn close_unwanted<T: agnostic_net::TcpStream>(mut stream: NetStream<T>) {
  let mut cx = Context::from_waker(Waker::noop());
  let _ = stream.poll_shutdown(&mut cx);
  drop(stream);
}

/// Outlines the HTTP/2 exchange future so the HTTP/1.1 fast path in `Client::send_request` keeps
/// its future size well below 2 KiB and allocates nothing extra.
#[cfg(feature = "h2")]
#[inline(never)]
fn exchange_h2(
  connection: H2ClientConnection,
  request: Request,
  total: Option<Instant>,
) -> Pin<Box<dyn Future<Output = Result<Response, SendError>> + Send>> {
  Box::pin(async move {
    let result = connection.send_request_until(request, total).await;
    drop(connection);
    result
  })
}

/// The same over HTTP/3.
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
#[inline(never)]
fn exchange_h3(
  connection: fulmar_h3::ClientConnection,
  request: Request,
  total: Option<Instant>,
) -> Pin<Box<dyn Future<Output = Result<Response, SendError>> + Send>> {
  Box::pin(async move { connection.send_request_until(request, total).await })
}

impl<N: Net, D: Connector<N>> Wire for Http<N, D> {
  type Runtime = N::Runtime;

  #[cfg(not(feature = "h2"))]
  fn exchange(
    lease: Lease<Self>,
    request: Request,
    total: Option<Instant>,
  ) -> impl Future<Output = Result<Response, SendError>> + Send {
    let (connection, home) = match lease {
      Lease::Exclusive { connection, home } => (connection, home),
      Lease::Shared { connection, .. } => match connection {},
    };
    connection.send_request(home, request, total)
  }

  #[cfg(feature = "h2")]
  fn exchange(
    lease: Lease<Self>,
    request: Request,
    total: Option<Instant>,
  ) -> impl Future<Output = Result<Response, SendError>> + Send {
    match lease {
      Lease::Exclusive { connection, home } => {
        futures_util::future::Either::Left(connection.send_request(home, request, total))
      }
      Lease::Shared { connection, .. } => futures_util::future::Either::Right(match connection {
        SharedClient::H2(connection) => exchange_h2(connection, request, total),
        #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
        SharedClient::H3(connection) => exchange_h3(connection, request, total),
      }),
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn other_version(&self, to: &Origin) {
    if let Some(h3) = &self.h3 {
      h3.failed(to);
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn highest(&self, to: &Origin) -> Version {
    match &self.h3 {
      Some(h3) if h3.has_failed(to) => Version::H2,
      _ => Version::H3,
    }
  }
}
