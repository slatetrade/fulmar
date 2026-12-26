//! HTTP protocol adapter bridging a dialer, [`fulmar_h1::H1Connection`], and (behind `h2`)
//! [`fulmar_h2::ClientConnection`].

#[cfg(feature = "h2")]
use crate::options::SmallVersions;
use crate::wire::Wire;
use agnostic_net::Net;
use fulmar_h1::{ClientOptions as H1ClientOptions, H1Connection};
#[cfg(feature = "h2")]
use fulmar_h2::{ClientConnection as H2ClientConnection, H2};
#[cfg(not(feature = "h2"))]
use fulmar_net::{Change, SharedConnection};
use fulmar_net::{Dialer, Established, Forward, Home, Lease, NetStream, Protocol};
#[cfg(not(feature = "h2"))]
use fulmar_proto::pool::Shared;
use fulmar_proto::{Error, Limits, Origin, Request, Response, SendError, Timeouts, Version};
#[cfg(feature = "h2")]
use fulmar_proto::{ErrorKind, OptionsError, RetryClass};
#[cfg(feature = "h2")]
use std::task::{Context, Waker};
use std::{future::Future, pin::Pin, time::Instant};
#[cfg(not(feature = "h2"))]
use std::{
  marker::PhantomData,
  task::{Context, Poll},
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

/// The [`Protocol`] and [`Wire`] implementation speaking HTTP/1.1 and (behind `h2`) HTTP/2.
pub(crate) struct Http<N: Net, D: Connector<N> = Dialer<N>> {
  dialer: D,
  h1: H1ClientOptions,
  #[cfg(feature = "h2")]
  h2: H2<N>,
  #[cfg(feature = "h2")]
  versions: SmallVersions,
  #[cfg(feature = "h2")]
  prior_knowledge: bool,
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
    }
  }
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
impl<N: Net, D: Connector<N>> Protocol for Http<N, D> {
  type Exclusive = H1Connection<N, Home<Self>>;
  type Shared = H2ClientConnection;

  fn connect(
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
    let origin = to.clone();

    Box::pin(async move {
      let allowed = allowed_buf.get(..allowed_len).unwrap_or_default();
      if origin.is_tls() {
        let stream = dialer.dial(&origin, allowed).await?;
        let negotiated = stream.info().version();
        if has_h2 && has_h1 {
          match negotiated {
            Some(Version::H2) => Ok(Established::Shared(h2.adopt(stream))),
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
            Ok(Established::Shared(h2.adopt(stream)))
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
        Ok(Established::Shared(h2.adopt(stream)))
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

  fn only_exclusive(&self, to: &Origin) -> bool {
    !self.versions.contains(Version::H2) || (!to.is_tls() && !self.prior_knowledge)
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
      Lease::Shared { connection, .. } => {
        futures_util::future::Either::Right(exchange_h2(connection, request, total))
      }
    }
  }
}
