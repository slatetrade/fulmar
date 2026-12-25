//! HTTP/1.1 protocol adapter bridging [`fulmar_net::Dialer`] and [`fulmar_h1::H1Connection`].

use crate::wire::Wire;
use agnostic_net::Net;
use fulmar_h1::{ClientOptions as H1ClientOptions, H1Connection};
use fulmar_net::{Change, Dialer, Established, Home, Lease, Protocol, SharedConnection};
use fulmar_proto::{
  Error, Limits, Origin, Request, Response, SendError, Timeouts, Version, pool::Shared,
};
use std::{
  future::Future,
  pin::Pin,
  task::{Context, Poll},
  time::Instant,
};

/// Uninhabited shared-connection type used while only HTTP/1.1 is spoken.
#[derive(Clone)]
pub(crate) enum NoShared {}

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

impl SharedConnection for NoShared {
  fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
    match *self {}
  }
}

/// The [`Protocol`] and [`Wire`] implementation speaking HTTP/1.1 over [`Dialer`] and
/// [`H1Connection`].
pub(crate) struct Http<N: Net> {
  dialer: Dialer<N>,
  connection: H1ClientOptions,
}

impl<N: Net> Http<N> {
  /// Creates an HTTP/1.1 protocol adapter from a validated dialer, limits, and timeouts.
  pub(crate) fn new(dialer: Dialer<N>, limits: Limits, timeouts: Timeouts) -> Self {
    let connection = H1ClientOptions::new()
      .with_limits(limits)
      .with_timeouts(timeouts);
    Self { dialer, connection }
  }
}

impl<N: Net> Protocol for Http<N> {
  type Exclusive = H1Connection<N, Home<Self>>;
  type Shared = NoShared;

  fn connect(
    &self,
    to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    let dialer = self.dialer.clone();
    let connection = self.connection.clone();
    let origin = to.clone();
    Box::pin(async move {
      if let Some(forward) = dialer.dial_forward(&origin).await? {
        let (stream, authorization) = forward.into_parts();
        let connection = connection.with_forward_proxy(authorization);
        return Ok(Established::Exclusive(H1Connection::new(
          stream,
          &connection,
        )));
      }
      let stream = dialer.dial(&origin, &[Version::Http11]).await?;
      Ok(Established::Exclusive(H1Connection::new(
        stream,
        &connection,
      )))
    })
  }

  fn only_exclusive(&self, _to: &Origin) -> bool {
    true
  }
}

impl<N: Net> Wire for Http<N> {
  type Runtime = N::Runtime;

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
}
