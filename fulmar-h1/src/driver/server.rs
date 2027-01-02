//! Caller-driven HTTP/1.1 server connection driver.
//!
//! No background task belongs to the connection. The application pulls
//! exchanges with [`ServerConnection::next_request`], reads each request's body
//! and writes its response from any task, and learns when the peer has gone
//! through [`Responder::peer_closed`].

mod body;
pub(super) mod core;
mod futures;

#[cfg(test)]
mod tests;

#[cfg(feature = "websocket")]
use self::futures::SuggestedStatus;
use self::{
  core::NetClock,
  futures::{BodyWriterInner, ResponderInner, ServerConnInner},
};
use crate::driver::client::Upgraded;
use agnostic_net::Net;
use fulmar_net::NetStream;
use fulmar_proto::{
  BodyLength, Bytes, ConnectInfo, Error, Fields, Limits, Request, Response, StatusCode, Timeouts,
  Wait,
};
#[cfg(feature = "websocket")]
use fulmar_reactor::{AcceptOptions, ServerRole, WebSocket};
use std::{
  error::Error as StdError,
  fmt,
  future::Future,
  time::{Duration, Instant},
};

/// Limits and timeouts for an HTTP/1.1 server connection.
///
/// The default is [`Limits::server`] and [`Timeouts::server`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerOptions {
  limits: Limits,
  timeouts: Timeouts,
}

impl ServerOptions {
  /// Creates server options with [`Limits::server`] and [`Timeouts::server`].
  pub const fn new() -> Self {
    Self {
      limits: Limits::server(),
      timeouts: Timeouts::server(),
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

  /// The configured connection limits.
  pub const fn limits(&self) -> &Limits {
    &self.limits
  }

  /// The configured connection timeouts.
  pub const fn timeouts(&self) -> &Timeouts {
    &self.timeouts
  }
}

impl Default for ServerOptions {
  fn default() -> Self {
    Self::new()
  }
}

/// One HTTP/1.1 connection of a server, driven by the application that pulls it.
///
/// No task belongs to this connection. Keep calling [`next_request`](Self::next_request)
/// until it returns `Ok(None)` or `Err(_)`, because it also finishes sending
/// abandoned responses, drains unread request bodies, and closes the transport.
/// Dropping a `ServerConnection` without calling [`abort`](Self::abort) lets any
/// exchange that has already been handed out finish.
pub struct ServerConnection<N: Net> {
  inner: ServerConnInner<N::TcpStream, NetClock<N>>,
}

impl<N: Net> ServerConnection<N> {
  /// Wraps an accepted [`NetStream`] using `options`.
  pub fn new(stream: NetStream<N::TcpStream>, options: &ServerOptions) -> Self {
    Self {
      inner: ServerConnInner::new(
        stream,
        options.limits(),
        options.timeouts(),
        NetClock::<N>::new(),
      ),
    }
  }

  /// Wraps an accepted [`NetStream`] using `options`, starting the first
  /// request's head timeout from `accepted_at` instead of now.
  ///
  /// Use this when bytes were already inspected on the stream (for example,
  /// protocol detection) after acceptance so the head timeout stays bounded
  /// from accept time.
  pub fn new_at(
    stream: NetStream<N::TcpStream>,
    options: &ServerOptions,
    accepted_at: Instant,
  ) -> Self {
    Self {
      inner: ServerConnInner::new_at(
        stream,
        options.limits(),
        options.timeouts(),
        NetClock::<N>::new(),
        accepted_at,
      ),
    }
  }

  /// Ready only when the exchange before has ended, so whoever awaits the next
  /// request before it has answered this one waits for itself.
  ///
  /// Returns `Ok(None)` once the connection is over. Keep calling until then:
  /// it also drains unread request bodies, writes any response bytes left by a
  /// dropped writer future, and closes the socket. Safe to cancel.
  pub async fn next_request(&mut self) -> Result<Option<Exchange<N>>, Error> {
    let next = self.inner.next_request().await?;
    Ok(next.map(|(request, responder)| Exchange {
      responder: Responder { inner: responder },
      request,
    }))
  }

  /// Runs `work` on this task while doing what the connection still owes for
  /// the exchange that is out: sending what a gone writer left behind and
  /// draining.
  ///
  /// Requests that arrive wait for [`next_request`](Self::next_request), and so
  /// does any connection error.
  pub async fn drive_with<F: Future>(&mut self, work: F) -> F::Output {
    self.inner.drive_with(work).await
  }

  /// Accepts no further request after the present one.
  ///
  /// Call between two calls of [`next_request`](Self::next_request). An idle
  /// connection closes on the next poll; an in-flight exchange finishes with
  /// `Connection: close`.
  pub fn shutdown(&mut self) {
    self.inner.shutdown();
  }

  /// Ends the connection now, whoever still holds a part of it.
  ///
  /// An exchange that has begun to answer and has not ended is cut off with a
  /// reset so that nobody takes half an answer for a whole one; any other
  /// connection closes as it does when its last part is dropped. Behind an
  /// upgrade this does nothing.
  pub fn abort(&mut self) {
    self.inner.abort();
  }
}

impl<N: Net> fmt::Debug for ServerConnection<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}

/// One incoming HTTP/1.1 request and its [`Responder`].
///
/// Dropping an `Exchange` without answering queues a `500 Internal Server Error`
/// and closes the connection.
pub struct Exchange<N: Net> {
  responder: Responder<N>,
  request: Request,
}

impl<N: Net> Exchange<N> {
  /// The incoming request.
  pub const fn request(&self) -> &Request {
    &self.request
  }

  /// The incoming request, for handlers that read the body before splitting the
  /// exchange with [`into_parts`](Self::into_parts).
  pub const fn request_mut(&mut self) -> &mut Request {
    &mut self.request
  }

  /// Connection metadata for the underlying stream.
  pub fn info(&self) -> &ConnectInfo {
    self.responder.inner.info()
  }

  /// Overrides one timeout for this exchange only.
  ///
  /// [`Wait::ResponseHead`] has no effect on a server.
  pub fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    self.responder.inner.set_limit_for(wait, limit);
  }

  /// Overrides the request body size limit for this exchange only.
  ///
  /// Must be called before the request body is first read.
  pub fn set_max_body(&mut self, bytes: Option<u64>) {
    self.responder.inner.set_max_body(bytes);
  }

  /// Splits the exchange into its [`Request`] and [`Responder`].
  pub fn into_parts(self) -> (Request, Responder<N>) {
    (self.request, self.responder)
  }
}

impl<N: Net> fmt::Debug for Exchange<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Exchange")
      .field("request", &self.request)
      .field("responder", &self.responder)
      .finish()
  }
}

/// Handle for sending the response to one HTTP/1.1 [`Exchange`].
///
/// Dropped without an answer, the connection responds with `500` (or the broken
/// request's status) and closes in stages.
pub struct Responder<N: Net> {
  inner: ResponderInner<N::TcpStream, NetClock<N>>,
}

impl<N: Net> Responder<N> {
  /// Sends the whole response.
  ///
  /// Resolves when the connection has all of it. Over HTTP/1.1 the kernel then
  /// has it too; over HTTP/2 the socket may get it later.
  pub async fn respond(self, response: Response) -> Result<(), Error> {
    self.inner.respond(response).await
  }

  /// Writes the final response head now and returns a [`BodyWriter`] for
  /// streaming the body by hand.
  pub async fn start(
    self,
    response: Response<()>,
    length: BodyLength,
  ) -> Result<BodyWriter<N>, Error> {
    let writer = self.inner.start(response, length).await?;
    Ok(BodyWriter { inner: writer })
  }

  /// Sends an interim `1xx` response (other than `100` and `101`), up to
  /// `max_interim` per exchange.
  ///
  /// To an HTTP/1.0 client nothing goes out and this returns `Ok(())`.
  pub async fn inform(&mut self, status: StatusCode, fields: &Fields) -> Result<(), Error> {
    self.inner.inform(status, fields).await
  }

  /// Resolves when the peer has closed its write side or reset the connection.
  ///
  /// Intended for `select!` around slow handler work. May read ahead up to one
  /// head's worth (`max_head_bytes`); while more than that waits unread, it
  /// observes nothing.
  pub async fn peer_closed(&mut self) {
    self.inner.peer_closed().await;
  }

  /// Switches the connection to another protocol (`101 Switching Protocols`).
  ///
  /// `response` must have status `101` and carry an `upgrade` field;
  /// `connection: upgrade` is added if absent. Checking that the request
  /// offered the protocol is up to the caller (`RequestHead::protocol`).
  pub async fn upgrade(self, response: Response<()>) -> Result<Upgraded<N>, UpgradeError<N>> {
    match self.inner.upgrade(response).await {
      Ok((stream, info)) => Ok(Upgraded::new(stream, info)),
      Err(err) => Err(UpgradeError {
        error: err.error,
        responder: err.responder.map(|inner| Responder { inner }),
        #[cfg(feature = "websocket")]
        suggestion: err.suggestion,
      }),
    }
  }

  /// Answers 101 and gives the WebSocket. An offer that RFC 6455 does not allow gives the responder
  /// back.
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub async fn into_websocket(
    self,
    options: AcceptOptions,
  ) -> Result<WebSocket<N::Runtime, ServerRole, NetStream<N::TcpStream>>, UpgradeError<N>> {
    match self.inner.into_websocket(&options).await {
      Ok((stream, negotiated)) => Ok(WebSocket::<N::Runtime, ServerRole, _>::after_handshake(
        stream,
        &negotiated,
        &options,
      )),
      Err(err) => Err(UpgradeError {
        error: err.error,
        responder: err.responder.map(|inner| Responder { inner }),
        suggestion: err.suggestion,
      }),
    }
  }
}

impl<N: Net> fmt::Debug for Responder<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}

/// Failure returned by [`Responder::upgrade`] or `Responder::into_websocket`.
///
/// [`error`](Self::error) explains why the switch failed.
/// [`into_responder`](Self::into_responder) returns the [`Responder`] when the
/// exchange can still be answered normally, or `None` if the connection failed
/// after the `101` switch committed.
pub struct UpgradeError<N: Net> {
  error: Error,
  responder: Option<Responder<N>>,
  #[cfg(feature = "websocket")]
  suggestion: SuggestedStatus,
}

impl<N: Net> UpgradeError<N> {
  /// Why the upgrade failed.
  pub fn error(&self) -> &Error {
    &self.error
  }

  /// Returns the [`Responder`] if the request can still be answered normally.
  ///
  /// Returns `None` when the connection has already failed after the switch.
  pub fn into_responder(self) -> Option<Responder<N>> {
    self.responder
  }

  /// Consumes this error and returns the underlying [`Error`].
  pub fn into_error(self) -> Error {
    self.error
  }

  /// What RFC 6455 asks for: 426 with `sec-websocket-version: 13` for another version, and 400 for
  /// anything else that the client did wrong. 500 if this server's own options could not be sent.
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub fn suggested_response(&self) -> Response {
    match self.suggestion {
      SuggestedStatus::UpgradeRequired => {
        let mut resp = Response::new(StatusCode::UPGRADE_REQUIRED);
        let fields = resp.head_mut().fields_mut();
        let _ = fields.append("sec-websocket-version", b"13");
        let _ = fields.append("upgrade", b"websocket");
        let _ = fields.append("connection", b"upgrade");
        resp
      }
      SuggestedStatus::BadRequest => Response::new(StatusCode::BAD_REQUEST),
      SuggestedStatus::InternalServerError => Response::new(StatusCode::INTERNAL_SERVER_ERROR),
    }
  }
}

impl<N: Net> fmt::Debug for UpgradeError<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UpgradeError")
      .field("error", &self.error)
      .field("has_responder", &self.responder.is_some())
      .finish()
  }
}

impl<N: Net> fmt::Display for UpgradeError<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(&self.error, f)
  }
}

impl<N: Net> StdError for UpgradeError<N> {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    self.error.source()
  }
}

/// Streaming response body writer returned by [`Responder::start`].
///
/// Dropped without calling [`finish`](Self::finish), the response is cut with a
/// transport reset so no peer can mistake a truncated body for a complete one.
pub struct BodyWriter<N: Net> {
  inner: BodyWriterInner<N::TcpStream, NetClock<N>>,
}

impl<N: Net> BodyWriter<N> {
  /// Waits until the client has given up this response, or its connection has ended.
  ///
  /// Once ready, subsequent calls are ready immediately. Safe to cancel.
  /// Over HTTP/1.1, a client that closes its sending side counts as gone, as for
  /// [`Responder::peer_closed`].
  pub async fn closed(&mut self) {
    self.inner.closed().await;
  }

  /// Queues `data` once buffered output is below `send_high_water` and writes
  /// once without waiting for the kernel.
  ///
  /// An empty piece does nothing.
  pub async fn send(&mut self, data: impl Into<Bytes>) -> Result<(), Error> {
    self.inner.send(data.into()).await
  }

  /// Ends the response body, writes any trailers on chunked HTTP/1.1 answers,
  /// and resolves once the kernel has the entire response.
  pub async fn finish(self, trailers: Option<&Fields>) -> Result<(), Error> {
    self.inner.finish(trailers).await
  }
}

impl<N: Net> fmt::Debug for BodyWriter<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}
