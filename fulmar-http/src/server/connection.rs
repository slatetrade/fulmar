//! Version-agnostic server connection, exchange, responder, body writer, and upgrade types.
//!
//! Each public struct wraps a private single-variant enum (`Http11`) so HTTP/2 and HTTP/3 become
//! additional variants without changing any public signature.

use super::ServerOptions;
use agnostic_net::Net;
use fulmar_net::NetStream;
use fulmar_proto::{
  BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Fields, Request, Response, RetryClass,
  StatusCode, Version, Wait,
};
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  error::Error as StdError,
  fmt,
  future::Future,
  io::{self, IoSlice},
  pin::Pin,
  sync::Arc,
  task::{Context, Poll},
  time::Duration,
};

/// Source error attached to [`ErrorKind::Protocol`] when ALPN negotiates a version this build does
/// not implement.
#[derive(Debug, Clone, Copy)]
struct UnsupportedAlpn(Version);

impl fmt::Display for UnsupportedAlpn {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "ALPN negotiated {}, but this build speaks HTTP/1.1 alone",
      self.0
    )
  }
}

impl StdError for UnsupportedAlpn {}

enum ServerConnInner<N: Net> {
  Http11(fulmar_h1::ServerConnection<N>),
}

/// One server-side HTTP connection covering every HTTP version enabled in this build.
///
/// Accepted through [`ServerConnection::accept`], which runs TLS if configured and chooses the
/// HTTP version from ALPN. Dropping a `ServerConnection` closes the underlying socket.
pub struct ServerConnection<N: Net> {
  inner: ServerConnInner<N>,
  info: Arc<ConnectInfo>,
}

impl<N: Net> ServerConnection<N> {
  /// Accepts `tcp` with `options`: applies TCP options, runs TLS if configured, and selects the
  /// HTTP version that ALPN agreed on.
  ///
  /// When TLS is configured, ALPN `http/1.1` or no ALPN selects HTTP/1.1. Without TLS, the
  /// connection speaks HTTP/1.1 and answers an HTTP/2 preface with `505 HTTP Version Not Supported`.
  /// Dropping the returned connection closes the socket.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Tls`] or [`ErrorKind::Timeout`] (`Phase::Tls`) if the TLS handshake
  /// fails or exceeds the acceptor's TLS timeout, or [`ErrorKind::Protocol`] if the configured
  /// `TlsServer` negotiated a version other than HTTP/1.1.
  pub async fn accept(tcp: N::TcpStream, options: &ServerOptions<N>) -> Result<Self, Error> {
    let stream = options.acceptor().accept(tcp).await?;
    Self::from_stream(stream, options)
  }

  pub(crate) fn from_stream(
    stream: NetStream<N::TcpStream>,
    options: &ServerOptions<N>,
  ) -> Result<Self, Error> {
    let info = Arc::clone(stream.info());
    match info.version() {
      None | Some(Version::Http11) => Ok(Self {
        inner: ServerConnInner::Http11(fulmar_h1::ServerConnection::new(stream, options.h1())),
        info,
      }),
      Some(version) => Err(
        Error::new(ErrorKind::Protocol, RetryClass::Unprocessed)
          .with_source(UnsupportedAlpn(version)),
      ),
    }
  }

  /// Returns the next incoming [`Exchange`], or `Ok(None)` when the connection is over.
  ///
  /// **Warning:** over HTTP/2 nothing of a connection moves while nobody polls it. Spawn the
  /// handler, or run it with [`drive_with`](Self::drive_with). A loop that awaits its handler in
  /// place works over HTTP/1.1 and hangs over HTTP/2, and which of the two it is, the client
  /// decides.
  ///
  /// ```rust,no_run
  /// # #[cfg(feature = "tokio")]
  /// # async fn example(
  /// #   tcp: agnostic_net::tokio::TcpStream,
  /// #   options: fulmar_http::tokio::ServerOptions,
  /// # ) -> Result<(), fulmar_http::Error> {
  /// #   async fn route(_req: fulmar_http::Request) -> fulmar_http::Response {
  /// #     fulmar_http::Response::new(fulmar_http::StatusCode::OK)
  /// #   }
  /// let mut connection = fulmar_http::tokio::ServerConnection::accept(tcp, &options).await?;
  /// while let Some(exchange) = connection.next_request().await? {
  ///   tokio::spawn(async move {
  ///     let (request, responder) = exchange.into_parts();
  ///     let _ = responder.respond(route(request).await).await;
  ///   });
  /// }
  /// #   Ok(())
  /// # }
  /// # fn main() {
  /// #   #[cfg(feature = "tokio")]
  /// #   let _ = example;
  /// # }
  /// ```
  ///
  /// Keep calling `next_request` until it returns `Ok(None)` or `Err(_)`: it also finishes
  /// draining unread request bodies, writes any response bytes left by a dropped writer future,
  /// and closes the socket. Safe to cancel.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if the peer broke the protocol, timed out sending a request head, or
  /// the underlying transport failed.
  pub async fn next_request(&mut self) -> Result<Option<Exchange<N>>, Error> {
    match &mut self.inner {
      ServerConnInner::Http11(conn) => {
        let next = conn.next_request().await?;
        Ok(next.map(Exchange::from_h1))
      }
    }
  }

  /// Runs `work` on this task and moves the connection meanwhile.
  ///
  /// Intended for handlers awaited in place and for thread-per-core runtimes where a handler need
  /// not be `Send`. Requests that arrive meanwhile wait for the next
  /// [`next_request`](Self::next_request), and so does any connection error.
  pub async fn drive_with<F: Future>(&mut self, work: F) -> F::Output {
    match &mut self.inner {
      ServerConnInner::Http11(conn) => conn.drive_with(work).await,
    }
  }

  /// Stops accepting new requests after the current exchange finishes.
  ///
  /// An idle connection closes on the next [`next_request`](Self::next_request) poll; an in-flight
  /// exchange finishes with `Connection: close` if its response head has not yet been written.
  pub fn shutdown(&mut self) {
    match &mut self.inner {
      ServerConnInner::Http11(conn) => conn.shutdown(),
    }
  }

  /// The HTTP protocol version spoken by this connection.
  pub fn version(&self) -> Version {
    match &self.inner {
      ServerConnInner::Http11(_) => Version::Http11,
    }
  }

  /// Connection metadata for the underlying transport (peer/local addresses, ALPN, and TLS info).
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }
}

impl<N: Net> fmt::Debug for ServerConnection<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      ServerConnInner::Http11(conn) => f
        .debug_struct("ServerConnection")
        .field("version", &Version::Http11)
        .field("info", &self.info)
        .field("inner", conn)
        .finish(),
    }
  }
}

enum ExchangeInner<N: Net> {
  Http11(fulmar_h1::Exchange<N>),
}

/// One incoming HTTP request and its [`Responder`].
///
/// Dropping an `Exchange` without answering queues a `500 Internal Server Error` (or the broken
/// request's refusal status) and closes the connection.
pub struct Exchange<N: Net> {
  inner: ExchangeInner<N>,
}

impl<N: Net> Exchange<N> {
  fn from_h1(inner: fulmar_h1::Exchange<N>) -> Self {
    Self {
      inner: ExchangeInner::Http11(inner),
    }
  }

  /// The incoming request.
  pub fn request(&self) -> &Request {
    match &self.inner {
      ExchangeInner::Http11(exchange) => exchange.request(),
    }
  }

  /// Mutable reference to the incoming request, for handlers that read the body before splitting
  /// with [`into_parts`](Self::into_parts).
  pub fn request_mut(&mut self) -> &mut Request {
    match &mut self.inner {
      ExchangeInner::Http11(exchange) => exchange.request_mut(),
    }
  }

  /// Connection metadata for the underlying transport.
  pub fn info(&self) -> &ConnectInfo {
    match &self.inner {
      ExchangeInner::Http11(exchange) => exchange.info(),
    }
  }

  /// Overrides one timeout for this exchange only.
  ///
  /// [`Wait::ResponseHead`] has no effect on a server.
  pub fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    match &mut self.inner {
      ExchangeInner::Http11(exchange) => exchange.set_limit_for(wait, limit),
    }
  }

  /// Overrides the request body size limit for this exchange only.
  ///
  /// Must be called before the request body is first read.
  pub fn set_max_body(&mut self, bytes: Option<u64>) {
    match &mut self.inner {
      ExchangeInner::Http11(exchange) => exchange.set_max_body(bytes),
    }
  }

  /// Splits the exchange into its [`Request`] and [`Responder`].
  pub fn into_parts(self) -> (Request, Responder<N>) {
    match self.inner {
      ExchangeInner::Http11(exchange) => {
        let (request, responder) = exchange.into_parts();
        (request, Responder::from_h1(responder))
      }
    }
  }
}

impl<N: Net> fmt::Debug for Exchange<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      ExchangeInner::Http11(exchange) => f.debug_tuple("Exchange").field(exchange).finish(),
    }
  }
}

enum ResponderInner<N: Net> {
  Http11(fulmar_h1::Responder<N>),
}

/// Handle for sending the response to one [`Exchange`].
///
/// Dropped without an answer, the connection responds with `500` (or the broken request's status)
/// and closes in stages.
pub struct Responder<N: Net> {
  inner: ResponderInner<N>,
}

impl<N: Net> Responder<N> {
  fn from_h1(inner: fulmar_h1::Responder<N>) -> Self {
    Self {
      inner: ResponderInner::Http11(inner),
    }
  }

  /// Sends the whole response.
  ///
  /// Resolves when the connection has all of it. Over HTTP/1.1 the kernel then has it too; over
  /// HTTP/2 the socket may get it later.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if the response is invalid, the body source fails, the write times out,
  /// or the connection closes.
  pub async fn respond(self, response: Response) -> Result<(), Error> {
    match self.inner {
      ResponderInner::Http11(responder) => responder.respond(response).await,
    }
  }

  /// Writes the final response head now and returns a [`BodyWriter`] for streaming the body by
  /// hand.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if the response head is invalid, the write times out, or the connection
  /// closes.
  pub async fn start(
    self,
    response: Response<()>,
    length: BodyLength,
  ) -> Result<BodyWriter<N>, Error> {
    match self.inner {
      ResponderInner::Http11(responder) => {
        let writer = responder.start(response, length).await?;
        Ok(BodyWriter::from_h1(writer))
      }
    }
  }

  /// Sends an interim `1xx` response (other than `100` and `101`), up to `max_interim` per
  /// exchange.
  ///
  /// To an HTTP/1.0 client nothing goes out and this returns `Ok(())`.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if `status` is not an eligible `1xx` code, the interim limit is
  /// exceeded, or the transport fails.
  pub async fn inform(&mut self, status: StatusCode, fields: &Fields) -> Result<(), Error> {
    match &mut self.inner {
      ResponderInner::Http11(responder) => responder.inform(status, fields).await,
    }
  }

  /// Resolves when the peer has closed its write side or reset the connection.
  ///
  /// Intended for `select!` around slow handler work. May read ahead up to one head's worth
  /// (`max_head_bytes`); while more than that waits unread, it observes nothing.
  pub async fn peer_closed(&mut self) {
    match &mut self.inner {
      ResponderInner::Http11(responder) => responder.peer_closed().await,
    }
  }

  /// Switches the connection to another protocol (`101 Switching Protocols`).
  ///
  /// `response` must have status `101` and carry an `upgrade` field; `connection: upgrade` is
  /// added if absent. Checking that the request offered the protocol is up to the caller
  /// (`RequestHead::protocol`).
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`], which hands the [`Responder`] back via
  /// [`UpgradeError::into_responder`] whenever the exchange can still be answered normally.
  pub async fn upgrade(self, response: Response<()>) -> Result<Upgraded<N>, UpgradeError<N>> {
    match self.inner {
      ResponderInner::Http11(responder) => responder
        .upgrade(response)
        .await
        .map(Upgraded::from_h1)
        .map_err(UpgradeError::from_h1),
    }
  }

  /// Answers 101 and gives the WebSocket. An offer that RFC 6455 does not allow gives the
  /// responder back.
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`], which hands the [`Responder`] back via
  /// [`UpgradeError::into_responder`] whenever the exchange can still be answered normally, and
  /// suggests an RFC 6455 refusal response via [`UpgradeError::suggested_response`].
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub async fn into_websocket(
    self,
    options: fulmar_reactor::AcceptOptions,
  ) -> Result<
    fulmar_reactor::WebSocket<N::Runtime, fulmar_reactor::ServerRole, Upgraded<N>>,
    UpgradeError<N>,
  > {
    match self.inner {
      ResponderInner::Http11(responder) => {
        let ws = responder
          .into_websocket(options)
          .await
          .map_err(UpgradeError::from_h1)?;
        Ok(ws.map_stream(Upgraded::from_h1_stream))
      }
    }
  }
}

impl<N: Net> fmt::Debug for Responder<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      ResponderInner::Http11(responder) => f.debug_tuple("Responder").field(responder).finish(),
    }
  }
}

enum BodyWriterInner<N: Net> {
  Http11(fulmar_h1::BodyWriter<N>),
}

/// Streaming response body writer returned by [`Responder::start`].
///
/// Dropped without calling [`finish`](Self::finish), the response is cut with a transport reset so
/// no peer can mistake a truncated body for a complete one.
pub struct BodyWriter<N: Net> {
  inner: BodyWriterInner<N>,
}

impl<N: Net> BodyWriter<N> {
  fn from_h1(inner: fulmar_h1::BodyWriter<N>) -> Self {
    Self {
      inner: BodyWriterInner::Http11(inner),
    }
  }

  /// Queues `data` once buffered output is below `send_high_water` and writes once without waiting
  /// for the kernel.
  ///
  /// An empty piece does nothing.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if writing past an exact `BodyLength`, if the write times out, or if the
  /// transport fails.
  pub async fn send(&mut self, data: impl Into<Bytes>) -> Result<(), Error> {
    match &mut self.inner {
      BodyWriterInner::Http11(writer) => writer.send(data).await,
    }
  }

  /// Ends the response body, writes any trailers on chunked HTTP/1.1 answers, and resolves once
  /// the kernel has the entire response.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if fewer bytes than an exact `BodyLength` were sent, if the write times
  /// out, or if the transport fails.
  pub async fn finish(self, trailers: Option<&Fields>) -> Result<(), Error> {
    match self.inner {
      BodyWriterInner::Http11(writer) => writer.finish(trailers).await,
    }
  }
}

impl<N: Net> fmt::Debug for BodyWriter<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      BodyWriterInner::Http11(writer) => f.debug_tuple("BodyWriter").field(writer).finish(),
    }
  }
}

enum UpgradeErrorInner<N: Net> {
  Http11(fulmar_h1::UpgradeError<N>),
}

/// Failure returned by [`Responder::upgrade`] or `Responder::into_websocket`.
///
/// [`error`](Self::error) explains why the switch failed.
/// [`into_responder`](Self::into_responder) returns the [`Responder`] when the exchange can still
/// be answered normally, or `None` if the connection failed after the switch committed.
pub struct UpgradeError<N: Net> {
  inner: UpgradeErrorInner<N>,
}

impl<N: Net> UpgradeError<N> {
  fn from_h1(inner: fulmar_h1::UpgradeError<N>) -> Self {
    Self {
      inner: UpgradeErrorInner::Http11(inner),
    }
  }

  /// Why the upgrade failed.
  pub fn error(&self) -> &Error {
    match &self.inner {
      UpgradeErrorInner::Http11(err) => err.error(),
    }
  }

  /// Returns the [`Responder`] if the request can still be answered normally.
  ///
  /// Returns `None` when the connection has already failed after the switch.
  pub fn into_responder(self) -> Option<Responder<N>> {
    match self.inner {
      UpgradeErrorInner::Http11(err) => err.into_responder().map(Responder::from_h1),
    }
  }

  /// Consumes this error and returns the underlying [`Error`].
  pub fn into_error(self) -> Error {
    match self.inner {
      UpgradeErrorInner::Http11(err) => err.into_error(),
    }
  }

  /// What RFC 6455 asks for: 426 with `sec-websocket-version: 13` for another version, and 400 for
  /// anything else that the client did wrong. 500 if this server's own options could not be sent.
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub fn suggested_response(&self) -> Response {
    match &self.inner {
      UpgradeErrorInner::Http11(err) => err.suggested_response(),
    }
  }
}

impl<N: Net> fmt::Debug for UpgradeError<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      UpgradeErrorInner::Http11(err) => f.debug_tuple("UpgradeError").field(err).finish(),
    }
  }
}

impl<N: Net> fmt::Display for UpgradeError<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(self.error(), f)
  }
}

impl<N: Net> StdError for UpgradeError<N> {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    self.error().source()
  }
}

enum UpgradedInner<N: Net> {
  Http11(fulmar_h1::Upgraded<N>),
  #[cfg(feature = "websocket")]
  Stream(NetStream<N::TcpStream>),
}

/// The byte stream behind a protocol upgrade, in every HTTP version.
///
/// Implements [`fulmar_net::Duplex`] (`AsyncRead + AsyncWrite + Unpin + Send + 'static`). Any
/// early bytes that arrived behind the `101` head are preserved and read first.
pub struct Upgraded<N: Net> {
  inner: UpgradedInner<N>,
}

impl<N: Net> Upgraded<N> {
  fn from_h1(inner: fulmar_h1::Upgraded<N>) -> Self {
    Self {
      inner: UpgradedInner::Http11(inner),
    }
  }

  #[cfg(feature = "websocket")]
  fn from_h1_stream(stream: NetStream<N::TcpStream>) -> Self {
    Self {
      inner: UpgradedInner::Stream(stream),
    }
  }

  /// Connection metadata for the underlying stream.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    match &self.inner {
      UpgradedInner::Http11(upgraded) => upgraded.info(),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => stream.info(),
    }
  }
}

impl<N: Net> AsyncRead for Upgraded<N> {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_read(cx, buf),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_read(cx, buf),
    }
  }
}

impl<N: Net> AsyncWrite for Upgraded<N> {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_write(cx, buf),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_write(cx, buf),
    }
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_write_vectored(cx, bufs),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_flush(cx),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_flush(cx),
    }
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_close(cx),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_close(cx),
    }
  }
}

impl<N: Net> fmt::Debug for Upgraded<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      UpgradedInner::Http11(upgraded) => f.debug_tuple("Upgraded").field(upgraded).finish(),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => f.debug_tuple("Upgraded").field(stream).finish(),
    }
  }
}
