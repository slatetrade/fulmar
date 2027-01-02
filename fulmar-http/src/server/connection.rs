//! Version-agnostic server connection, exchange, responder, body writer, and upgrade types.
//!
//! Each public struct wraps a private enum covering every HTTP version enabled in this build so
//! applications accept, pull exchanges, and answer without branching on the negotiated protocol.

use super::{ServerOptions, options::AltSvc};
use agnostic_net::Net;
#[cfg(feature = "h2")]
use fulmar_net::LazyTimer;
use fulmar_net::NetStream;
#[cfg(feature = "h2")]
use fulmar_proto::Phase;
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
  mem,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll},
  time::Duration,
};
#[cfg(feature = "h2")]
use std::{future::poll_fn, time::Instant};

/// Source error attached to [`ErrorKind::Protocol`] when ALPN negotiates a version this build does
/// not implement.
#[derive(Debug, Clone, Copy)]
struct UnsupportedAlpn(Version);

impl fmt::Display for UnsupportedAlpn {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    #[cfg(feature = "h2")]
    {
      write!(
        f,
        "ALPN negotiated {}, which this build does not speak",
        self.0
      )
    }
    #[cfg(not(feature = "h2"))]
    {
      write!(
        f,
        "ALPN negotiated {}, but this build speaks HTTP/1.1 alone",
        self.0
      )
    }
  }
}

impl StdError for UnsupportedAlpn {}

/// Checks the first 24 octets of a plain TCP stream against the HTTP/2 client connection preface
/// (RFC 9113 §3.3) without consuming a single byte.
#[cfg(feature = "h2")]
async fn sniff_preface<N: Net>(
  stream: &mut NetStream<N::TcpStream>,
  accepted_at: Instant,
  limit: Option<Duration>,
) -> Result<Version, Error> {
  const PREFACE: &[u8] = fulmar_h2::proto::CLIENT_CONNECTION_PREFACE;
  let deadline = limit.and_then(|d| accepted_at.checked_add(d));
  let mut timer = LazyTimer::<N::Runtime>::new();

  poll_fn(|cx| {
    loop {
      let filled = stream.filled();
      let common = filled.len().min(PREFACE.len());
      if filled.get(..common) != PREFACE.get(..common) {
        return Poll::Ready(Ok(Version::Http11));
      }
      let want = PREFACE.len().saturating_sub(filled.len());
      if want == 0 {
        return Poll::Ready(Ok(Version::H2));
      }
      match stream.poll_fill(cx, want) {
        Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
          // EOF and transport errors stay cached inside `NetStream` for the HTTP/1.1 driver.
          return Poll::Ready(Ok(Version::Http11));
        }
        Poll::Ready(Ok(_)) => {}
        Poll::Pending => {
          let now = LazyTimer::<N::Runtime>::now();
          if timer.poll(cx, now, deadline).is_ready() {
            stream.settle();
            return Poll::Ready(Err(Error::new(
              ErrorKind::Timeout(Phase::RequestHead),
              RetryClass::Unprocessed,
            )));
          }
          stream.settle();
          return Poll::Pending;
        }
      }
    }
  })
  .await
}

/// Rewrites `response`'s status to `status` while keeping all of its fields without cloning.
fn rewrite_upgrade_head(response: Response<()>, status: StatusCode) -> Response<()> {
  let (mut head, (), _info) = response.into_parts();
  let mut out = Response::new(status).map_body(|_| ());
  mem::swap(out.head_mut().fields_mut(), head.fields_mut());
  out
}

/// Returns `info` with `version` recorded, reusing the existing `Arc` when already matching.
fn info_with_version(info: &Arc<ConnectInfo>, version: Version) -> Arc<ConnectInfo> {
  if info.version() == Some(version) {
    Arc::clone(info)
  } else {
    Arc::new((**info).clone().with_version(version))
  }
}

enum ServerConnInner<N: Net> {
  Http11(fulmar_h1::ServerConnection<N>),
  #[cfg(feature = "h2")]
  H2(Box<fulmar_h2::ServerConnection<N>>),
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3(fulmar_h3::ServerConnection),
}

/// One server-side HTTP connection covering every HTTP version enabled in this build.
///
/// Accepted through [`ServerConnection::accept`], which runs TLS if configured and selects the
/// HTTP version from ALPN or, on plain TCP with HTTP/2 prior knowledge enabled, from the first
/// bytes sent by the client. Dropping a `ServerConnection` closes the underlying socket.
pub struct ServerConnection<N: Net> {
  inner: ServerConnInner<N>,
  info: Arc<ConnectInfo>,
  alt_svc: AltSvc,
}

impl<N: Net> ServerConnection<N> {
  /// Accepts `tcp` with `options`: applies TCP options, runs TLS if configured, and selects the
  /// HTTP version that ALPN agreed on or, without TLS, checks the first bytes for an HTTP/2
  /// preface when prior knowledge is enabled.
  ///
  /// **Call `accept` in the connection's own task, and never in the loop that accepts,** because
  /// both TLS and the HTTP/2 preface read from the client. Dropping the returned connection closes
  /// the socket.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::OtherVersion`], [`ErrorKind::Tls`], or [`ErrorKind::Timeout`]
  /// (`Phase::Tls`) if the TLS handshake rejects ALPN, fails, or exceeds the acceptor's TLS
  /// timeout, [`ErrorKind::Timeout`] (`Phase::RequestHead`) if a plain client sends no full
  /// preface or HTTP/1.1 divergence within `request_head`, or [`ErrorKind::Protocol`] if ALPN
  /// negotiated a version this build does not speak.
  pub async fn accept(tcp: N::TcpStream, options: &ServerOptions<N>) -> Result<Self, Error> {
    let stream = options.acceptor().accept(tcp).await?;
    Self::from_stream(stream, options).await
  }

  pub(crate) async fn from_stream(
    stream: NetStream<N::TcpStream>,
    options: &ServerOptions<N>,
  ) -> Result<Self, Error> {
    let info = Arc::clone(stream.info());
    if info.tls().is_some() {
      match info.version() {
        #[cfg(feature = "h2")]
        Some(Version::H2) => {
          options.apply_h2_tcp_options(&stream);
          let conn = fulmar_h2::ServerConnection::new(stream, options.h2()).map_err(|err| {
            Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err)
          })?;
          let info = Arc::clone(conn.info());
          return Ok(Self {
            inner: ServerConnInner::H2(Box::new(conn)),
            info,
            alt_svc: options.alt_svc_header(),
          });
        }
        None | Some(Version::Http11) => {
          return Ok(Self {
            inner: ServerConnInner::Http11(fulmar_h1::ServerConnection::new(stream, options.h1())),
            info,
            alt_svc: options.alt_svc_header(),
          });
        }
        Some(version) => {
          return Err(
            Error::new(ErrorKind::Protocol, RetryClass::Unprocessed)
              .with_source(UnsupportedAlpn(version)),
          );
        }
      }
    }

    #[cfg(feature = "h2")]
    let (stream, accepted_at) = {
      let mut stream = stream;
      let accepted_at = LazyTimer::<N::Runtime>::now();
      if options.h2_prior_knowledge()
        && sniff_preface::<N>(&mut stream, accepted_at, options.timeouts().request_head()).await?
          == Version::H2
      {
        options.apply_h2_tcp_options(&stream);
        let conn = fulmar_h2::ServerConnection::new(stream, options.h2()).map_err(|err| {
          Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err)
        })?;
        let info = Arc::clone(conn.info());
        return Ok(Self {
          inner: ServerConnInner::H2(Box::new(conn)),
          info,
          alt_svc: options.alt_svc_header(),
        });
      }
      (stream, accepted_at)
    };

    #[cfg(feature = "h2")]
    let h1 = fulmar_h1::ServerConnection::new_at(stream, options.h1(), accepted_at);
    #[cfg(not(feature = "h2"))]
    let h1 = fulmar_h1::ServerConnection::new(stream, options.h1());

    Ok(Self {
      inner: ServerConnInner::Http11(h1),
      info,
      alt_svc: options.alt_svc_header(),
    })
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
        Ok(next.map(|exchange| Exchange::from_h1(exchange, self.alt_svc.clone())))
      }
      #[cfg(feature = "h2")]
      ServerConnInner::H2(conn) => {
        let next = conn.next_request().await?;
        Ok(next.map(|exchange| {
          Exchange::from_h2(exchange, Arc::clone(&self.info), self.alt_svc.clone())
        }))
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(conn) => {
        let next = conn.next_request().await?;
        Ok(next.map(|exchange| Exchange::from_h3(exchange, Arc::clone(&self.info))))
      }
    }
  }

  /// Runs `work` on this task and moves the connection meanwhile.
  ///
  /// Intended for handlers awaited in place and for thread-per-core runtimes where a handler need
  /// not be `Send`. Requests that arrive meanwhile wait for the next
  /// [`next_request`](Self::next_request), and so does any connection error.
  ///
  /// Over HTTP/3 the connection moves by itself, so this awaits `work` directly.
  pub async fn drive_with<F: Future>(&mut self, work: F) -> F::Output {
    match &mut self.inner {
      ServerConnInner::Http11(conn) => conn.drive_with(work).await,
      #[cfg(feature = "h2")]
      ServerConnInner::H2(conn) => conn.drive_with(work).await,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(_) => work.await,
    }
  }

  /// Stops accepting new requests after the current exchanges finish.
  ///
  /// An idle connection closes on the next [`next_request`](Self::next_request) poll; in-flight
  /// exchanges finish cleanly before closing.
  pub fn shutdown(&mut self) {
    match &mut self.inner {
      ServerConnInner::Http11(conn) => conn.shutdown(),
      #[cfg(feature = "h2")]
      ServerConnInner::H2(conn) => conn.shutdown(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(conn) => conn.shutdown(),
    }
  }

  /// The HTTP protocol version spoken by this connection.
  pub fn version(&self) -> Version {
    match &self.inner {
      ServerConnInner::Http11(_) => Version::Http11,
      #[cfg(feature = "h2")]
      ServerConnInner::H2(_) => Version::H2,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(_) => Version::H3,
    }
  }

  /// Connection metadata for the underlying transport (peer/local addresses, ALPN, and TLS info).
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }

  pub(crate) fn h1_parts_mut(&mut self) -> Option<(&mut fulmar_h1::ServerConnection<N>, &AltSvc)> {
    match &mut self.inner {
      ServerConnInner::Http11(conn) => Some((conn, &self.alt_svc)),
      #[cfg(feature = "h2")]
      ServerConnInner::H2(_) => None,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(_) => None,
    }
  }

  #[cfg(feature = "h2")]
  pub(crate) fn max_concurrent_streams(&self) -> usize {
    match &self.inner {
      ServerConnInner::H2(conn) => {
        usize::try_from(conn.max_concurrent_streams()).unwrap_or(usize::MAX)
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(conn) => {
        usize::try_from(conn.max_request_streams()).unwrap_or(usize::MAX)
      }
      ServerConnInner::Http11(_) => 1,
    }
  }

  #[cfg(feature = "h2")]
  pub(crate) fn poll_next_shared_request(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Option<Exchange<N>>, Error>> {
    match &mut self.inner {
      ServerConnInner::H2(conn) => conn.poll_next_request(cx).map_ok(|opt| {
        opt
          .map(|exchange| Exchange::from_h2(exchange, Arc::clone(&self.info), self.alt_svc.clone()))
      }),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(conn) => conn
        .poll_next_request(cx)
        .map_ok(|opt| opt.map(|exchange| Exchange::from_h3(exchange, Arc::clone(&self.info)))),
      ServerConnInner::Http11(_) => Poll::Ready(Ok(None)),
    }
  }
}

/// Wraps an accepted [`fulmar_h3::ServerConnection`] for callers that accept HTTP/3 connections
/// directly.
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
)]
impl<N: Net> From<fulmar_h3::ServerConnection> for ServerConnection<N> {
  fn from(conn: fulmar_h3::ServerConnection) -> Self {
    let info = info_with_version(conn.info(), Version::H3);
    Self {
      inner: ServerConnInner::H3(conn),
      info,
      alt_svc: AltSvc::none(),
    }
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
      #[cfg(feature = "h2")]
      ServerConnInner::H2(conn) => f
        .debug_struct("ServerConnection")
        .field("version", &Version::H2)
        .field("info", &self.info)
        .field("inner", conn)
        .finish(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ServerConnInner::H3(conn) => f
        .debug_struct("ServerConnection")
        .field("version", &Version::H3)
        .field("info", &self.info)
        .field("inner", conn)
        .finish(),
    }
  }
}

enum ExchangeInner<N: Net> {
  Http11(fulmar_h1::Exchange<N>),
  #[cfg(feature = "h2")]
  H2 {
    exchange: fulmar_h2::Exchange,
    info: Arc<ConnectInfo>,
  },
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3 {
    exchange: fulmar_h3::Exchange,
    info: Arc<ConnectInfo>,
  },
}

/// One incoming HTTP request and its [`Responder`].
///
/// Dropping an `Exchange` without answering queues a `500 Internal Server Error` (or the broken
/// request's refusal status). Over HTTP/1.1 the connection closes; over HTTP/2 and HTTP/3 it
/// continues.
pub struct Exchange<N: Net> {
  inner: ExchangeInner<N>,
  alt_svc: AltSvc,
}

impl<N: Net> Exchange<N> {
  pub(crate) fn from_h1(inner: fulmar_h1::Exchange<N>, alt_svc: AltSvc) -> Self {
    Self {
      inner: ExchangeInner::Http11(inner),
      alt_svc,
    }
  }

  #[cfg(feature = "h2")]
  fn from_h2(exchange: fulmar_h2::Exchange, info: Arc<ConnectInfo>, alt_svc: AltSvc) -> Self {
    Self {
      inner: ExchangeInner::H2 { exchange, info },
      alt_svc,
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn from_h3(exchange: fulmar_h3::Exchange, info: Arc<ConnectInfo>) -> Self {
    Self {
      inner: ExchangeInner::H3 { exchange, info },
      alt_svc: AltSvc::none(),
    }
  }

  /// The incoming request.
  pub fn request(&self) -> &Request {
    match &self.inner {
      ExchangeInner::Http11(exchange) => exchange.request(),
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, .. } => exchange.request(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, .. } => exchange.request(),
    }
  }

  /// Mutable reference to the incoming request, for handlers that read the body before splitting
  /// with [`into_parts`](Self::into_parts).
  pub fn request_mut(&mut self) -> &mut Request {
    match &mut self.inner {
      ExchangeInner::Http11(exchange) => exchange.request_mut(),
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, .. } => exchange.request_mut(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, .. } => exchange.request_mut(),
    }
  }

  /// Connection metadata for the underlying transport.
  pub fn info(&self) -> &ConnectInfo {
    match &self.inner {
      ExchangeInner::Http11(exchange) => exchange.info(),
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, .. } => exchange.info(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, .. } => exchange.info(),
    }
  }

  /// Overrides one timeout for this exchange only.
  ///
  /// [`Wait::ResponseHead`] has no effect on a server.
  pub fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    match &mut self.inner {
      ExchangeInner::Http11(exchange) => exchange.set_limit_for(wait, limit),
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, .. } => exchange.set_limit_for(wait, limit),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, .. } => exchange.set_limit_for(wait, limit),
    }
  }

  /// Overrides the request body size limit for this exchange only.
  ///
  /// Must be called before the request body is first read, taken out or replaced. The last limit
  /// counts.
  pub fn set_max_body(&mut self, bytes: Option<u64>) {
    match &mut self.inner {
      ExchangeInner::Http11(exchange) => exchange.set_max_body(bytes),
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, .. } => exchange.set_max_body(bytes),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, .. } => exchange.set_max_body(bytes),
    }
  }

  /// Splits the exchange into its [`Request`] and [`Responder`].
  pub fn into_parts(self) -> (Request, Responder<N>) {
    match self.inner {
      ExchangeInner::Http11(exchange) => {
        let protocol = exchange.request().head().protocol().map(Box::<str>::from);
        let (request, responder) = exchange.into_parts();
        (
          request,
          Responder::from_h1(responder, protocol, self.alt_svc),
        )
      }
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, info } => {
        let (request, responder) = exchange.into_parts();
        (request, Responder::from_h2(responder, info, self.alt_svc))
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, info } => {
        let (request, responder) = exchange.into_parts();
        (request, Responder::from_h3(responder, info))
      }
    }
  }
}

impl<N: Net> fmt::Debug for Exchange<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      ExchangeInner::Http11(exchange) => f.debug_tuple("Exchange").field(exchange).finish(),
      #[cfg(feature = "h2")]
      ExchangeInner::H2 { exchange, .. } => f.debug_tuple("Exchange").field(exchange).finish(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ExchangeInner::H3 { exchange, .. } => f.debug_tuple("Exchange").field(exchange).finish(),
    }
  }
}

enum ResponderInner<N: Net> {
  Http11 {
    responder: fulmar_h1::Responder<N>,
    protocol: Option<Box<str>>,
  },
  #[cfg(feature = "h2")]
  H2 {
    responder: fulmar_h2::Responder,
    info: Arc<ConnectInfo>,
  },
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3 {
    responder: fulmar_h3::Responder,
    info: Arc<ConnectInfo>,
  },
}

/// Handle for sending the response to one [`Exchange`].
///
/// Dropped without an answer, the connection responds with `500` (or the broken request's status).
/// Over HTTP/1.1 the connection closes in stages; over HTTP/2 and HTTP/3 it continues.
pub struct Responder<N: Net> {
  inner: ResponderInner<N>,
  alt_svc: AltSvc,
}

impl<N: Net> Responder<N> {
  fn from_h1(
    responder: fulmar_h1::Responder<N>,
    protocol: Option<Box<str>>,
    alt_svc: AltSvc,
  ) -> Self {
    Self {
      inner: ResponderInner::Http11 {
        responder,
        protocol,
      },
      alt_svc,
    }
  }

  #[cfg(feature = "h2")]
  fn from_h2(responder: fulmar_h2::Responder, info: Arc<ConnectInfo>, alt_svc: AltSvc) -> Self {
    Self {
      inner: ResponderInner::H2 { responder, info },
      alt_svc,
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn from_h3(responder: fulmar_h3::Responder, info: Arc<ConnectInfo>) -> Self {
    Self {
      inner: ResponderInner::H3 { responder, info },
      alt_svc: AltSvc::none(),
    }
  }

  /// Sends the whole response.
  ///
  /// Resolves when the connection has all of it. Over HTTP/1.1 the kernel then has it too; over
  /// HTTP/2 and HTTP/3 the socket may get it later.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if the response is invalid, the body source fails, the write times out,
  /// or the connection closes.
  pub async fn respond(self, mut response: Response) -> Result<(), Error> {
    match self.inner {
      ResponderInner::Http11 { responder, .. } => {
        self.alt_svc.append_to(&mut response);
        responder.respond(response).await
      }
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, .. } => {
        self.alt_svc.append_to(&mut response);
        responder.respond(response).await
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, .. } => responder.respond(response).await,
    }
  }

  /// Writes the final response head now and returns a [`BodyWriter`] for streaming the body by
  /// hand.
  ///
  /// A handler that intends to read the body of a request carrying `Expect: 100-continue` while
  /// writing the response must begin reading before calling `start`, because it is the first body
  /// read that sends `100 Continue`.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if the response head is invalid, the write times out, or the connection
  /// closes.
  pub async fn start(
    self,
    mut response: Response<()>,
    length: BodyLength,
  ) -> Result<BodyWriter<N>, Error> {
    match self.inner {
      ResponderInner::Http11 { responder, .. } => {
        self.alt_svc.append_to(&mut response);
        let writer = responder.start(response, length).await?;
        Ok(BodyWriter::from_h1(writer))
      }
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, .. } => {
        self.alt_svc.append_to(&mut response);
        let writer = responder.start(response, length).await?;
        Ok(BodyWriter::from_h2(writer))
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, .. } => {
        let writer = responder.start(response, length).await?;
        Ok(BodyWriter::from_h3(writer))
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
      ResponderInner::Http11 { responder, .. } => responder.inform(status, fields).await,
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, .. } => responder.inform(status, fields).await,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, .. } => responder.inform(status, fields).await,
    }
  }

  /// Resolves when the peer has closed its write side or reset the exchange.
  ///
  /// Intended for `select!` around slow handler work. Over HTTP/1.1 it may read ahead up to one
  /// head's worth (`max_head_bytes`); while more than that waits unread, it observes nothing.
  pub async fn peer_closed(&mut self) {
    match &mut self.inner {
      ResponderInner::Http11 { responder, .. } => responder.peer_closed().await,
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, .. } => responder.peer_closed().await,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, .. } => responder.peer_closed().await,
    }
  }

  /// Switches the exchange to another protocol: answers `101 Switching Protocols` over HTTP/1.1
  /// and `200 OK` over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220), whatever status `response`
  /// carries, keeping its fields.
  ///
  /// Checking that the request offered the protocol is up to the caller
  /// (`RequestHead::protocol`), without needing to inspect the HTTP method (`GET` over HTTP/1.1,
  /// `CONNECT` over HTTP/2 and HTTP/3). Over HTTP/1.1, an `upgrade` field matching the requested
  /// protocol is added if absent; over HTTP/2 and HTTP/3, connection-specific fields such as
  /// `upgrade` are omitted.
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`], which hands the [`Responder`] back via
  /// [`UpgradeError::into_responder`] whenever the exchange can still be answered normally.
  pub async fn upgrade(self, response: Response<()>) -> Result<Upgraded<N>, UpgradeError<N>> {
    let alt_svc = self.alt_svc;
    match self.inner {
      ResponderInner::Http11 {
        responder,
        protocol,
      } => {
        let mut response = rewrite_upgrade_head(response, StatusCode::SWITCHING_PROTOCOLS);
        if !response.fields().contains("upgrade")
          && let Some(proto) = protocol.as_deref()
        {
          let _ = response.head_mut().fields_mut().append("upgrade", proto);
        }
        responder
          .upgrade(response)
          .await
          .map(Upgraded::from_h1)
          .map_err(|error| UpgradeError::from_h1(error, protocol, alt_svc))
      }
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, info } => {
        let response = rewrite_upgrade_head(response, StatusCode::OK);
        responder
          .upgrade(response)
          .await
          .map(|tunnel| Upgraded::from_h2(tunnel, Arc::clone(&info)))
          .map_err(|error| UpgradeError::from_h2(error, info, alt_svc))
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, info } => {
        let response = rewrite_upgrade_head(response, StatusCode::OK);
        responder
          .upgrade(response)
          .await
          .map(|tunnel| Upgraded::from_h3(tunnel, Arc::clone(&info)))
          .map_err(|error| UpgradeError::from_h3(error, info))
      }
    }
  }

  /// Answers `101` over HTTP/1.1 or `200` over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) and gives
  /// the WebSocket. An offer that RFC 6455, RFC 8441, or RFC 9220 does not allow gives the
  /// responder back.
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`], which hands the [`Responder`] back via
  /// [`UpgradeError::into_responder`] whenever the exchange can still be answered normally, and
  /// suggests a refusal response via [`UpgradeError::suggested_response`].
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub async fn into_websocket(
    self,
    options: fulmar_reactor::AcceptOptions,
  ) -> Result<
    fulmar_reactor::WebSocket<N::Runtime, fulmar_reactor::ServerRole, Upgraded<N>>,
    UpgradeError<N>,
  > {
    let alt_svc = self.alt_svc;
    match self.inner {
      ResponderInner::Http11 {
        responder,
        protocol,
      } => {
        let ws = responder
          .into_websocket(options)
          .await
          .map_err(|error| UpgradeError::from_h1(error, protocol, alt_svc))?;
        Ok(ws.map_stream(Upgraded::from_h1_stream))
      }
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, info } => {
        let ws = responder
          .into_websocket::<N::Runtime>(options)
          .await
          .map_err(|error| UpgradeError::from_h2(error, Arc::clone(&info), alt_svc))?;
        Ok(ws.map_stream(move |tunnel| Upgraded::from_h2(tunnel, info)))
      }
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, info } => {
        let ws = responder
          .into_websocket::<N::Runtime>(options)
          .await
          .map_err(|error| UpgradeError::from_h3(error, Arc::clone(&info)))?;
        Ok(ws.map_stream(move |tunnel| Upgraded::from_h3(tunnel, info)))
      }
    }
  }
}

impl<N: Net> fmt::Debug for Responder<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      ResponderInner::Http11 { responder, .. } => {
        f.debug_tuple("Responder").field(responder).finish()
      }
      #[cfg(feature = "h2")]
      ResponderInner::H2 { responder, .. } => f.debug_tuple("Responder").field(responder).finish(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      ResponderInner::H3 { responder, .. } => f.debug_tuple("Responder").field(responder).finish(),
    }
  }
}

enum BodyWriterInner<N: Net> {
  Http11(fulmar_h1::BodyWriter<N>),
  #[cfg(feature = "h2")]
  H2(fulmar_h2::BodyWriter),
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3(fulmar_h3::BodyWriter),
}

/// Streaming response body writer returned by [`Responder::start`].
///
/// Dropped without calling [`finish`](Self::finish), the response is cut so no peer can mistake a
/// truncated body for a complete one.
pub struct BodyWriter<N: Net> {
  inner: BodyWriterInner<N>,
}

impl<N: Net> BodyWriter<N> {
  /// Waits until the client has given up this response, or its connection has ended.
  ///
  /// Once ready, subsequent calls are ready immediately. Safe to cancel.
  /// Over HTTP/1.1, a client that closes its sending side counts as gone, as for
  /// [`Responder::peer_closed`].
  pub async fn closed(&mut self) {
    match &mut self.inner {
      BodyWriterInner::Http11(writer) => writer.closed().await,
      #[cfg(feature = "h2")]
      BodyWriterInner::H2(writer) => writer.closed().await,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      BodyWriterInner::H3(writer) => writer.closed().await,
    }
  }

  fn from_h1(inner: fulmar_h1::BodyWriter<N>) -> Self {
    Self {
      inner: BodyWriterInner::Http11(inner),
    }
  }

  #[cfg(feature = "h2")]
  fn from_h2(inner: fulmar_h2::BodyWriter) -> Self {
    Self {
      inner: BodyWriterInner::H2(inner),
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn from_h3(inner: fulmar_h3::BodyWriter) -> Self {
    Self {
      inner: BodyWriterInner::H3(inner),
    }
  }

  /// Queues `data` once buffered output is below `send_high_water`.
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
      #[cfg(feature = "h2")]
      BodyWriterInner::H2(writer) => writer.send(data).await,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      BodyWriterInner::H3(writer) => writer.send(data).await,
    }
  }

  /// Ends the response body cleanly, optionally followed by `trailers`.
  ///
  /// # Errors
  ///
  /// Returns an [`Error`] if fewer bytes than an exact `BodyLength` were sent, if the write times
  /// out, or if the transport fails.
  pub async fn finish(self, trailers: Option<&Fields>) -> Result<(), Error> {
    match self.inner {
      BodyWriterInner::Http11(writer) => writer.finish(trailers).await,
      #[cfg(feature = "h2")]
      BodyWriterInner::H2(writer) => writer.finish(trailers).await,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      BodyWriterInner::H3(writer) => writer.finish(trailers).await,
    }
  }
}

impl<N: Net> fmt::Debug for BodyWriter<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      BodyWriterInner::Http11(writer) => f.debug_tuple("BodyWriter").field(writer).finish(),
      #[cfg(feature = "h2")]
      BodyWriterInner::H2(writer) => f.debug_tuple("BodyWriter").field(writer).finish(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      BodyWriterInner::H3(writer) => f.debug_tuple("BodyWriter").field(writer).finish(),
    }
  }
}

enum UpgradeErrorInner<N: Net> {
  Http11 {
    error: fulmar_h1::UpgradeError<N>,
    protocol: Option<Box<str>>,
  },
  #[cfg(feature = "h2")]
  H2 {
    error: fulmar_h2::UpgradeError,
    info: Arc<ConnectInfo>,
  },
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3 {
    error: fulmar_h3::UpgradeError,
    info: Arc<ConnectInfo>,
  },
}

/// Failure returned by [`Responder::upgrade`] or `Responder::into_websocket`.
///
/// [`error`](Self::error) explains why the switch failed.
/// [`into_responder`](Self::into_responder) returns the [`Responder`] when the exchange can still
/// be answered normally, or `None` if the connection failed after the switch committed.
pub struct UpgradeError<N: Net> {
  inner: UpgradeErrorInner<N>,
  alt_svc: AltSvc,
}

impl<N: Net> UpgradeError<N> {
  fn from_h1(
    error: fulmar_h1::UpgradeError<N>,
    protocol: Option<Box<str>>,
    alt_svc: AltSvc,
  ) -> Self {
    Self {
      inner: UpgradeErrorInner::Http11 { error, protocol },
      alt_svc,
    }
  }

  #[cfg(feature = "h2")]
  fn from_h2(error: fulmar_h2::UpgradeError, info: Arc<ConnectInfo>, alt_svc: AltSvc) -> Self {
    Self {
      inner: UpgradeErrorInner::H2 { error, info },
      alt_svc,
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn from_h3(error: fulmar_h3::UpgradeError, info: Arc<ConnectInfo>) -> Self {
    Self {
      inner: UpgradeErrorInner::H3 { error, info },
      alt_svc: AltSvc::none(),
    }
  }

  /// Why the upgrade failed.
  pub fn error(&self) -> &Error {
    match &self.inner {
      UpgradeErrorInner::Http11 { error, .. } => error.error(),
      #[cfg(feature = "h2")]
      UpgradeErrorInner::H2 { error, .. } => error.error(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradeErrorInner::H3 { error, .. } => error.error(),
    }
  }

  /// Returns the [`Responder`] if the request can still be answered normally.
  ///
  /// Returns `None` when the connection has already failed after the switch.
  pub fn into_responder(self) -> Option<Responder<N>> {
    match self.inner {
      UpgradeErrorInner::Http11 { error, protocol } => error
        .into_responder()
        .map(|responder| Responder::from_h1(responder, protocol, self.alt_svc)),
      #[cfg(feature = "h2")]
      UpgradeErrorInner::H2 { error, info } => error
        .into_responder()
        .map(|responder| Responder::from_h2(responder, info, self.alt_svc)),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradeErrorInner::H3 { error, info } => error
        .into_responder()
        .map(|responder| Responder::from_h3(responder, info)),
    }
  }

  /// Consumes this error and returns the underlying [`Error`].
  pub fn into_error(self) -> Error {
    match self.inner {
      UpgradeErrorInner::Http11 { error, .. } => error.into_error(),
      #[cfg(feature = "h2")]
      UpgradeErrorInner::H2 { error, .. } => Error::from(error),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradeErrorInner::H3 { error, .. } => Error::from(error),
    }
  }

  /// Suggested refusal response for a rejected WebSocket offer.
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub fn suggested_response(&self) -> Response {
    match &self.inner {
      UpgradeErrorInner::Http11 { error, .. } => error.suggested_response(),
      #[cfg(feature = "h2")]
      UpgradeErrorInner::H2 { error, .. } => error.suggested_response(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradeErrorInner::H3 { error, .. } => error.suggested_response(),
    }
  }
}

impl<N: Net> fmt::Debug for UpgradeError<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      UpgradeErrorInner::Http11 { error, .. } => {
        f.debug_tuple("UpgradeError").field(error).finish()
      }
      #[cfg(feature = "h2")]
      UpgradeErrorInner::H2 { error, .. } => f.debug_tuple("UpgradeError").field(error).finish(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradeErrorInner::H3 { error, .. } => f.debug_tuple("UpgradeError").field(error).finish(),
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
  #[cfg(feature = "h2")]
  H2(fulmar_h2::Tunnel),
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  H3(fulmar_h3::Tunnel),
}

/// The byte stream behind a protocol upgrade, in every HTTP version.
///
/// Implements [`fulmar_net::Duplex`] (`AsyncRead + AsyncWrite + Unpin + Send + 'static`). Any
/// early bytes that arrived behind the upgrade head are preserved and read first.
///
/// Reading does not send what waits. Flush what you want answered.
pub struct Upgraded<N: Net> {
  inner: UpgradedInner<N>,
  info: Arc<ConnectInfo>,
}

impl<N: Net> Upgraded<N> {
  fn from_h1(inner: fulmar_h1::Upgraded<N>) -> Self {
    let info = info_with_version(inner.info(), Version::Http11);
    Self {
      inner: UpgradedInner::Http11(inner),
      info,
    }
  }

  #[cfg(feature = "websocket")]
  fn from_h1_stream(stream: NetStream<N::TcpStream>) -> Self {
    let info = info_with_version(stream.info(), Version::Http11);
    Self {
      inner: UpgradedInner::Stream(stream),
      info,
    }
  }

  #[cfg(feature = "h2")]
  fn from_h2(tunnel: fulmar_h2::Tunnel, info: Arc<ConnectInfo>) -> Self {
    let info = info_with_version(&info, Version::H2);
    Self {
      inner: UpgradedInner::H2(tunnel),
      info,
    }
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn from_h3(tunnel: fulmar_h3::Tunnel, info: Arc<ConnectInfo>) -> Self {
    let info = info_with_version(&info, Version::H3);
    Self {
      inner: UpgradedInner::H3(tunnel),
      info,
    }
  }

  /// Connection metadata for the underlying stream, with [`ConnectInfo::version`] naming the HTTP
  /// version the upgrade came over.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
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
      #[cfg(feature = "h2")]
      UpgradedInner::H2(tunnel) => Pin::new(tunnel).poll_read(cx, buf),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradedInner::H3(tunnel) => Pin::new(tunnel).poll_read(cx, buf),
    }
  }
}

impl<N: Net> AsyncWrite for Upgraded<N> {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_write(cx, buf),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_write(cx, buf),
      #[cfg(feature = "h2")]
      UpgradedInner::H2(tunnel) => Pin::new(tunnel).poll_write(cx, buf),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradedInner::H3(tunnel) => Pin::new(tunnel).poll_write(cx, buf),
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
      #[cfg(feature = "h2")]
      UpgradedInner::H2(tunnel) => Pin::new(tunnel).poll_write_vectored(cx, bufs),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradedInner::H3(tunnel) => Pin::new(tunnel).poll_write_vectored(cx, bufs),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_flush(cx),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_flush(cx),
      #[cfg(feature = "h2")]
      UpgradedInner::H2(tunnel) => Pin::new(tunnel).poll_flush(cx),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradedInner::H3(tunnel) => Pin::new(tunnel).poll_flush(cx),
    }
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match &mut self.get_mut().inner {
      UpgradedInner::Http11(upgraded) => Pin::new(upgraded).poll_close(cx),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => Pin::new(stream).poll_close(cx),
      #[cfg(feature = "h2")]
      UpgradedInner::H2(tunnel) => Pin::new(tunnel).poll_close(cx),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradedInner::H3(tunnel) => Pin::new(tunnel).poll_close(cx),
    }
  }
}

impl<N: Net> fmt::Debug for Upgraded<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.inner {
      UpgradedInner::Http11(upgraded) => f.debug_tuple("Upgraded").field(upgraded).finish(),
      #[cfg(feature = "websocket")]
      UpgradedInner::Stream(stream) => f.debug_tuple("Upgraded").field(stream).finish(),
      #[cfg(feature = "h2")]
      UpgradedInner::H2(tunnel) => f.debug_tuple("Upgraded").field(tunnel).finish(),
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      UpgradedInner::H3(tunnel) => f.debug_tuple("Upgraded").field(tunnel).finish(),
    }
  }
}
