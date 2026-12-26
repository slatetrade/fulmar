//! Single-connection HTTP/1.1 client wrapper (`ClientConnection`), options, and upgrades.

use crate::driver::conn::H1Connection;
use agnostic_net::Net;
use fulmar_net::{Exclusive, LazyTimer, NetStream, Parking};
use fulmar_proto::{
  Bytes, ConnectInfo, Error, ErrorKind, Limits, Request, Response, ResponseHead, RetryClass,
  SendError, Timeouts,
};
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  fmt,
  future::poll_fn,
  io::{self, IoSlice},
  pin::Pin,
  sync::{Arc, Mutex, PoisonError},
  task::{Context, Poll, Waker},
  time::Duration,
};

/// Limits, timeouts, and forward-proxy mode for an HTTP/1.1 client connection.
///
/// The default is the client's: [`Limits::client`], [`Timeouts::client`], and direct origin-form
/// requests. `Debug` never prints proxy authorization credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientOptions {
  limits: Limits,
  timeouts: Timeouts,
  forward_proxy: bool,
  proxy_authorization: Option<Bytes>,
}

impl ClientOptions {
  /// Creates client options with [`Limits::client`] and [`Timeouts::client`].
  pub const fn new() -> Self {
    Self {
      limits: Limits::client(),
      timeouts: Timeouts::client(),
      forward_proxy: false,
      proxy_authorization: None,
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

  /// Marks this connection as ending at an HTTP forward proxy: every request goes out in
  /// absolute-form (RFC 9112 §3.2.2) with `authorization` as `proxy-authorization` when the
  /// request does not already supply one.
  #[must_use]
  pub fn with_forward_proxy(mut self, authorization: Option<Bytes>) -> Self {
    self.forward_proxy = true;
    self.proxy_authorization = authorization;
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

  pub(crate) const fn is_forward_proxy(&self) -> bool {
    self.forward_proxy
  }

  pub(crate) fn proxy_authorization(&self) -> Option<Bytes> {
    self.proxy_authorization.clone()
  }
}

impl fmt::Debug for ClientOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientOptions")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("forward_proxy", &self.forward_proxy)
      .field(
        "has_proxy_authorization",
        &self.proxy_authorization.is_some(),
      )
      .finish()
  }
}

impl Default for ClientOptions {
  fn default() -> Self {
    Self::new()
  }
}

/// The byte stream behind a switch of protocols (`101 Switching Protocols`).
///
/// Bytes that arrived early behind the `101` head remain buffered and are read
/// first. Implements [`fulmar_net::Duplex`] (`AsyncRead + AsyncWrite + Unpin + Send + 'static`).
pub struct Upgraded<N: Net> {
  stream: NetStream<N::TcpStream>,
  info: Arc<ConnectInfo>,
}

impl<N: Net> Upgraded<N> {
  pub(crate) fn new(stream: NetStream<N::TcpStream>, info: Arc<ConnectInfo>) -> Self {
    Self { stream, info }
  }

  /// Connection metadata for the underlying stream.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }

  /// Unwraps the underlying [`NetStream`], preserving any unread early bytes.
  pub fn into_stream(self) -> NetStream<N::TcpStream> {
    self.stream
  }
}

impl<N: Net> AsyncRead for Upgraded<N> {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
  }
}

impl<N: Net> AsyncWrite for Upgraded<N> {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().stream).poll_flush(cx)
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().stream).poll_close(cx)
  }
}

impl<N: Net> fmt::Debug for Upgraded<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Upgraded")
      .field("info", &self.info)
      .field("stream", &self.stream)
      .finish()
  }
}

/// Outcome of [`ClientConnection::upgrade`].
///
/// Exhaustive. [`Refused`](Self::Refused) means the server stayed with HTTP and
/// answered with an ordinary response whose connection closes behind its body.
pub enum Switch<N: Net> {
  /// The server accepted the protocol switch with `101 Switching Protocols`.
  Switched(ResponseHead, Upgraded<N>),
  /// The server declined the upgrade and returned a regular HTTP response.
  Refused(Response),
}

impl<N: Net> fmt::Debug for Switch<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Switched(head, upgraded) => f
        .debug_tuple("Switched")
        .field(head)
        .field(upgraded)
        .finish(),
      Self::Refused(response) => f.debug_tuple("Refused").field(response).finish(),
    }
  }
}

/// Single-slot parking cell shared between [`ClientConnection`] and the active body.
struct SingleSlot<N: Net> {
  conn: Option<H1Connection<N, SingleHome<N>>>,
  spent: bool,
  reused: bool,
  waiter: Option<Waker>,
}

/// [`Parking`] handle returning an [`H1Connection`] to its owning [`ClientConnection`].
struct SingleHome<N: Net> {
  slot: Arc<Mutex<SingleSlot<N>>>,
  parked: bool,
  reused: bool,
}

impl<N: Net> Parking<H1Connection<N, Self>> for SingleHome<N> {
  fn park(mut self, connection: H1Connection<N, Self>, _hint: Option<Duration>) {
    self.parked = true;
    let waker = {
      let mut guard = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
      guard.conn = Some(connection);
      guard.reused = true;
      guard.waiter.take()
    };
    if let Some(waker) = waker {
      waker.wake();
    }
  }

  fn is_reused(&self) -> bool {
    self.reused
  }
}

impl<N: Net> Drop for SingleHome<N> {
  fn drop(&mut self) {
    if !self.parked {
      let waker = {
        let mut guard = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        guard.spent = true;
        guard.waiter.take()
      };
      if let Some(waker) = waker {
        waker.wake();
      }
    }
  }
}

/// One HTTP/1.1 client connection you dialled yourself.
///
/// Acts as a one-place pool without automatic retries or a background janitor.
pub struct ClientConnection<N: Net> {
  slot: Arc<Mutex<SingleSlot<N>>>,
  default_total: Option<Duration>,
}

impl<N: Net> ClientConnection<N> {
  /// Wraps a dialled [`NetStream`] using `options`.
  pub fn new(stream: NetStream<N::TcpStream>, options: &ClientOptions) -> Self {
    let conn = H1Connection::new(stream, options);
    let slot = Arc::new(Mutex::new(SingleSlot {
      conn: Some(conn),
      spent: false,
      reused: false,
      waiter: None,
    }));
    Self {
      slot,
      default_total: options.timeouts().total(),
    }
  }

  /// Sends one HTTP/1.1 request and resolves with the final response head.
  ///
  /// Waits without a clock until the previous response's body has ended or been
  /// dropped; a caller that still holds the last response body on the same task
  /// waits for itself. Returns [`ErrorKind::Closed`] with
  /// [`RetryClass::Unprocessed`] (and hands the request back) once the
  /// connection is spent or spoiled.
  pub async fn send_request(&mut self, request: Request) -> Result<Response, SendError> {
    let Some((mut conn, home)) = self.acquire().await else {
      return Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    };

    let spoiled = {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      conn.poll_spoiled(&mut cx).is_ready()
    };
    if spoiled {
      drop(conn);
      drop(home);
      return Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    }

    let total = request
      .options()
      .total_timeout()
      .or(self.default_total)
      .and_then(|dur| LazyTimer::<N::Runtime>::now().checked_add(dur));

    conn.send_request(home, request, total).await
  }

  /// Sends a request offering a protocol upgrade (`Request::with_upgrade`).
  ///
  /// Consumes the connection whether the server accepts (`101`) or refuses.
  pub async fn upgrade(self, request: Request) -> Result<Switch<N>, SendError> {
    let mut this = self;
    let Some((mut conn, _home)) = this.acquire().await else {
      return Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    };

    let spoiled = {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      conn.poll_spoiled(&mut cx).is_ready()
    };
    if spoiled {
      drop(conn);
      return Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    }

    let total = request
      .options()
      .total_timeout()
      .or(this.default_total)
      .and_then(|dur| LazyTimer::<N::Runtime>::now().checked_add(dur));

    conn.upgrade(request, total).await
  }

  /// Waits until the single connection slot holds the connection or is spent.
  async fn acquire(&mut self) -> Option<(H1Connection<N, SingleHome<N>>, SingleHome<N>)> {
    let slot = Arc::clone(&self.slot);
    poll_fn(move |cx| {
      let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
      if let Some(conn) = guard.conn.take() {
        guard.waiter = None;
        let home = SingleHome {
          slot: Arc::clone(&slot),
          parked: false,
          reused: guard.reused,
        };
        return Poll::Ready(Some((conn, home)));
      }
      if guard.spent {
        guard.waiter = None;
        return Poll::Ready(None);
      }
      guard.waiter = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }
}

impl<N: Net> fmt::Debug for ClientConnection<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (idle, spent) = {
      let guard = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
      (guard.conn.is_some(), guard.spent)
    };
    f.debug_struct("ClientConnection")
      .field("idle", &idle)
      .field("spent", &spent)
      .field("default_total", &self.default_total)
      .finish()
  }
}
