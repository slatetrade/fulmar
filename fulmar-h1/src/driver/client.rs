//! Single-connection HTTP/1.1 client wrapper (`ClientConnection`) and upgrades.

use crate::{driver::conn::H1Connection, options::ClientOptions};
use agnostic_net::Net;
use fulmar_net::{Exclusive, LazyTimer, NetStream, Parking};
use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, Phase, Request, Response, ResponseHead, RetryClass, SendError,
};
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  fmt,
  future::poll_fn,
  io::{self, IoSlice},
  pin::Pin,
  sync::{Arc, Mutex, PoisonError},
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

/// The byte stream behind a switch of protocols (`101 Switching Protocols`).
///
/// Bytes that arrived early behind the `101` head remain buffered and are read
/// first. Implements [`fulmar_net::Duplex`] (`AsyncRead + AsyncWrite + Unpin + Send + 'static`).
///
/// Reading does not send what waits. Flush what you want answered.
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
  /// Waits until the previous response's body has ended or been dropped,
  /// bounded by any `total` timeout on the request or connection; without a
  /// `total` timeout, a caller that still holds the last response body on the
  /// same task waits for itself. Returns [`ErrorKind::Closed`] with
  /// [`RetryClass::Unprocessed`] (and hands the request back) once the
  /// connection is spent or spoiled.
  pub async fn send_request(&mut self, request: Request) -> Result<Response, SendError> {
    let total = request
      .options()
      .total_timeout()
      .or(self.default_total)
      .and_then(|dur| LazyTimer::<N::Runtime>::now().checked_add(dur));

    let (mut conn, home) = match self.acquire(total).await {
      Ok(pair) => pair,
      Err(kind) => {
        return Err(SendError::new(
          Error::new(kind, RetryClass::Unprocessed),
          Some(Box::new(request)),
        ));
      }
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

    conn.send_request(home, request, total).await
  }

  /// Sends a request offering a protocol upgrade (`Request::with_upgrade`).
  ///
  /// Consumes the connection whether the server accepts (`101`) or refuses.
  pub async fn upgrade(self, request: Request) -> Result<Switch<N>, SendError> {
    let mut this = self;
    let total = request
      .options()
      .total_timeout()
      .or(this.default_total)
      .and_then(|dur| LazyTimer::<N::Runtime>::now().checked_add(dur));

    let (mut conn, _home) = match this.acquire(total).await {
      Ok(pair) => pair,
      Err(kind) => {
        return Err(SendError::new(
          Error::new(kind, RetryClass::Unprocessed),
          Some(Box::new(request)),
        ));
      }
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

    conn.upgrade(request, total).await
  }

  /// Waits until the single connection slot holds the connection, is spent, or
  /// `total` expires.
  async fn acquire(
    &mut self,
    total: Option<Instant>,
  ) -> Result<(H1Connection<N, SingleHome<N>>, SingleHome<N>), ErrorKind> {
    let slot = Arc::clone(&self.slot);
    let mut timer = LazyTimer::<N::Runtime>::new();
    poll_fn(move |cx| {
      if let Some(deadline) = total
        && LazyTimer::<N::Runtime>::now() >= deadline
      {
        return Poll::Ready(Err(ErrorKind::Timeout(Phase::Total)));
      }
      {
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(conn) = guard.conn.take() {
          guard.waiter = None;
          let home = SingleHome {
            slot: Arc::clone(&slot),
            parked: false,
            reused: guard.reused,
          };
          return Poll::Ready(Ok((conn, home)));
        }
        if guard.spent {
          guard.waiter = None;
          return Poll::Ready(Err(ErrorKind::Closed));
        }
        guard.waiter = Some(cx.waker().clone());
      }
      if let Some(deadline) = total {
        let now = LazyTimer::<N::Runtime>::now();
        if timer.poll(cx, now, Some(deadline)).is_ready() {
          let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
          guard.waiter = None;
          return Poll::Ready(Err(ErrorKind::Timeout(Phase::Total)));
        }
      }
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

#[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
mod tests {
  use super::*;
  use fulmar_proto::{Body, Bytes, StatusCode};
  use futures_util::{AsyncRead, AsyncWrite};
  use std::{
    future::Future,
    pin::pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::Wake,
  };

  type TokioNet = agnostic_net::tokio::Net;

  struct ProbeWaker {
    slot: Arc<Mutex<SingleSlot<TokioNet>>>,
    lock_was_free: Arc<AtomicBool>,
    dropped: Arc<AtomicUsize>,
  }

  impl Wake for ProbeWaker {
    fn wake(self: Arc<Self>) {}
    fn wake_by_ref(self: &Arc<Self>) {}
  }

  impl Drop for ProbeWaker {
    fn drop(&mut self) {
      if self.slot.try_lock().is_ok() {
        self.lock_was_free.store(true, Ordering::SeqCst);
      }
      self.dropped.fetch_add(1, Ordering::SeqCst);
    }
  }

  struct HoldBodyDuplex {
    response: Vec<u8>,
    pos: usize,
    fail_writes: bool,
  }

  impl AsyncRead for HoldBodyDuplex {
    fn poll_read(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let rem = &self.response[self.pos..];
      if rem.is_empty() {
        return Poll::Pending;
      }
      let n = rem.len().min(buf.len());
      buf[..n].copy_from_slice(&rem[..n]);
      self.pos += n;
      Poll::Ready(Ok(n))
    }
  }

  impl AsyncWrite for HoldBodyDuplex {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      if self.fail_writes {
        return Poll::Ready(Err(io::Error::other("injected client write error")));
      }
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      if self.fail_writes {
        return Poll::Ready(Err(io::Error::other("injected client flush error")));
      }
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  #[tokio::test(start_paused = true)]
  async fn acquire_never_drops_waker_under_slot_lock() {
    let duplex = HoldBodyDuplex {
      response: b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec(),
      pos: 0,
      fail_writes: false,
    };
    let mut conn = ClientConnection::<TokioNet>::new(
      NetStream::boxed(duplex, ConnectInfo::new(None)),
      &ClientOptions::new(),
    );

    // Keep the first response body alive so the connection stays checked out.
    let req1 = Request::get("http://example.com/1").unwrap();
    let _resp1 = conn.send_request(req1).await.unwrap();

    let slot = Arc::clone(&conn.slot);
    let mut req2 = Request::get("http://example.com/2").unwrap();
    req2
      .options_mut()
      .set_total_timeout(Some(Duration::from_secs(5)));

    let free1 = Arc::new(AtomicBool::new(false));
    let drop1 = Arc::new(AtomicUsize::new(0));
    let w1 = Waker::from(Arc::new(ProbeWaker {
      slot: Arc::clone(&slot),
      lock_was_free: Arc::clone(&free1),
      dropped: Arc::clone(&drop1),
    }));

    let free2 = Arc::new(AtomicBool::new(false));
    let drop2 = Arc::new(AtomicUsize::new(0));
    let w2 = Waker::from(Arc::new(ProbeWaker {
      slot: Arc::clone(&slot),
      lock_was_free: Arc::clone(&free2),
      dropped: Arc::clone(&drop2),
    }));

    let mut fut = pin!(conn.send_request(req2));
    {
      let mut cx1 = Context::from_waker(&w1);
      assert!(fut.as_mut().poll(&mut cx1).is_pending());
    }
    drop(w1);

    // Polling with a different waker replaces `guard.waiter`, dropping `w1`.
    {
      let mut cx2 = Context::from_waker(&w2);
      assert!(fut.as_mut().poll(&mut cx2).is_pending());
    }
    assert_eq!(drop1.load(Ordering::SeqCst), 1);
    assert!(
      free1.load(Ordering::SeqCst),
      "replaced acquire waker must not drop under SingleSlot lock"
    );
    drop(w2);

    // Expiring the total timeout clears `guard.waiter`, dropping `w2`.
    tokio::time::advance(Duration::from_secs(6)).await;
    let noop = Waker::noop();
    let mut cx3 = Context::from_waker(noop);
    match fut.as_mut().poll(&mut cx3) {
      Poll::Ready(Err(err)) => assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total)),
      other => panic!("expected Total timeout, got {other:?}"),
    }
    assert_eq!(drop2.load(Ordering::SeqCst), 1);
    assert!(
      free2.load(Ordering::SeqCst),
      "timed-out acquire waker must not drop under SingleSlot lock"
    );
  }

  #[tokio::test]
  async fn client_drops_request_body_owner_after_send_and_on_write_error() {
    struct DropCounter {
      data: Vec<u8>,
      dropped: Arc<AtomicUsize>,
    }

    impl AsRef<[u8]> for DropCounter {
      fn as_ref(&self) -> &[u8] {
        &self.data
      }
    }

    impl Drop for DropCounter {
      fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
      }
    }

    // 1. Both coalesced (400 B) and un-coalesced (20 KiB) request bodies drop by response head.
    for size in [400usize, 20 * 1024] {
      let duplex = HoldBodyDuplex {
        response: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
        pos: 0,
        fail_writes: false,
      };
      let mut conn = ClientConnection::<TokioNet>::new(
        NetStream::boxed(duplex, ConnectInfo::new(None)),
        &ClientOptions::new(),
      );
      let dropped = Arc::new(AtomicUsize::new(0));
      let bytes = Bytes::try_from_owner(DropCounter {
        data: vec![b'c'; size],
        dropped: Arc::clone(&dropped),
      })
      .ok()
      .expect("from_owner");
      let req = Request::post("http://example.com/up")
        .unwrap()
        .with_body(Body::full(bytes));
      let resp = conn.send_request(req).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "client must drop retired request Bytes promptly (size={size})"
      );
    }

    // 2. Write failure clears queued Bytes and drops the owner promptly once SendError drops.
    {
      let duplex = HoldBodyDuplex {
        response: Vec::new(),
        pos: 0,
        fail_writes: true,
      };
      let mut conn = ClientConnection::<TokioNet>::new(
        NetStream::boxed(duplex, ConnectInfo::new(None)),
        &ClientOptions::new(),
      );
      let dropped = Arc::new(AtomicUsize::new(0));
      let bytes = Bytes::try_from_owner(DropCounter {
        data: vec![b'e'; 20 * 1024],
        dropped: Arc::clone(&dropped),
      })
      .ok()
      .expect("from_owner");
      let req = Request::post("http://example.com/fail")
        .unwrap()
        .with_body(Body::full(bytes));
      let err = conn.send_request(req).await.unwrap_err();
      assert_eq!(err.error().kind(), ErrorKind::Io);
      drop(err);
      assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "client must drop queued request Bytes after write failure"
      );
    }
  }
}
