//! Runtime-abstracted UDP I/O for the HTTP/3 driver.

#[cfg(any(target_os = "linux", target_os = "android"))]
use core::{future::Future, pin::Pin};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::{Arc, Mutex};
use std::{
  io::{self, IoSliceMut},
  net::SocketAddr,
  task::{Context, Poll},
};

/// Requested kernel UDP send and receive socket buffer size in octets (1 MiB).
const SOCKET_BUFFER_BYTES: usize = 1024 * 1024;

/// Maximum consecutive spurious `Ready::ERROR` clears attempted inside one `poll_recv` call.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SPURIOUS_ERROR_RETRIES: usize = 4;

/// A runtime that can drive HTTP/3. Sealed, so that what it asks of a runtime can change.
pub trait Udp: sealed::Udp {}

pub(crate) mod sealed {
  use agnostic_lite::RuntimeLite;
  use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    task::{Context, Poll},
  };

  /// Private runtime capability bundle behind [`super::Udp`].
  pub trait Udp: Send + Sync + 'static {
    /// Async runtime providing the clock and timers.
    type Runtime: RuntimeLite;
    /// Non-blocking UDP socket implementation.
    type Socket: UdpIo;
  }

  /// Private non-blocking UDP socket interface wrapping `quinn-udp` without exposing it.
  pub trait UdpIo: Send + Sync + Unpin + 'static {
    /// Wraps a bound standard UDP socket, setting it non-blocking and configuring UDP offloads.
    fn from_std(socket: std::net::UdpSocket) -> io::Result<Self>
    where
      Self: Sized;

    /// Returns the local address this socket is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Waits until the socket is readable, then makes one receive call for up to `bufs.len()`
    /// messages.
    fn poll_recv(
      &self,
      cx: &mut Context<'_>,
      bufs: &mut [IoSliceMut<'_>],
      meta: &mut [quinn_udp::RecvMeta],
    ) -> Poll<io::Result<usize>>;

    /// Waits until the socket is writable after a [`try_send`](Self::try_send) `WouldBlock`.
    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Sends one message (or GSO batch). `WouldBlock`: ask [`poll_writable`](Self::poll_writable).
    fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()>;

    /// Maximum datagram segments accepted in one GSO transmit call.
    fn max_send_segments(&self) -> usize;

    /// Maximum coalesced segments a single receive buffer may hold under GRO.
    fn receive_segments(&self) -> usize;

    /// Whether outgoing IP packets may be fragmented by the OS stack.
    fn may_fragment(&self) -> bool;
  }
}

/// Marker type selecting the `tokio` runtime and UDP socket implementation.
#[derive(Debug)]
pub enum TokioUdp {}

impl sealed::Udp for TokioUdp {
  type Runtime = agnostic_lite::tokio::TokioRuntime;
  type Socket = TokioSocket;
}

impl Udp for TokioUdp {}

/// Future waiting for Linux/Android socket error readiness (`EPOLLERR`).
#[cfg(any(target_os = "linux", target_os = "android"))]
type ErrorWaitFuture = Pin<Box<dyn Future<Output = io::Result<::tokio::io::Ready>> + Send>>;

/// State of the per-socket `Interest::ERROR` waiter on connected Linux/Android UDP sockets.
#[cfg(any(target_os = "linux", target_os = "android"))]
enum ErrorWaitState {
  /// Socket is unconnected; ICMP port-unreachable errors are not delivered to it.
  Disabled,
  /// Connected socket with no active waiter registered yet.
  Idle,
  /// Connected socket waiting on `Interest::ERROR` in tokio's I/O driver.
  Waiting(ErrorWaitFuture),
}

/// Non-blocking UDP socket driven by `tokio` and `quinn-udp`.
pub struct TokioSocket {
  #[cfg(any(target_os = "linux", target_os = "android"))]
  io: Arc<::tokio::net::UdpSocket>,
  #[cfg(not(any(target_os = "linux", target_os = "android")))]
  io: ::tokio::net::UdpSocket,
  state: quinn_udp::UdpSocketState,
  #[cfg(any(target_os = "linux", target_os = "android"))]
  error_wait: Mutex<ErrorWaitState>,
}

impl TokioSocket {
  fn socket(&self) -> &::tokio::net::UdpSocket {
    &self.io
  }

  /// Registers and polls an `Interest::ERROR` waiter on connected Linux/Android sockets so
  /// `EPOLLERR`-only ICMP refusals wake the owner without waiting for QUIC PTO retransmission.
  #[cfg(any(target_os = "linux", target_os = "android"))]
  fn poll_pending_error(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    for _ in 0..MAX_SPURIOUS_ERROR_RETRIES {
      let mut waiter = {
        let Ok(mut guard) = self.error_wait.lock() else {
          return Poll::Pending;
        };
        match core::mem::replace(&mut *guard, ErrorWaitState::Idle) {
          ErrorWaitState::Disabled => {
            *guard = ErrorWaitState::Disabled;
            return Poll::Pending;
          }
          ErrorWaitState::Waiting(fut) => fut,
          ErrorWaitState::Idle => {
            let io = Arc::clone(&self.io);
            Box::pin(async move { io.ready(::tokio::io::Interest::ERROR).await })
          }
        }
      };

      match waiter.as_mut().poll(cx) {
        Poll::Pending => {
          if let Ok(mut guard) = self.error_wait.lock()
            && matches!(*guard, ErrorWaitState::Idle)
          {
            *guard = ErrorWaitState::Waiting(waiter);
          }
          return Poll::Pending;
        }
        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
        Poll::Ready(Ok(_)) => {
          // Drain `SO_ERROR` and clear tokio's `Ready::ERROR` bit at the tick observed before
          // `take_error`. Returning `WouldBlock` inside `try_io` clears `Ready::ERROR` while
          // preserving any newer epoll event that arrived concurrently.
          let mut pending_err: Option<io::Error> = None;
          let mut ran = false;
          let _: io::Result<()> = self.io.try_io(::tokio::io::Interest::ERROR, || {
            ran = true;
            match self.io.take_error() {
              Ok(Some(err)) => pending_err = Some(err),
              Ok(None) => {}
              Err(err) => pending_err = Some(err),
            }
            Err(io::Error::from(io::ErrorKind::WouldBlock))
          });
          if !ran {
            match self.io.take_error() {
              Ok(Some(err)) => pending_err = Some(err),
              Ok(None) => {}
              Err(err) => pending_err = Some(err),
            }
          }
          if let Some(err) = pending_err {
            return Poll::Ready(Err(err));
          }
        }
      }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
  }
}

impl sealed::UdpIo for TokioSocket {
  fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
    socket.set_nonblocking(true)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let connected = socket.peer_addr().is_ok();
    let state = quinn_udp::UdpSocketState::new((&socket).into())?;
    let _ = state.set_send_buffer_size((&socket).into(), SOCKET_BUFFER_BYTES);
    let _ = state.set_recv_buffer_size((&socket).into(), SOCKET_BUFFER_BYTES);
    let send_buf = state.send_buffer_size((&socket).into()).ok();
    let recv_buf = state.recv_buffer_size((&socket).into()).ok();
    fulmar_trace::debug!(
      send_buf,
      recv_buf,
      max_gso = state.max_gso_segments(),
      gro = state.gro_segments(),
      may_fragment = state.may_fragment(),
      "configured client UDP socket"
    );
    let io = ::tokio::net::UdpSocket::from_std(socket)?;
    Ok(Self {
      #[cfg(any(target_os = "linux", target_os = "android"))]
      io: Arc::new(io),
      #[cfg(not(any(target_os = "linux", target_os = "android")))]
      io,
      state,
      #[cfg(any(target_os = "linux", target_os = "android"))]
      error_wait: Mutex::new(if connected {
        ErrorWaitState::Idle
      } else {
        ErrorWaitState::Disabled
      }),
    })
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    self.io.local_addr()
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    loop {
      match self.io.poll_recv_ready(cx) {
        Poll::Ready(Ok(())) => {
          match self.io.try_io(::tokio::io::Interest::READABLE, || {
            self.state.recv(self.socket().into(), bufs, meta)
          }) {
            Ok(n) => return Poll::Ready(Ok(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
          }
        }
        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
        Poll::Pending => {
          #[cfg(any(target_os = "linux", target_os = "android"))]
          if let Poll::Ready(Err(err)) = self.poll_pending_error(cx) {
            return Poll::Ready(Err(err));
          }
          return Poll::Pending;
        }
      }
    }
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.io.poll_send_ready(cx)
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    // Never call `UdpSocketState::send`: it silently swallows non-WouldBlock I/O errors.
    self.io.try_io(::tokio::io::Interest::WRITABLE, || {
      self.state.try_send(self.socket().into(), transmit)
    })
  }

  fn max_send_segments(&self) -> usize {
    self.state.max_gso_segments().max(1)
  }

  fn receive_segments(&self) -> usize {
    self.state.gro_segments().max(1)
  }

  fn may_fragment(&self) -> bool {
    self.state.may_fragment()
  }
}
