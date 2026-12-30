//! Runtime-abstracted UDP I/O for the HTTP/3 driver.

use std::{
  io::{self, IoSliceMut},
  net::SocketAddr,
  task::{Context, Poll, ready},
};

/// Requested kernel UDP send and receive socket buffer size for clients (1 MiB).
pub(crate) const CLIENT_SOCKET_BUFFER_BYTES: usize = 1024 * 1024;

/// Requested kernel UDP send and receive socket buffer size for servers (2 MiB).
pub(crate) const SERVER_SOCKET_BUFFER_BYTES: usize = 2 * 1024 * 1024;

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
    /// Network implementation providing the system resolver.
    type Net: agnostic_net::Net<Runtime = Self::Runtime>;
    /// Non-blocking UDP socket implementation.
    type Socket: UdpIo;
  }

  /// Private non-blocking UDP socket interface wrapping `quinn-udp` without exposing it.
  pub trait UdpIo: Send + Sync + Unpin + 'static {
    /// Wraps a bound standard UDP socket, setting it non-blocking, requesting `buffer_bytes` for
    /// kernel send and receive buffers, and configuring UDP offloads.
    fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self>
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
  type Net = agnostic_net::tokio::Net;
  type Socket = TokioSocket;
}

impl Udp for TokioUdp {}

/// Non-blocking UDP socket driven by `tokio` and `quinn-udp`.
pub struct TokioSocket {
  io: ::tokio::net::UdpSocket,
  state: quinn_udp::UdpSocketState,
}

impl sealed::UdpIo for TokioSocket {
  fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self> {
    socket.set_nonblocking(true)?;
    let state = quinn_udp::UdpSocketState::new((&socket).into())?;
    let _ = state.set_send_buffer_size((&socket).into(), buffer_bytes);
    let _ = state.set_recv_buffer_size((&socket).into(), buffer_bytes);
    let send_buf = state.send_buffer_size((&socket).into()).ok();
    let recv_buf = state.recv_buffer_size((&socket).into()).ok();
    fulmar_trace::debug!(
      send_buf,
      recv_buf,
      max_gso = state.max_gso_segments(),
      gro = state.gro_segments(),
      may_fragment = state.may_fragment(),
      "configured UDP socket"
    );
    let io = ::tokio::net::UdpSocket::from_std(socket)?;
    Ok(Self { io, state })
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
      ready!(self.io.poll_recv_ready(cx))?;
      match self.io.try_io(::tokio::io::Interest::READABLE, || {
        self.state.recv((&self.io).into(), bufs, meta)
      }) {
        Ok(n) => return Poll::Ready(Ok(n)),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
        Err(err) => return Poll::Ready(Err(err)),
      }
    }
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.io.poll_send_ready(cx)
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    // Never call `UdpSocketState::send`: it silently swallows non-WouldBlock I/O errors.
    self.io.try_io(::tokio::io::Interest::WRITABLE, || {
      self.state.try_send((&self.io).into(), transmit)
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
