//! Runtime-abstracted UDP I/O for the HTTP/3 driver.

#[cfg(feature = "smol")]
mod smol;
#[cfg(feature = "tokio")]
mod tokio;

#[cfg(feature = "smol")]
pub use smol::SmolUdp;
#[cfg(all(test, feature = "tokio"))]
pub(crate) use tokio::TokioSocket;
#[cfg(feature = "tokio")]
pub use tokio::TokioUdp;

/// Requested kernel UDP send and receive socket buffer size for clients (1 MiB).
pub(crate) const CLIENT_SOCKET_BUFFER_BYTES: usize = 1024 * 1024;

/// Requested kernel UDP send and receive socket buffer size for servers (2 MiB).
pub(crate) const SERVER_SOCKET_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// A runtime that can drive HTTP/3. Sealed, so that what it asks of a runtime can change.
pub trait Udp: sealed::Udp {}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(crate) fn configure_std_socket(
  socket: &std::net::UdpSocket,
  buffer_bytes: usize,
) -> std::io::Result<quinn_udp::UdpSocketState> {
  socket.set_nonblocking(true)?;
  let state = quinn_udp::UdpSocketState::new(socket.into())?;
  let _ = state.set_send_buffer_size(socket.into(), buffer_bytes);
  let _ = state.set_recv_buffer_size(socket.into(), buffer_bytes);
  let send_buf = state.send_buffer_size(socket.into()).ok();
  let recv_buf = state.recv_buffer_size(socket.into()).ok();
  fulmar_trace::debug!(
    send_buf,
    recv_buf,
    max_gso = state.max_gso_segments(),
    gro = state.gro_segments(),
    may_fragment = state.may_fragment(),
    "configured UDP socket"
  );
  Ok(state)
}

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
