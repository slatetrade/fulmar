//! `tokio` UDP socket implementation for the HTTP/3 driver.

use super::{Udp, configure_std_socket, sealed};
use std::{
  io::{self, IoSliceMut},
  net::SocketAddr,
  task::{Context, Poll, ready},
};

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
    let state = configure_std_socket(&socket, buffer_bytes)?;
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
