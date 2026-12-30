//! `smol` (`async-io`) UDP socket implementation for the HTTP/3 driver.

use super::{Udp, configure_std_socket, sealed};
use core::sync::atomic::{AtomicBool, Ordering};
use std::{
  io::{self, IoSliceMut},
  net::SocketAddr,
  task::{Context, Poll, ready},
};

/// Marker type selecting the `smol` runtime and UDP socket implementation.
#[derive(Debug)]
pub enum SmolUdp {}

impl sealed::Udp for SmolUdp {
  type Runtime = agnostic_lite::smol::SmolRuntime;
  type Net = agnostic_net::smol::Net;
  type Socket = SmolSocket;
}

impl Udp for SmolUdp {}

/// Non-blocking UDP socket driven by `async-io` (`smol`) and `quinn-udp`.
///
/// [`async_io::Async`] keeps one waker for readability and one for writability. The HTTP/3 socket
/// owner polls this socket from a single task, so one waker per direction is sufficient.
pub struct SmolSocket {
  io: async_io::Async<std::net::UdpSocket>,
  state: quinn_udp::UdpSocketState,
  tried_send: AtomicBool,
}

impl sealed::UdpIo for SmolSocket {
  fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self> {
    let state = configure_std_socket(&socket, buffer_bytes)?;
    let io = async_io::Async::new_nonblocking(socket)?;
    Ok(Self {
      io,
      state,
      tried_send: AtomicBool::new(false),
    })
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    self.io.get_ref().local_addr()
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    loop {
      match self.state.recv(self.io.get_ref().into(), bufs, meta) {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
        done => return Poll::Ready(done),
      }
      ready!(self.io.poll_readable(cx))?;
    }
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match self.io.poll_writable(cx) {
      Poll::Ready(Ok(())) if self.tried_send.swap(false, Ordering::Relaxed) => {
        // Consume a writable tick left over from before the latest `try_send` `WouldBlock`, then
        // arm the reactor for the new wait.
        self.io.poll_writable(cx)
      }
      other => {
        self.tried_send.store(false, Ordering::Relaxed);
        other
      }
    }
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    self.tried_send.store(true, Ordering::Relaxed);
    // Never call `UdpSocketState::send`: it silently swallows non-WouldBlock I/O errors.
    self.state.try_send(self.io.get_ref().into(), transmit)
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
