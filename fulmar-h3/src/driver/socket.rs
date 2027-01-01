//! UDP socket setup, sharded server socket binding, and thread-local I/O scratch buffers.

use std::{
  cell::RefCell,
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
  task::Waker,
};

/// Maximum number of server shards supported by [`bind_shards`] and
/// [`ServerEndpoint::new`](crate::ServerEndpoint::new).
pub(crate) const MAX_SERVER_SHARDS: usize = 256;

/// Binds `n` UDP sockets on `address` for [`ServerEndpoint::new`](crate::ServerEndpoint::new).
///
/// Binding more than one socket is supported on Linux only, where the kernel spreads incoming
/// clients across the group via `SO_REUSEPORT`. Before creating the `SO_REUSEPORT` group, a
/// single probe socket binds `address` without `SO_REUSEPORT` to obtain an unused address (or
/// fail with [`io::ErrorKind::AddrInUse`] if another socket or group already holds it) and is
/// immediately released. Because the probe socket is released before the `SO_REUSEPORT` group is
/// bound, two processes running under the same user that call `bind_shards` on the same address in
/// the same microsecond can still race into one group.
///
/// # Running the drivers
///
/// Each returned socket yields one [`Driver`](crate::Driver) from
/// [`ServerEndpoint::new`](crate::ServerEndpoint::new). Two common layouts:
///
/// - **Multi-threaded runtime:** spawn every driver on the shared runtime and run one accept loop
///   handling connections directly.
/// - **Thread-per-core:** pin each driver on its own OS thread with a current-thread runtime, and
///   have one accept loop send each [`ServerConnection`](crate::ServerConnection) to the worker
///   indexed by [`ServerConnection::shard`](crate::ServerConnection::shard).
///
/// Every driver must be polled: the kernel routes new clients to every socket in the group even
/// when a driver sits idle. If a shard stops early while others continue, the kernel redistributes
/// packets across the surviving sockets and most datagrams for live connections take the
/// cross-shard forwarding detour, reducing throughput. When restarting a server process on the
/// same address, wait until the old process has closed its sockets so clients are not split
/// across two processes that do not share connection state.
///
/// # Errors
///
/// - [`io::ErrorKind::InvalidInput`] if `n` is `0` or greater than `256`.
/// - [`io::ErrorKind::Unsupported`] if `n > 1` on a platform other than Linux.
/// - [`io::ErrorKind::AddrInUse`] if `address` is already bound by another socket or group.
/// - Any other operating-system error returned while creating or binding a socket.
pub fn bind_shards(address: SocketAddr, n: usize) -> io::Result<Vec<UdpSocket>> {
  if n == 0 || n > MAX_SERVER_SHARDS {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "shard count must be between 1 and 256",
    ));
  }
  if n == 1 {
    return Ok(vec![UdpSocket::bind(address)?]);
  }

  #[cfg(not(target_os = "linux"))]
  {
    Err(io::Error::new(
      io::ErrorKind::Unsupported,
      "binding multiple server shards requires Linux SO_REUSEPORT",
    ))
  }

  #[cfg(target_os = "linux")]
  {
    // Bind once without SO_REUSEPORT so an address already held by another socket or group fails
    // with AddrInUse, and port 0 never collides with an existing SO_REUSEPORT group.
    let probe = UdpSocket::bind(address)?;
    let bound = probe.local_addr()?;
    drop(probe);

    let domain = match bound {
      SocketAddr::V4(_) => socket2::Domain::IPV4,
      SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let sock_addr = socket2::SockAddr::from(bound);
    let mut sockets = Vec::with_capacity(n);
    for _ in 0..n {
      let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
      sock.set_reuse_port(true)?;
      sock.bind(&sock_addr)?;
      sockets.push(UdpSocket::from(sock));
    }
    Ok(sockets)
  }
}

/// Receive buffer size for every UDP socket, sized to hold a full UDP payload or GRO batch
/// without kernel truncation.
pub(crate) const RECV_BUF_LEN: usize = 65_535;

/// Maximum receive messages requested in one client poll call.
pub(crate) const CLIENT_RECV_BATCH: usize = 8;

/// Maximum receive messages requested in one server poll call.
pub(crate) const SERVER_RECV_BATCH: usize = 32;

/// Upper bound on receive batch size across roles.
pub(crate) const MAX_RECV_BATCH: usize = SERVER_RECV_BATCH;

/// Binds a client UDP socket according to OS rules for destination-addressed sends.
///
/// On Linux and Android the socket is connected to `to` so the kernel filters incoming datagrams
/// and delivers ICMP unreachable errors directly to this connection. On other platforms
/// `quinn-udp` specifies the destination on every send, which fails with `EISCONN` on a connected
/// socket; instead, a probe socket determines the routed local IP and the real socket is bound to
/// that address without calling `connect`.
pub(crate) fn bind_client_socket(
  to: SocketAddr,
  local_address: Option<IpAddr>,
) -> io::Result<UdpSocket> {
  if let Some(ip) = local_address
    && ip.is_ipv4() != to.is_ipv4()
  {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "local bind address family does not match peer address",
    ));
  }

  #[cfg(any(target_os = "linux", target_os = "android"))]
  {
    let bind_ip = local_address.unwrap_or_else(|| unspecified_for(to));
    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
    sock.connect(to)?;
    Ok(sock)
  }

  #[cfg(not(any(target_os = "linux", target_os = "android")))]
  {
    let bind_addr = match local_address {
      Some(ip) if !ip.is_unspecified() => SocketAddr::new(ip, 0),
      _ => {
        let probe = UdpSocket::bind(SocketAddr::new(unspecified_for(to), 0))?;
        probe.connect(to)?;
        let mut routed = probe.local_addr()?;
        routed.set_port(0);
        routed
      }
    };
    UdpSocket::bind(bind_addr)
  }
}

const fn unspecified_for(peer: SocketAddr) -> IpAddr {
  match peer {
    SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
  }
}

/// Reusable receive, transmit, and waker scratch buffers owned by a worker thread, never by an
/// idle connection.
pub(crate) struct IoScratch {
  pub(crate) recv_bufs: Vec<Vec<u8>>,
  pub(crate) recv_meta: Vec<quinn_udp::RecvMeta>,
  pub(crate) send_buf: Vec<u8>,
  pub(crate) wake: Vec<Waker>,
}

impl IoScratch {
  fn new() -> Self {
    Self {
      recv_bufs: Vec::new(),
      recv_meta: Vec::new(),
      send_buf: Vec::new(),
      wake: Vec::new(),
    }
  }

  fn prepare(&mut self, batch: usize, buf_len: usize) {
    while self.recv_bufs.len() < batch {
      self.recv_bufs.push(vec![0u8; buf_len]);
    }
    for buf in self.recv_bufs.iter_mut().take(batch) {
      if buf.len() != buf_len {
        buf.resize(buf_len, 0);
      }
    }
    if self.recv_meta.len() != batch {
      self.recv_meta.resize(batch, quinn_udp::RecvMeta::default());
    }
    self.send_buf.clear();
    self.wake.clear();
  }
}

enum ThreadSlot {
  Empty,
  Idle(IoScratch),
  Busy,
}

thread_local! {
  static THREAD_SCRATCH: RefCell<ThreadSlot> = const { RefCell::new(ThreadSlot::Empty) };
}

/// Leases the current thread's [`IoScratch`] for the duration of one owner poll.
///
/// If the thread's scratch is already leased (a nested poll on the same thread), an independent
/// scratch buffer is allocated for the inner poll and dropped when the lease ends.
pub(crate) struct ScratchLease {
  scratch: Option<IoScratch>,
  return_to_tls: bool,
}

impl ScratchLease {
  pub(crate) fn acquire(batch: usize, buf_len: usize) -> Self {
    let leased = THREAD_SCRATCH
      .try_with(|cell| {
        let Ok(mut slot) = cell.try_borrow_mut() else {
          return None;
        };
        match core::mem::replace(&mut *slot, ThreadSlot::Busy) {
          ThreadSlot::Empty => Some((IoScratch::new(), true)),
          ThreadSlot::Idle(scratch) => Some((scratch, true)),
          ThreadSlot::Busy => {
            // Keep Busy in the slot for the outer poll; inner poll uses its own buffers.
            None
          }
        }
      })
      .ok()
      .flatten();

    let (mut scratch, return_to_tls) = leased.unwrap_or_else(|| (IoScratch::new(), false));
    scratch.prepare(batch, buf_len);
    Self {
      scratch: Some(scratch),
      return_to_tls,
    }
  }

  pub(crate) fn get_mut(&mut self) -> Option<&mut IoScratch> {
    self.scratch.as_mut()
  }
}

impl Drop for ScratchLease {
  fn drop(&mut self) {
    let Some(mut scratch) = self.scratch.take() else {
      return;
    };
    // Wake any wakers queued during a round that unwound before step 5 flushed them.
    for waker in scratch.wake.drain(..) {
      waker.wake();
    }
    if !self.return_to_tls {
      return;
    }
    let _ = THREAD_SCRATCH.try_with(|cell| {
      if let Ok(mut slot) = cell.try_borrow_mut()
        && matches!(*slot, ThreadSlot::Busy)
      {
        *slot = ThreadSlot::Idle(scratch);
      }
    });
  }
}
