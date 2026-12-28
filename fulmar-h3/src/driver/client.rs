//! Client connection attempt, owner driver future, and cloneable connection handle.

use crate::{
  driver::{
    owner::{Command, Hub, Owner, OwnerDone, PollMode},
    socket::bind_client_socket,
    udp::{
      Udp,
      sealed::{Udp as SealedUdp, UdpIo},
    },
  },
  engine::{self, Client, ClientConfig, Engine},
};
use core::{
  fmt,
  future::Future,
  pin::Pin,
  sync::atomic::Ordering,
  task::{Context, Poll},
};
use fulmar_net::LazyTimer;
use fulmar_proto::{ConnectInfo, Error, ErrorKind, RetryClass, mux::Threads};
use std::{net::SocketAddr, sync::Arc};

/// A connection attempt. It drives itself: poll it, and drop it to give up.
///
/// With a client certificate the server may refuse the connection after this future has resolved:
/// in TLS 1.3 a client is done first. The refusal is then the driver's result,
/// [`ErrorKind::Tls`].
pub struct Connecting<U: Udp> {
  state: ConnectingState<U>,
}

enum ConnectingState<U: Udp> {
  Init {
    to: SocketAddr,
    server_name: String,
    config: Arc<ClientConfig>,
    #[cfg(test)]
    socket: Option<U::Socket>,
    #[cfg(test)]
    wait_for_closed_on_connect: bool,
  },
  Running {
    owner: Box<Owner<Client, U, Threads>>,
    local_addr: SocketAddr,
    peer: SocketAddr,
  },
  Done,
}

impl<U: Udp> fmt::Debug for Connecting<U> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let stage = match &self.state {
      ConnectingState::Init { .. } => "init",
      ConnectingState::Running { .. } => "running",
      ConnectingState::Done => "done",
    };
    f.debug_struct("Connecting")
      .field("stage", &stage)
      .finish_non_exhaustive()
  }
}

impl<U: Udp> Connecting<U> {
  /// Begins a client connection attempt to `to` for `server_name`.
  ///
  /// `config` is made once and shared by all connections of a client. Socket creation and dialing
  /// happen on the first poll, so any failure is returned from the future.
  pub fn new(to: SocketAddr, server_name: &str, config: Arc<ClientConfig>) -> Self {
    Self {
      state: ConnectingState::Init {
        to,
        server_name: server_name.to_owned(),
        config,
        #[cfg(test)]
        socket: None,
        #[cfg(test)]
        wait_for_closed_on_connect: false,
      },
    }
  }

  #[cfg(test)]
  pub(crate) fn with_socket(
    to: SocketAddr,
    server_name: &str,
    config: Arc<ClientConfig>,
    socket: U::Socket,
  ) -> Self {
    Self {
      state: ConnectingState::Init {
        to,
        server_name: server_name.to_owned(),
        config,
        socket: Some(socket),
        wait_for_closed_on_connect: false,
      },
    }
  }

  #[cfg(test)]
  pub(crate) fn test_wait_for_closed_on_connect(&mut self) {
    match &mut self.state {
      ConnectingState::Init {
        wait_for_closed_on_connect,
        ..
      } => *wait_for_closed_on_connect = true,
      ConnectingState::Running { owner, .. } => owner.test_wait_for_closed_on_connect(),
      ConnectingState::Done => {}
    }
  }

  fn start(&mut self) -> Result<(), Error> {
    let prev = core::mem::replace(&mut self.state, ConnectingState::Done);
    let ConnectingState::Init {
      to,
      server_name,
      config,
      #[cfg(test)]
      socket,
      #[cfg(test)]
      wait_for_closed_on_connect,
    } = prev
    else {
      return Ok(());
    };

    let io = {
      #[cfg(test)]
      let injected = socket;
      #[cfg(not(test))]
      let injected: Option<U::Socket> = None;

      match injected {
        Some(io) => io,
        None => {
          let std_sock = bind_client_socket(to, config.local_address()).map_err(|err| {
            Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(err)
          })?;
          U::Socket::from_std(std_sock).map_err(|err| {
            Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(err)
          })?
        }
      }
    };

    let local_addr = io
      .local_addr()
      .map_err(|err| Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(err))?;

    let now = LazyTimer::<<U as SealedUdp>::Runtime>::now();
    let mut engine = Engine::<Client>::new(config, io.may_fragment(), now)?;
    let conn = engine.connect(now, to, &server_name)?;
    #[cfg(test)]
    let mut owner = Box::new(Owner::new_client(engine, conn, io));
    #[cfg(not(test))]
    let owner = Box::new(Owner::new_client(engine, conn, io));
    #[cfg(test)]
    if wait_for_closed_on_connect {
      owner.test_wait_for_closed_on_connect();
    }
    self.state = ConnectingState::Running {
      owner,
      local_addr,
      peer: to,
    };
    Ok(())
  }
}

impl<U: Udp> Future for Connecting<U> {
  type Output = Result<(ClientConnection, ClientDriver<U>), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    if matches!(this.state, ConnectingState::Init { .. })
      && let Err(err) = this.start()
    {
      this.state = ConnectingState::Done;
      return Poll::Ready(Err(err));
    }

    let ConnectingState::Running {
      owner,
      local_addr,
      peer,
    } = &mut this.state
    else {
      return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
    };

    let mode = PollMode::Connecting {
      local_addr: *local_addr,
      peer: *peer,
    };
    match owner.poll(cx, mode) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(OwnerDone::Connected(info)) => {
        let ConnectingState::Running { owner, .. } =
          core::mem::replace(&mut this.state, ConnectingState::Done)
        else {
          return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)));
        };
        let hub = Arc::clone(owner.hub());
        hub.handles.store(1, Ordering::Release);
        let handle = ClientConnection { hub, info };
        let driver = ClientDriver { owner: *owner };
        Poll::Ready(Ok((handle, driver)))
      }
      Poll::Ready(OwnerDone::Closed(res)) => {
        this.state = ConnectingState::Done;
        let err = match res {
          Ok(()) => Error::new(ErrorKind::Closed, RetryClass::Unknown),
          Err(err) => err,
        };
        Poll::Ready(Err(err))
      }
    }
  }
}

impl<U: Udp> Drop for Connecting<U> {
  fn drop(&mut self) {
    if let ConnectingState::Running { owner, .. } = &mut self.state {
      owner.abort_on_drop(false);
    }
  }
}

/// The owner of one client HTTP/3 connection. Somebody must spawn it. It ends when its connection
/// has.
pub struct ClientDriver<U: Udp> {
  owner: Owner<Client, U, Threads>,
}

impl<U: Udp> fmt::Debug for ClientDriver<U> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientDriver")
      .field("owner", &self.owner)
      .finish()
  }
}

#[cfg(test)]
impl<U: Udp> ClientDriver<U> {
  pub(crate) fn test_disable_write_backoff(&mut self) {
    self.owner.test_disable_write_backoff();
  }

  pub(crate) fn test_prepare_last_fetch_panic(&mut self) {
    self.owner.test_prepare_last_fetch_panic();
  }
}

impl<U: Udp> Future for ClientDriver<U> {
  type Output = Result<(), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    match this.owner.poll(cx, PollMode::Running) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(OwnerDone::Closed(res)) => Poll::Ready(res),
      Poll::Ready(OwnerDone::Connected(_)) => Poll::Pending,
    }
  }
}

impl<U: Udp> Drop for ClientDriver<U> {
  fn drop(&mut self) {
    self.owner.abort_on_drop(true);
  }
}

/// A handle to a client HTTP/3 connection. When the last handle is dropped and no exchange is
/// open, the connection closes gracefully.
pub struct ClientConnection {
  hub: Arc<Hub<Client, Threads>>,
  info: Arc<ConnectInfo>,
}

impl ClientConnection {
  /// Returns connection metadata: peer address, local address, HTTP/3 version, and TLS details
  /// including peer certificates.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }

  /// Requests graceful connection shutdown.
  pub fn shutdown(&self) {
    let _ = self.hub.inbox.push(Command::Shutdown, None);
  }

  /// Returns connection statistics as last published by the owner before parking.
  pub fn stats(&self) -> engine::Stats {
    self.hub.load_stats()
  }

  #[cfg(test)]
  pub(crate) fn with_engine(
    &self,
    f: impl FnOnce(&mut Engine<Client>, engine::ConnId, std::time::Instant) + Send + 'static,
  ) -> bool {
    self
      .hub
      .inbox
      .push(Command::With(Box::new(f)), None)
      .is_ok()
  }

  #[cfg(test)]
  pub(crate) fn set_observer(
    &self,
    f: impl FnMut(&mut Engine<Client>, &engine::Event, std::time::Instant) + Send + 'static,
  ) -> bool {
    self
      .hub
      .inbox
      .push(Command::SetObserver(Box::new(f)), None)
      .is_ok()
  }
}

impl Clone for ClientConnection {
  fn clone(&self) -> Self {
    self.hub.handles.fetch_add(1, Ordering::Relaxed);
    Self {
      hub: Arc::clone(&self.hub),
      info: Arc::clone(&self.info),
    }
  }
}

impl Drop for ClientConnection {
  fn drop(&mut self) {
    if self.hub.handles.fetch_sub(1, Ordering::AcqRel) == 1 {
      let _ = self.hub.inbox.push(Command::HandlesGone, None);
    }
  }
}

impl fmt::Debug for ClientConnection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientConnection")
      .field("info", &self.info)
      .field("stats", &self.stats())
      .finish_non_exhaustive()
  }
}
