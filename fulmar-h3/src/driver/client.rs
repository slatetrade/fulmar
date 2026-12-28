//! Client connection attempt, owner driver future, generic handle, and cloneable connection handle.

use crate::{
  driver::{
    body::{Pump, Received, known_body, make_pump},
    owner::{Command, Hub, Owner, OwnerDone, PollMode},
    ports::{Open, OpenBody, OwnerAnswer},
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
  mem,
  pin::Pin,
  sync::atomic::Ordering,
  task::{Context, Poll},
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Body, BodyParts, ConnectInfo, Error, ErrorKind, Request, Response, RetryClass, SendError,
  mux::{PushError, Reply, Sharing, Threads},
};
use std::{net::SocketAddr, sync::Arc, time::Instant};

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
    let prev = mem::replace(&mut self.state, ConnectingState::Done);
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
    let mut engine = Engine::<Client>::new(Arc::clone(&config), io.may_fragment(), now)?;
    let conn = engine.connect(now, to, &server_name)?;
    #[cfg(test)]
    let mut owner = Box::new(Owner::new_client(engine, conn, io, config));
    #[cfg(not(test))]
    let owner = Box::new(Owner::new_client(engine, conn, io, config));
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
          mem::replace(&mut this.state, ConnectingState::Done)
        else {
          return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)));
        };
        let hub = owner.hub().clone();
        hub.handles.store(1, Ordering::Release);
        let handle = ClientConnection {
          inner: Handle { hub, info },
        };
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

/// Private handle parameterized over [`Sharing`] so lock-counting tests and future single-thread
/// drivers share the exact same request queuing and cancellation logic.
pub(crate) struct Handle<S: Sharing> {
  pub(crate) hub: S::Ref<Hub<Client, S>>,
  pub(crate) info: Arc<ConnectInfo>,
}

impl<S: Sharing> Handle<S> {
  #[cfg(test)]
  pub(crate) fn from_owner_hub(hub: S::Ref<Hub<Client, S>>, info: Arc<ConnectInfo>) -> Self {
    hub.handles.store(1, Ordering::Release);
    Self { hub, info }
  }

  pub(crate) fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }

  pub(crate) fn shutdown(&self) {
    let _ = self.hub.inbox.push(Command::Shutdown, None);
  }

  pub(crate) fn stats(&self) -> engine::Stats {
    self.hub.load_stats()
  }

  pub(crate) fn send_request(&self, request: Request) -> SendRequest<S>
  where
    Received<Client, S>: Send,
  {
    let total = request
      .options()
      .total_timeout()
      .and_then(|d| (self.hub.clock)().checked_add(d));
    self.send_request_until(request, total)
  }

  pub(crate) fn send_request_until(
    &self,
    request: Request,
    total: Option<Instant>,
  ) -> SendRequest<S>
  where
    Received<Client, S>: Send,
  {
    SendRequest {
      hub: self.hub.clone(),
      info: Arc::clone(&self.info),
      state: SendState::Init {
        request: Box::new(request),
        total,
      },
    }
  }
}

impl<S: Sharing> Clone for Handle<S> {
  fn clone(&self) -> Self {
    self.hub.handles.fetch_add(1, Ordering::Relaxed);
    Self {
      hub: self.hub.clone(),
      info: Arc::clone(&self.info),
    }
  }
}

impl<S: Sharing> Drop for Handle<S> {
  fn drop(&mut self) {
    if self.hub.handles.fetch_sub(1, Ordering::AcqRel) == 1 {
      let _ = self.hub.inbox.push(Command::HandlesGone, None);
    }
  }
}

enum SendState<S: Sharing> {
  Init {
    request: Box<Request>,
    total: Option<Instant>,
  },
  Waiting {
    reply: S::Ref<Reply<OwnerAnswer<S>, S>>,
    pump: Option<Pump>,
  },
  Done,
}

/// Future returned by [`Handle::send_request`] and [`Handle::send_request_until`].
pub(crate) struct SendRequest<S: Sharing> {
  hub: S::Ref<Hub<Client, S>>,
  info: Arc<ConnectInfo>,
  state: SendState<S>,
}

impl<S: Sharing> Unpin for SendRequest<S> {}

impl<S: Sharing> Future for SendRequest<S>
where
  Received<Client, S>: Send,
{
  type Output = Result<Response, SendError>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    match &mut this.state {
      SendState::Init { .. } => {
        let SendState::Init { request, total } = mem::replace(&mut this.state, SendState::Done)
        else {
          return Poll::Ready(Err(SendError::new(
            Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
            None,
          )));
        };
        let request = *request;

        if request.head().protocol().is_some() {
          return Poll::Ready(Err(SendError::new(
            Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
            Some(Box::new(request)),
          )));
        }

        let (head, body, options) = request.into_parts();
        let length = body.length();
        let send_high_water = this.hub.config.limits().common().send_high_water();
        let max_queued = this.hub.config.limits().max_queued();

        let (open_body, pending_pump) = match body.into_parts() {
          BodyParts::Known { data, trailers } => (OpenBody::Known { data, trailers }, None),
          BodyParts::Channel(rx) => (OpenBody::Channel(rx), None),
          other => {
            let source = other.into_source();
            let (sender, ch_body) = Body::channel(send_high_water);
            let BodyParts::Channel(rx) = ch_body.into_parts() else {
              let restored = Request::from_parts(head, Body::from_source(source), options);
              return Poll::Ready(Err(SendError::new(
                Error::new(ErrorKind::Internal, RetryClass::Unprocessed),
                Some(Box::new(restored)),
              )));
            };
            (OpenBody::Pumped(rx), Some((sender, source)))
          }
        };

        let reply = Reply::<OwnerAnswer<S>, S>::waiting(cx.waker());
        let open = Box::new(Open {
          head,
          length,
          body: open_body,
          options,
          total,
          reply: reply.clone(),
        });

        match this.hub.inbox.push(Command::Open(open), Some(max_queued)) {
          Ok(()) => {
            let mut pump = pending_pump.map(|(sender, source)| make_pump(source, sender));
            if let Some(p) = pump.as_mut()
              && p.as_mut().poll(cx).is_ready()
            {
              pump = None;
            }
            this.state = SendState::Waiting { reply, pump };
            Poll::Pending
          }
          Err(push_err) => {
            let (err, cmd) = match push_err {
              PushError::Full(cmd) => (
                Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed),
                cmd,
              ),
              PushError::Closed(cmd) => (this.hub.load_refusal_or_closed(), cmd),
            };
            let restored = match cmd {
              Command::Open(open) => {
                let Open {
                  head,
                  body,
                  options,
                  ..
                } = *open;
                let req_body = match (body, pending_pump) {
                  (OpenBody::Known { data, trailers }, _) => known_body(data, trailers),
                  (OpenBody::Channel(rx), _) => {
                    Body::from_source(BodyParts::Channel(rx).into_source())
                  }
                  (OpenBody::Pumped(_), Some((_sender, source))) => Body::from_source(source),
                  (OpenBody::Pumped(rx), None) => {
                    Body::from_source(BodyParts::Channel(rx).into_source())
                  }
                };
                Some(Box::new(Request::from_parts(head, req_body, options)))
              }
              _ => None,
            };
            Poll::Ready(Err(SendError::new(err, restored)))
          }
        }
      }
      SendState::Waiting { reply, pump } => {
        if let Some(p) = pump.as_mut()
          && p.as_mut().poll(cx).is_ready()
        {
          *pump = None;
        }
        match reply.poll_take(cx) {
          Poll::Pending => Poll::Pending,
          Poll::Ready(answer) => {
            let pump = pump.take();
            this.state = SendState::Done;
            match answer {
              OwnerAnswer::Full(head, data, trailers) => {
                // If an upload pump is still unfinished when a full response arrives, dropping
                // it ends the channel sender so the owner cancels any remaining upload.
                drop(pump);
                let body = known_body(data, trailers.map(|t| *t));
                Poll::Ready(Ok(Response::from_parts(
                  head,
                  body,
                  Some(Arc::clone(&this.info)),
                )))
              }
              OwnerAnswer::Streamed(head, mut received) => {
                received.attach_pump(pump);
                let body = Body::from_source(received);
                Poll::Ready(Ok(Response::from_parts(
                  head,
                  body,
                  Some(Arc::clone(&this.info)),
                )))
              }
              OwnerAnswer::Err(err) => {
                drop(pump);
                Poll::Ready(Err(err))
              }
            }
          }
        }
      }
      SendState::Done => Poll::Ready(Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unknown),
        None,
      ))),
    }
  }
}

impl<S: Sharing> Drop for SendRequest<S> {
  fn drop(&mut self) {
    if let SendState::Waiting { reply, pump } = mem::replace(&mut self.state, SendState::Done) {
      drop(pump);
      match reply.give_up() {
        Some(answer) => {
          // Dropping `OwnerAnswer::Streamed` runs `Received::drop`, pushing `Released(key, Cut)`.
          drop(answer);
        }
        None => {
          let _ = self.hub.inbox.push(Command::Cancel(reply), None);
        }
      }
    }
  }
}

/// A handle to a client HTTP/3 connection. When the last handle is dropped and no exchange is
/// open, the connection closes gracefully.
#[derive(Clone)]
pub struct ClientConnection {
  inner: Handle<Threads>,
}

impl ClientConnection {
  /// Sends `request` over this connection and resolves with the final response head.
  ///
  /// **The first poll queues the request:** do not wait for anything else before polling this
  /// future. A body from [`Body::channel`] moves by itself; a [`BodySource`](fulmar_proto::BodySource)
  /// moves only while this future or the body of the answer is polled.
  ///
  /// # Notes
  ///
  /// - Keeping this future unpolled while waiting for room in the request body's sender will wait
  ///   forever.
  /// - [`Request::with_early_data`] has no effect yet.
  /// - A request whose future is dropped before it resolves may still have been sent.
  /// - A request that is waiting when [`shutdown`](Self::shutdown) is called may still go out, or
  ///   may fail with [`ErrorKind::ShutDown`].
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] carrying the failure and, when nothing of the request was used, the
  /// original [`Request`].
  pub async fn send_request(&self, request: Request) -> Result<Response, SendError> {
    self.inner.send_request(request).await
  }

  /// Sends `request` with an explicit total exchange deadline `total` (covering queueing,
  /// response head, and response body).
  ///
  /// `None` disables the total deadline. The request's own `total_timeout` option is ignored.
  ///
  /// **The first poll queues the request:** do not wait for anything else before polling this
  /// future. A body from [`Body::channel`] moves by itself; a [`BodySource`](fulmar_proto::BodySource)
  /// moves only while this future or the body of the answer is polled.
  ///
  /// # Notes
  ///
  /// - Keeping this future unpolled while waiting for room in the request body's sender will wait
  ///   forever.
  /// - [`Request::with_early_data`] has no effect yet.
  /// - A request whose future is dropped before it resolves may still have been sent.
  /// - A request that is waiting when [`shutdown`](Self::shutdown) is called may still go out, or
  ///   may fail with [`ErrorKind::ShutDown`].
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] carrying the failure and, when nothing of the request was used, the
  /// original [`Request`].
  pub async fn send_request_until(
    &self,
    request: Request,
    total: Option<Instant>,
  ) -> Result<Response, SendError> {
    self.inner.send_request_until(request, total).await
  }

  /// Returns connection metadata: peer address, local address, HTTP/3 version, and TLS details
  /// including peer certificates.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    self.inner.info()
  }

  /// Requests graceful connection shutdown.
  pub fn shutdown(&self) {
    self.inner.shutdown();
  }

  /// Returns connection statistics as last published by the owner before parking.
  pub fn stats(&self) -> engine::Stats {
    self.inner.stats()
  }

  #[cfg(test)]
  pub(crate) fn with_engine(
    &self,
    f: impl FnOnce(&mut Engine<Client>, engine::ConnId, Instant) + Send + 'static,
  ) -> bool {
    self
      .inner
      .hub
      .inbox
      .push(Command::With(Box::new(f)), None)
      .is_ok()
  }

  #[cfg(test)]
  pub(crate) fn test_room_commands(&self) -> usize {
    self.inner.hub.room_commands.load(Ordering::Acquire)
  }

  #[cfg(test)]
  pub(crate) fn set_observer(
    &self,
    f: impl FnMut(&mut Engine<Client>, &engine::Event, Instant) + Send + 'static,
  ) -> bool {
    self
      .inner
      .hub
      .inbox
      .push(Command::SetObserver(Box::new(f)), None)
      .is_ok()
  }
}

impl fmt::Debug for ClientConnection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientConnection")
      .field("info", self.inner.info())
      .field("stats", &self.stats())
      .finish_non_exhaustive()
  }
}
