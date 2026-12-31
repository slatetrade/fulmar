//! Client connection attempt, owner driver future, generic handle, and cloneable connection handle.

use crate::{
  driver::{
    body::{Pump, Received, known_body, make_pump},
    owner::{Command, Hub, Owner, OwnerDone, PollMode, park_waker},
    ports::{Open, OpenBody, OwnerAnswer},
    socket::bind_client_socket,
    tunnel::{Switch, Tunnel, TunnelInner},
    udp::{
      CLIENT_SOCKET_BUFFER_BYTES, Udp,
      sealed::{Udp as SealedUdp, UdpIo},
    },
    udp_tunnel::{UdpTunnel, build_connect_udp_request},
  },
  engine::{self, Client, ClientConfig, Code, Engine, is_datagram_protocol},
};
use core::{
  fmt,
  future::Future,
  mem,
  pin::Pin,
  sync::atomic::Ordering,
  task::{Context, Poll},
};
use fulmar_net::{Change, LazyTimer, SharedConnection};
use fulmar_proto::{
  Body, BodyLength, BodyParts, ConnectInfo, Error, ErrorKind, Fields, HeadBuilder, Phase, Request,
  RequestHead, RequestOptions, Response, ResponseHead, RetryClass, SendError, Version,
  mux::{Flag, Lock, PushError, Reply, Sharing, Threads},
  pool::Shared,
};
use std::{net::SocketAddr, sync::Arc, time::Instant};

/// Reserved fields refused on `CONNECT` requests before queueing.
const RESERVED_FIELDS: [&str; 4] = ["content-length", "transfer-encoding", "expect", "upgrade"];

/// Returns `true` when `authority` is a valid RFC 9114 §4.4 `CONNECT` target (`host:port` with a
/// port in `1..=65535`).
fn is_valid_connect_authority(authority: &str) -> bool {
  if !http_semantics::grammar::is_valid_authority(authority) {
    return false;
  }
  let Some((host, port_str)) = authority.rsplit_once(':') else {
    return false;
  };
  if host.is_empty() || port_str.is_empty() {
    return false;
  }
  if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
    return false;
  }
  port_str.bytes().all(|b| b.is_ascii_digit())
    && port_str.parse::<u16>().is_ok_and(|port| port != 0)
}

/// Validates an extended-`CONNECT` request and rebuilds its head with `CONNECT` and `Version::H3`,
/// returning `(connect_head, original_head, options)` or restoring the original [`Request`] inside
/// [`SendError`].
fn prepare_extended_connect(
  request: Request,
) -> Result<(RequestHead, RequestHead, RequestOptions), SendError> {
  let refuse = |req: Request| {
    SendError::new(
      Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
      Some(Box::new(req)),
    )
  };

  let Some(protocol_owned) = request
    .head()
    .protocol()
    .filter(|p| !p.is_empty())
    .map(str::to_owned)
  else {
    return Err(refuse(request));
  };
  let mut host_seen = false;
  let mut bad_fields = false;
  for field in request.head().fields().iter() {
    let name = field.name();
    if RESERVED_FIELDS
      .iter()
      .any(|known| name.eq_ignore_ascii_case(known))
    {
      bad_fields = true;
      break;
    }
    if name.eq_ignore_ascii_case("host") {
      if host_seen || field.value().is_empty() {
        bad_fields = true;
        break;
      }
      host_seen = true;
    }
  }
  if bad_fields {
    return Err(refuse(request));
  }

  let (orig_head, body, options) = request.into_parts();
  match body.into_parts() {
    BodyParts::Known { data, trailers } if data.is_empty() && trailers.is_none() => {}
    BodyParts::Known { data, trailers } => {
      let restored = Request::from_parts(orig_head, known_body(data, trailers), options);
      return Err(refuse(restored));
    }
    other => {
      let restored =
        Request::from_parts(orig_head, Body::from_source(other.into_source()), options);
      return Err(refuse(restored));
    }
  }

  let mut builder = HeadBuilder::new(Version::H3);
  builder.method(b"CONNECT");
  builder.scheme(orig_head.scheme().as_str().as_bytes());
  builder.authority(orig_head.authority().as_bytes());
  let path = orig_head.path_and_query();
  builder.path(if path.is_empty() {
    b"/"
  } else {
    path.as_bytes()
  });
  builder.protocol(protocol_owned.as_bytes());
  for field in orig_head.fields().iter() {
    builder.field(field.name().as_bytes(), field.value(), field.is_sensitive());
  }
  let Ok(connect_head) = builder.take_request() else {
    let restored = Request::from_parts(orig_head, Body::empty(), options);
    return Err(refuse(restored));
  };
  Ok((connect_head, orig_head, options))
}

/// Validates a plain `CONNECT` authority and fields and builds its [`RequestHead`].
fn prepare_plain_connect(authority: &str, fields: &Fields) -> Result<RequestHead, Error> {
  let refuse = || Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed);
  if !is_valid_connect_authority(authority) {
    return Err(refuse());
  }
  for field in fields.iter() {
    let name = field.name();
    if name.eq_ignore_ascii_case("host")
      || RESERVED_FIELDS
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
    {
      return Err(refuse());
    }
  }

  let mut builder = HeadBuilder::new(Version::H3);
  builder.method(b"CONNECT");
  builder.scheme(b"https");
  builder.authority(authority.as_bytes());
  for field in fields.iter() {
    builder.field(field.name().as_bytes(), field.value(), field.is_sensitive());
  }
  builder.take_request().map_err(|_| refuse())
}

/// A connection attempt. It drives itself: poll it, and drop it to give up.
///
/// With a client certificate the server may refuse the connection after this future has resolved:
/// in TLS 1.3 a client is done first. The refusal is then the driver's result,
/// [`ErrorKind::Tls`].
pub struct Connecting<U: Udp> {
  state: ConnectingState<U>,
  heard: bool,
}

enum ConnectingState<U: Udp> {
  Init {
    to: SocketAddr,
    server_name: String,
    config: Arc<ClientConfig>,
    peer_certificates: bool,
    #[cfg(test)]
    socket: Option<U::Socket>,
    #[cfg(test)]
    wait_for_closed_on_connect: bool,
  },
  #[cfg(test)]
  Failing(Option<Error>),
  Running {
    owner: Box<Owner<Client, U, Threads>>,
    local_addr: SocketAddr,
    peer: SocketAddr,
    peer_certificates: bool,
  },
  Done,
}

impl<U: Udp> fmt::Debug for Connecting<U> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let stage = match &self.state {
      ConnectingState::Init { .. } => "init",
      #[cfg(test)]
      ConnectingState::Failing(_) => "failing",
      ConnectingState::Running { .. } => "running",
      ConnectingState::Done => "done",
    };
    f.debug_struct("Connecting")
      .field("stage", &stage)
      .field("heard", &self.heard)
      .finish_non_exhaustive()
  }
}

impl<U: Udp> Connecting<U> {
  /// Begins a client connection attempt to `to` for `server_name`.
  ///
  /// `config` is made once and shared by all connections of a client. Socket creation and dialing
  /// happen on the first poll, so any failure is returned from the future.
  pub fn new(to: SocketAddr, server_name: &str, config: Arc<ClientConfig>) -> Self {
    Self::for_pool(to, server_name, config, true)
  }

  /// Begins a client connection attempt while selecting whether `ConnectInfo` keeps the server's
  /// certificates.
  pub(crate) fn for_pool(
    to: SocketAddr,
    server_name: &str,
    config: Arc<ClientConfig>,
    peer_certificates: bool,
  ) -> Self {
    Self {
      state: ConnectingState::Init {
        to,
        server_name: server_name.to_owned(),
        config,
        peer_certificates,
        #[cfg(test)]
        socket: None,
        #[cfg(test)]
        wait_for_closed_on_connect: false,
      },
      heard: false,
    }
  }

  /// Whether at least one UDP datagram has arrived on this attempt as of its last poll.
  pub(crate) fn heard(&self) -> bool {
    self.heard
  }

  #[cfg(test)]
  pub(crate) fn with_socket(
    to: SocketAddr,
    server_name: &str,
    config: Arc<ClientConfig>,
    socket: U::Socket,
  ) -> Self {
    Self::with_socket_and_certs(to, server_name, config, socket, true)
  }

  #[cfg(test)]
  pub(crate) fn with_socket_and_certs(
    to: SocketAddr,
    server_name: &str,
    config: Arc<ClientConfig>,
    socket: U::Socket,
    peer_certificates: bool,
  ) -> Self {
    Self {
      state: ConnectingState::Init {
        to,
        server_name: server_name.to_owned(),
        config,
        peer_certificates,
        socket: Some(socket),
        wait_for_closed_on_connect: false,
      },
      heard: false,
    }
  }

  #[cfg(test)]
  pub(crate) fn failing(err: Error) -> Self {
    Self {
      state: ConnectingState::Failing(Some(err)),
      heard: false,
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
      ConnectingState::Failing(_) | ConnectingState::Done => {}
    }
  }

  fn start(&mut self) -> Result<(), Error> {
    let prev = mem::replace(&mut self.state, ConnectingState::Done);
    let ConnectingState::Init {
      to,
      server_name,
      config,
      peer_certificates,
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
          U::Socket::from_std(std_sock, CLIENT_SOCKET_BUFFER_BYTES).map_err(|err| {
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
      peer_certificates,
    };
    Ok(())
  }
}

impl<U: Udp> Future for Connecting<U> {
  type Output = Result<(ClientConnection, ClientDriver<U>), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    #[cfg(test)]
    if let ConnectingState::Failing(err) = &mut this.state {
      let err = err
        .take()
        .unwrap_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
      this.state = ConnectingState::Done;
      return Poll::Ready(Err(err));
    }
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
      peer_certificates,
    } = &mut this.state
    else {
      return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
    };

    let mode = PollMode::Connecting {
      local_addr: *local_addr,
      peer: *peer,
      peer_certificates: *peer_certificates,
    };
    let polled = owner.poll(cx, mode);
    if owner.datagrams_in() > 0 {
      this.heard = true;
    }
    match polled {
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

  pub(crate) fn network_changed(&self) {
    let _ = self.hub.inbox.push(Command::NetworkChanged, None);
  }

  #[cfg(feature = "__interop")]
  pub(crate) fn force_key_update(&self) {
    let _ = self.hub.inbox.push(Command::ForceKeyUpdate, None);
  }

  pub(crate) fn stats(&self) -> engine::Stats {
    self.hub.load_stats()
  }

  #[inline]
  pub(crate) fn is_open(&self) -> bool {
    self.hub.open.get()
  }

  #[inline]
  pub(crate) fn free_streams(&self) -> usize {
    self.hub.free.load(Ordering::Acquire)
  }

  #[inline]
  pub(crate) fn queued(&self) -> usize {
    self.hub.queued.load(Ordering::Acquire)
  }

  pub(crate) fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    let (res, replaced) = self.hub.change.with(|told| {
      if told.state != told.reported {
        told.reported = told.state;
        let _ = told.waker.take();
        (Poll::Ready(told.state), None)
      } else {
        (Poll::Pending, park_waker(&mut told.waker, cx.waker()))
      }
    });
    drop(replaced);
    res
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

  pub(crate) fn open_tunnel(&self, request: Request) -> OpenTunnel<S>
  where
    Received<Client, S>: Send,
  {
    OpenTunnel {
      hub: self.hub.clone(),
      info: Arc::clone(&self.info),
      request: Some(Box::new(request)),
      reply: None,
    }
  }

  pub(crate) fn connect_to(&self, authority: &str, fields: &Fields) -> ConnectTo<S> {
    ConnectTo {
      hub: self.hub.clone(),
      pending: Some(prepare_plain_connect(authority, fields)),
      reply: None,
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
                  (OpenBody::Tunnel { .. }, _) => Body::empty(),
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
              OwnerAnswer::Tunnel(..) => {
                drop(pump);
                Poll::Ready(Err(SendError::new(
                  Error::new(ErrorKind::Internal, RetryClass::Unknown),
                  None,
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

/// Generic internal switch outcome returned by [`OpenTunnel`].
pub(crate) enum SwitchInner<S: Sharing> {
  Switched(ResponseHead, TunnelInner<S>),
  Refused(Response),
}

/// Future returned by [`Handle::open_tunnel`]. Nothing is sent until its first poll.
pub(crate) struct OpenTunnel<S: Sharing> {
  hub: S::Ref<Hub<Client, S>>,
  info: Arc<ConnectInfo>,
  request: Option<Box<Request>>,
  reply: Option<S::Ref<Reply<OwnerAnswer<S>, S>>>,
}

impl<S: Sharing> Unpin for OpenTunnel<S> {}

impl<S: Sharing> Future for OpenTunnel<S>
where
  Received<Client, S>: Send,
{
  type Output = Result<SwitchInner<S>, SendError>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    if let Some(request) = this.request.take() {
      let (head, orig_head, options) = match prepare_extended_connect(*request) {
        Ok(parts) => parts,
        Err(err) => return Poll::Ready(Err(err)),
      };
      let now = (this.hub.clock)();
      let total = options
        .total_timeout()
        .and_then(|limit| now.checked_add(limit));
      if total.is_some_and(|at| now >= at) {
        let restored = Request::from_parts(orig_head, Body::empty(), options);
        return Poll::Ready(Err(SendError::new(
          Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed),
          Some(Box::new(restored)),
        )));
      }

      let max_queued = this.hub.config.limits().max_queued();
      let takes_datagrams = is_datagram_protocol(head.protocol());
      let reply = Reply::<OwnerAnswer<S>, S>::waiting(cx.waker());
      let cmd = Command::Open(Box::new(Open {
        head,
        length: BodyLength::Unknown,
        body: OpenBody::Tunnel {
          extended: true,
          takes_datagrams,
          orig_head: Some(Box::new(orig_head)),
        },
        options,
        total,
        reply: reply.clone(),
      }));
      match this.hub.inbox.push(cmd, Some(max_queued)) {
        Ok(()) => {
          this.reply = Some(reply);
          return Poll::Pending;
        }
        Err(push_err) => {
          let (err, cmd) = match push_err {
            PushError::Full(cmd) => (
              Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed),
              cmd,
            ),
            PushError::Closed(cmd) => (this.hub.load_refusal_or_closed(), cmd),
          };
          let returned = match cmd {
            Command::Open(open) => open.into_request().map(Box::new),
            _ => None,
          };
          return Poll::Ready(Err(SendError::new(err, returned)));
        }
      }
    }

    if let Some(reply) = this.reply.as_ref() {
      match reply.poll_take(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(answer) => {
          this.reply = None;
          match answer {
            OwnerAnswer::Tunnel(head, tunnel) => {
              Poll::Ready(Ok(SwitchInner::Switched(head, *tunnel)))
            }
            OwnerAnswer::Full(head, data, trailers) => {
              let body = known_body(data, trailers.map(|t| *t));
              Poll::Ready(Ok(SwitchInner::Refused(Response::from_parts(
                head,
                body,
                Some(Arc::clone(&this.info)),
              ))))
            }
            OwnerAnswer::Streamed(head, received) => {
              let body = Body::from_source(received);
              Poll::Ready(Ok(SwitchInner::Refused(Response::from_parts(
                head,
                body,
                Some(Arc::clone(&this.info)),
              ))))
            }
            OwnerAnswer::Err(err) => Poll::Ready(Err(err)),
          }
        }
      }
    } else {
      Poll::Ready(Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        None,
      )))
    }
  }
}

impl<S: Sharing> Drop for OpenTunnel<S> {
  fn drop(&mut self) {
    if let Some(reply) = self.reply.take() {
      if let Some(answer) = reply.give_up() {
        drop(answer);
      } else {
        let _ = self.hub.inbox.push(Command::Cancel(reply), None);
      }
    }
  }
}

/// Future returned by [`Handle::connect_to`]. Nothing is sent until its first poll.
pub(crate) struct ConnectTo<S: Sharing> {
  hub: S::Ref<Hub<Client, S>>,
  pending: Option<Result<RequestHead, Error>>,
  reply: Option<S::Ref<Reply<OwnerAnswer<S>, S>>>,
}

impl<S: Sharing> Unpin for ConnectTo<S> {}

impl<S: Sharing> Future for ConnectTo<S> {
  type Output = Result<(ResponseHead, TunnelInner<S>), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    if let Some(pending) = this.pending.take() {
      let head = match pending {
        Ok(head) => head,
        Err(err) => return Poll::Ready(Err(err)),
      };
      let max_queued = this.hub.config.limits().max_queued();
      let reply = Reply::<OwnerAnswer<S>, S>::waiting(cx.waker());
      let cmd = Command::Open(Box::new(Open {
        head,
        length: BodyLength::Unknown,
        body: OpenBody::Tunnel {
          extended: false,
          takes_datagrams: false,
          orig_head: None,
        },
        options: RequestOptions::default(),
        total: None,
        reply: reply.clone(),
      }));
      match this.hub.inbox.push(cmd, Some(max_queued)) {
        Ok(()) => {
          this.reply = Some(reply);
          return Poll::Pending;
        }
        Err(PushError::Full(_)) => {
          return Poll::Ready(Err(Error::new(
            ErrorKind::PoolFull,
            RetryClass::Unprocessed,
          )));
        }
        Err(PushError::Closed(_)) => {
          return Poll::Ready(Err(this.hub.load_refusal_or_closed()));
        }
      }
    }

    if let Some(reply) = this.reply.as_ref() {
      match reply.poll_take(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(answer) => {
          this.reply = None;
          match answer {
            OwnerAnswer::Tunnel(head, tunnel) => Poll::Ready(Ok((head, *tunnel))),
            OwnerAnswer::Err(err) => Poll::Ready(Err(Error::from(err))),
            OwnerAnswer::Full(..) | OwnerAnswer::Streamed(..) => {
              Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)))
            }
          }
        }
      }
    } else {
      Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)))
    }
  }
}

impl<S: Sharing> Drop for ConnectTo<S> {
  fn drop(&mut self) {
    if let Some(reply) = self.reply.take() {
      if let Some(answer) = reply.give_up() {
        drop(answer);
      } else {
        let _ = self.hub.inbox.push(Command::Cancel(reply), None);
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

  /// Opens a protocol tunnel over RFC 9220 Extended `CONNECT`.
  ///
  /// The request names the target protocol with [`Request::with_upgrade`] and goes out as an
  /// extended `CONNECT`. A `host` field replaces the `:authority` pseudo-header, just as in
  /// [`send_request`](Self::send_request).
  ///
  /// Waits in the engine until the server's initial `SETTINGS` arrive without holding up ordinary
  /// requests behind it; if the server does not advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL`, this
  /// fails with [`ErrorKind::InvalidMessage`] without sending anything.
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] carrying the original [`Request`] when validation fails before sending
  /// (missing `protocol()`, non-empty body, a reserved header, an empty `host` line, or two `host`
  /// lines), when the server does not offer extended `CONNECT`, or when the request fails before
  /// leaving the connection.
  pub async fn open_tunnel(&self, request: Request) -> Result<Switch, SendError> {
    match self.inner.open_tunnel(request).await? {
      SwitchInner::Switched(head, inner) => Ok(Switch::Switched(head, Tunnel::from_inner(inner))),
      SwitchInner::Refused(response) => Ok(Switch::Refused(response)),
    }
  }

  /// Opens a plain HTTP/3 `CONNECT` tunnel to `authority` (`host:port`, RFC 9114 §4.4).
  ///
  /// Any `host` or reserved field in `fields` is refused with [`ErrorKind::InvalidMessage`] before
  /// anything is queued. Any final response status outside `2xx` fails with
  /// [`ErrorKind::ProxyRefused`] carrying the response head in [`Error::head`].
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] if `authority` or `fields` is invalid,
  /// [`ErrorKind::ProxyRefused`] with the response head on a non-`2xx` answer, or the underlying
  /// connection or stream error.
  pub async fn connect_to(
    &self,
    authority: &str,
    fields: Fields,
  ) -> Result<(ResponseHead, Tunnel), Error> {
    let (head, inner) = self.inner.connect_to(authority, &fields).await?;
    Ok((head, Tunnel::from_inner(inner)))
  }

  /// Asks the proxy to which this connection leads (`authority`) for UDP forwarding to
  /// `host:port` using the default URI template of RFC 9298 §2.
  ///
  /// For a custom URI template, build the request yourself, open it with
  /// [`open_tunnel`](Self::open_tunnel), and wrap the tunnel in [`UdpTunnel::new`].
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] (`RetryClass::Unprocessed`) without sending anything if
  /// [`Limits::datagram_buffer`](crate::Limits::datagram_buffer) is `0`, `fields` contains
  /// `capsule-protocol`, or `authority`/`host`/`port` are invalid; [`ErrorKind::ProxyRefused`]
  /// with the response head in [`Error::head`] on a non-`2xx` answer; [`ErrorKind::InvalidMessage`]
  /// (`RetryClass::Unknown`) with the response head if the proxy answers `2xx` without supporting
  /// HTTP datagrams; or the underlying error of [`open_tunnel`](Self::open_tunnel).
  pub async fn connect_udp(
    &self,
    authority: &str,
    host: &str,
    port: u16,
    fields: Fields,
  ) -> Result<UdpTunnel, Error> {
    if self.inner.hub.config.limits().datagram_buffer() == 0 {
      return Err(Error::new(
        ErrorKind::InvalidMessage,
        RetryClass::Unprocessed,
      ));
    }
    let req = build_connect_udp_request(authority, host, port, fields)?;
    match self.open_tunnel(req).await.map_err(Error::from)? {
      Switch::Refused(response) => {
        let (head, body, _) = response.into_parts();
        drop(body);
        Err(Error::new(ErrorKind::ProxyRefused, RetryClass::Unknown).with_head(head))
      }
      Switch::Switched(head, tunnel) => {
        if tunnel.max_datagram().is_none() {
          tunnel.reset(Code::REQUEST_CANCELLED);
          return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_head(head));
        }
        Ok(UdpTunnel::new(tunnel))
      }
    }
  }

  /// The operating system says that the network has changed. New requests go to another connection
  /// until something has come over this one again. Those that are open go on.
  ///
  /// It never waits. Say it once too often rather than once too seldom.
  pub fn network_changed(&self) {
    self.inner.network_changed();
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

  /// Initiates at most one QUIC 1-RTT key update on this connection once established and
  /// handshake confirmation (`HANDSHAKE_DONE`) has been received (RFC 9001 §4.1.2, §6.1),
  /// queuing a `PING` frame so the new key phase is sent in an ACK-eliciting packet.
  ///
  /// Requests processed before handshake confirmation are ignored, and subsequent calls on the
  /// same connection are no-ops because `quinn-proto` does not expose key-phase or per-phase ACK
  /// confirmation state. Callers must only invoke this on controlled interop connections that have
  /// not undergone any prior peer-initiated or automatic key update through command dispatch. For
  /// interop testing only.
  #[cfg(feature = "__interop")]
  #[doc(hidden)]
  pub fn force_key_update(&self) {
    self.inner.force_key_update();
  }

  /// Returns connection statistics as last published by the owner before parking.
  pub fn stats(&self) -> engine::Stats {
    self.inner.stats()
  }

  #[cfg(not(fulmar_loom))]
  pub(crate) fn hub(&self) -> &Arc<Hub<Client, Threads>> {
    &self.inner.hub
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

  #[cfg(all(test, feature = "tokio"))]
  pub(crate) fn test_wrote_commands(&self) -> usize {
    self.inner.hub.wrote_commands.load(Ordering::Acquire)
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
      .field("open", &self.inner.is_open())
      .field("free_streams", &self.inner.free_streams())
      .field("queued", &self.inner.queued())
      .field("info", self.inner.info())
      .field("stats", &self.stats())
      .finish_non_exhaustive()
  }
}

impl Shared for ClientConnection {
  fn version(&self) -> Version {
    Version::H3
  }

  fn is_open(&self) -> bool {
    self.inner.is_open()
  }

  fn free_streams(&self) -> usize {
    self.inner.free_streams()
  }

  fn queued(&self) -> usize {
    self.inner.queued()
  }
}

impl SharedConnection for ClientConnection {
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    self.inner.poll_change(cx)
  }
}
