//! Public HTTP/3 server handles ([`ServerEndpoint`], [`EndpointHandle`], [`Driver`],
//! [`ServerConnection`], [`Exchange`], [`Responder`], [`BodyWriter`]) and [`ServerError`].

use crate::{
  ServerOptions,
  driver::{
    body::pump_source_to_sender,
    datagrams::TunnelDatagrams,
    owner::{Command, Hub, HubStatsOps, Owner, PollMode},
    served::{Next, RespondBody, RespondCmd, ServerHubExtra, ServerState, Shards, UpgradeCmd},
    socket::MAX_SERVER_SHARDS,
    tunnel::{OutboundCell, Tunnel, TunnelInner},
    udp::{
      SERVER_SOCKET_BUFFER_BYTES, Udp,
      sealed::{Udp as SealedUdp, UdpIo},
    },
  },
  engine::{self, Code, ConnId, Engine, Entry, Place, Server, ServerConfig, ShardId, StreamKey},
};
use core::{
  fmt,
  future::{Future, poll_fn},
  mem,
  pin::Pin,
  sync::atomic::{AtomicUsize, Ordering},
  task::{Context, Poll, Waker, ready},
  time::Duration,
};
use fulmar_net::LazyTimer;
#[cfg(feature = "websocket")]
use fulmar_proto::RequestHead;
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodySender, Bytes, ConnectInfo, Error, ErrorKind, Fields,
  OptionsError, Request, Response, ResponseHead, RetryClass, StatusCode, Wait,
  mux::{InboundCell, Inbox, PushError, Reply, Sharing, Threads},
};
use std::{error::Error as StdError, io, net::SocketAddr, sync::Arc};

type SharedRef<T> = <Threads as Sharing>::Ref<T>;

#[inline]
fn closed_err() -> Error {
  Error::new(ErrorKind::Closed, RetryClass::Unknown)
}

#[inline]
fn invalid_err() -> Error {
  Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown)
}

/// Why a [`ServerEndpoint`] could not be created.
#[non_exhaustive]
#[derive(Debug)]
pub enum ServerError {
  /// Invalid server configuration or socket count.
  Options(OptionsError),
  /// Failed to query or configure the supplied UDP socket.
  Io(io::Error),
}

impl fmt::Display for ServerError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Options(err) => fmt::Display::fmt(err, f),
      Self::Io(err) => fmt::Display::fmt(err, f),
    }
  }
}

impl StdError for ServerError {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    match self {
      Self::Options(err) => Some(err),
      Self::Io(err) => Some(err),
    }
  }
}

impl From<OptionsError> for ServerError {
  fn from(err: OptionsError) -> Self {
    Self::Options(err)
  }
}

impl From<io::Error> for ServerError {
  fn from(err: io::Error) -> Self {
    Self::Io(err)
  }
}

/// Pushes one command from an application handle into the server owner's inbox.
#[inline]
pub(crate) fn tell<S: Sharing>(
  hub: &Hub<Server, S>,
  cmd: Command<Server, S>,
) -> Result<(), PushError<Command<Server, S>>> {
  hub.inbox.push(cmd, None)
}

/// Taker half of a driver-to-application queue (`accept` and `next_request`).
pub(crate) struct Queue<T: 'static, S: Sharing> {
  inbox: S::Ref<Inbox<Next<T>, S>>,
  taken: Vec<Next<T>>,
  over: bool,
}

impl<T: 'static, S: Sharing> Queue<T, S> {
  pub(crate) fn new(inbox: S::Ref<Inbox<Next<T>, S>>) -> Self {
    Self {
      inbox,
      taken: Vec::new(),
      over: false,
    }
  }

  pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<T>, Error>> {
    loop {
      if let Some(item) = self.taken.pop() {
        return match item {
          Next::One(value) => Poll::Ready(Ok(Some(value))),
          Next::End(Some(err)) => {
            self.over = true;
            Poll::Ready(Err(err))
          }
          Next::End(None) => {
            self.over = true;
            Poll::Ready(Ok(None))
          }
        };
      }
      if self.over {
        return Poll::Ready(Ok(None));
      }
      self.inbox.take(&mut self.taken);
      self.taken.reverse();
      if self.taken.is_empty() {
        ready!(self.inbox.poll_park(cx));
      }
    }
  }

  /// Inspects every item already waiting in arrival order, dropping any `Next::One` for which
  /// `keep` returns `false` while preserving remaining items and any `Next::End` sentinel.
  pub(crate) fn retain_ready(&mut self, mut keep: impl FnMut(&mut T) -> bool) {
    if self.over {
      return;
    }
    let mut fresh = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    if self.inbox.poll_park(&mut cx).is_ready() {
      self.inbox.take(&mut fresh);
    }
    if self.taken.is_empty() && fresh.is_empty() {
      return;
    }
    let mut ordered = Vec::with_capacity(self.taken.len().saturating_add(fresh.len()));
    while let Some(item) = self.taken.pop() {
      ordered.push(item);
    }
    ordered.extend(fresh);
    let mut kept = Vec::with_capacity(ordered.len());
    for mut item in ordered {
      match &mut item {
        Next::One(value) => {
          if keep(value) {
            kept.push(item);
          }
        }
        Next::End(_) => kept.push(item),
      }
    }
    kept.reverse();
    self.taken = kept;
  }

  /// Closes the underlying inbox and drops all remaining items before any follow-up command.
  pub(crate) fn close_and_drop(&mut self) {
    self.over = true;
    self.taken.clear();
    drop(self.inbox.close());
  }
}

impl<T: 'static, S: Sharing> Drop for Queue<T, S> {
  fn drop(&mut self) {
    self.close_and_drop();
  }
}

/// Shared RAII guard sending `WriterReleased(key)` when a [`BodyWriter`] or pump finishes/drops.
struct WriterGuard<S: Sharing> {
  hub: S::Ref<Hub<Server, S>>,
  key: StreamKey,
}

impl<S: Sharing> Drop for WriterGuard<S> {
  fn drop(&mut self) {
    let _ = tell(&self.hub, Command::WriterReleased(self.key));
  }
}

async fn wait_peer_closed<S: Sharing>(
  hub: &S::Ref<Hub<Server, S>>,
  key: StreamKey,
  watch: &mut Option<S::Ref<Reply<(), S>>>,
  peer_gone: &mut bool,
) {
  if *peer_gone {
    return;
  }
  poll_fn(|cx| {
    if *peer_gone {
      return Poll::Ready(());
    }
    let reply = match watch.as_ref() {
      Some(r) => r,
      None => {
        let reply = Reply::<(), S>::waiting(cx.waker());
        if tell(hub, Command::Watch(key, reply.clone())).is_err() {
          *peer_gone = true;
          return Poll::Ready(());
        }
        *watch = Some(reply);
        return Poll::Pending;
      }
    };
    ready!(reply.poll_take(cx));
    *peer_gone = true;
    *watch = None;
    Poll::Ready(())
  })
  .await;
}

/// Generic internal server endpoint handle.
pub(crate) struct ServerEp<S: Sharing> {
  pub(crate) shards: S::Ref<Shards<S>>,
  pub(crate) queue: Queue<ServerConn<S>, S>,
  pub(crate) local_addr: SocketAddr,
  pub(crate) config: Option<Arc<ServerConfig>>,
}

impl<S: Sharing> ServerEp<S> {
  #[cfg(test)]
  pub(crate) fn from_parts(
    shards: S::Ref<Shards<S>>,
    accepts: S::Ref<Inbox<Next<ServerConn<S>>, S>>,
    local_addr: SocketAddr,
  ) -> Self {
    Self {
      shards,
      queue: Queue::new(accepts),
      local_addr,
      config: None,
    }
  }

  pub(crate) async fn accept(&mut self) -> Option<ServerConn<S>> {
    let mut conn = poll_fn(|cx| self.queue.poll_next(cx))
      .await
      .ok()
      .flatten()?;
    conn.mark_accepted();
    let _ = tell(&conn.hub, Command::ConnAccepted(conn.conn));
    Some(conn)
  }
}

impl<S: Sharing> Drop for ServerEp<S> {
  fn drop(&mut self) {
    self.queue.close_and_drop();
    let until = self
      .shards
      .hubs
      .first()
      .and_then(|hub| hub.extra.drain.and_then(|d| (hub.clock)().checked_add(d)));
    for hub in self.shards.hubs.iter() {
      let _ = tell(hub, Command::Stop(Box::new((until, None))));
    }
  }
}

/// Future returned by [`EndpointHandle::shutdown`].
pub(crate) struct ShutdownFuture<S: Sharing> {
  shards: S::Ref<Shards<S>>,
  within: Option<Duration>,
  replies: Vec<S::Ref<Reply<(), S>>>,
  started: bool,
  unplaced_only: bool,
}

impl<S: Sharing> Unpin for ShutdownFuture<S> {}

impl<S: Sharing> Future for ShutdownFuture<S> {
  type Output = usize;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
    let this = self.get_mut();
    if !this.started {
      this.started = true;
      let until = this.within.and_then(|d| {
        this
          .shards
          .hubs
          .first()
          .and_then(|h| (h.clock)().checked_add(d))
      });
      for hub in this.shards.hubs.iter() {
        let reply = Reply::<(), S>::waiting(cx.waker());
        if tell(hub, Command::Stop(Box::new((until, Some(reply.clone()))))).is_ok() {
          this.replies.push(reply);
        }
      }
      if !this.replies.is_empty() {
        return Poll::Pending;
      }
    }
    let mut i = 0;
    while i < this.replies.len() {
      if this
        .replies
        .get(i)
        .is_some_and(|r| r.poll_take(cx).is_ready())
      {
        let _ = this.replies.swap_remove(i);
      } else {
        i = i.saturating_add(1);
      }
    }
    if !this.replies.is_empty() {
      return Poll::Pending;
    }
    let left = this.shards.hubs.iter().fold(0usize, |acc, hub| {
      let count = if this.unplaced_only {
        hub.extra.unplaced_left.load(Ordering::Acquire)
      } else {
        hub.extra.left.load(Ordering::Acquire)
      };
      acc.saturating_add(count)
    });
    Poll::Ready(left)
  }
}

impl<S: Sharing> Drop for ShutdownFuture<S> {
  fn drop(&mut self) {
    for reply in self.replies.drain(..) {
      let _ = reply.give_up();
    }
  }
}

/// Generic internal accepted server connection handle.
pub(crate) struct ServerConn<S: Sharing> {
  hub: S::Ref<Hub<Server, S>>,
  conn: ConnId,
  queue: Queue<ServerExchange<S>, S>,
  info: Arc<ConnectInfo>,
  place: Option<Arc<dyn Place>>,
  accepted: bool,
}

impl<S: Sharing> ServerConn<S> {
  pub(crate) fn new(
    hub: S::Ref<Hub<Server, S>>,
    conn: ConnId,
    inbox: S::Ref<Inbox<Next<ServerExchange<S>>, S>>,
    info: Arc<ConnectInfo>,
  ) -> Self {
    Self {
      hub,
      conn,
      queue: Queue::new(inbox),
      info,
      place: None,
      accepted: false,
    }
  }

  pub(crate) fn with_place(mut self, place: Option<Arc<dyn Place>>) -> Self {
    self.place = place;
    self
  }

  pub(crate) fn mark_accepted(&mut self) {
    self.accepted = true;
  }

  pub(crate) fn poll_next_request(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Option<ServerExchange<S>>, Error>> {
    self.queue.poll_next(cx).map_ok(|opt| {
      opt.map(|mut ex| {
        ex.responder.seen = true;
        ex
      })
    })
  }
}

impl<S: Sharing> Drop for ServerConn<S> {
  fn drop(&mut self) {
    self.queue.close_and_drop();
    if !self.accepted {
      self.accepted = true;
      let _ = tell(&self.hub, Command::ConnAccepted(self.conn));
    }
    let _ = tell(&self.hub, Command::ShutdownConn(self.conn));
  }
}

/// Generic internal server exchange; `responder` stands before `request` so dropping an unseen
/// exchange rejects the request before releasing its body.
pub(crate) struct ServerExchange<S: Sharing> {
  pub(crate) responder: ServerResponder<S>,
  pub(crate) request: Request,
  pub(crate) info: Arc<ConnectInfo>,
}

/// Generic internal responder for one incoming HTTP/3 request.
pub(crate) struct ServerResponder<S: Sharing> {
  hub: S::Ref<Hub<Server, S>>,
  key: StreamKey,
  seen: bool,
  answered: bool,
  interim_sent: u32,
  max_interim: u32,
  watch: Option<S::Ref<Reply<(), S>>>,
  peer_gone: bool,
  is_connect: bool,
  is_head: bool,
  tunnel_inbound: Option<S::Ref<InboundCell<S>>>,
  tunnel_datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
  #[cfg(feature = "websocket")]
  connect_head: Option<Box<RequestHead>>,
}

impl<S: Sharing> ServerResponder<S> {
  pub(crate) fn new(
    hub: S::Ref<Hub<Server, S>>,
    key: StreamKey,
    max_interim: u32,
    is_connect: bool,
    is_head: bool,
  ) -> Self {
    Self {
      hub,
      key,
      seen: false,
      answered: false,
      interim_sent: 0,
      max_interim,
      watch: None,
      peer_gone: false,
      is_connect,
      is_head,
      tunnel_inbound: None,
      tunnel_datagrams: None,
      #[cfg(feature = "websocket")]
      connect_head: None,
    }
  }

  pub(crate) fn new_connect(
    hub: S::Ref<Hub<Server, S>>,
    key: StreamKey,
    max_interim: u32,
    inbound: S::Ref<InboundCell<S>>,
    datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
    #[cfg(feature = "websocket")] connect_head: Option<Box<RequestHead>>,
  ) -> Self {
    Self {
      hub,
      key,
      seen: false,
      answered: false,
      interim_sent: 0,
      max_interim,
      watch: None,
      peer_gone: false,
      is_connect: true,
      is_head: false,
      tunnel_inbound: Some(inbound),
      tunnel_datagrams: datagrams,
      #[cfg(feature = "websocket")]
      connect_head,
    }
  }

  #[cfg(feature = "websocket")]
  #[inline]
  pub(crate) fn connect_head(&self) -> Option<&RequestHead> {
    self.connect_head.as_deref()
  }

  // Only `upgrade` accepts a CONNECT. `respond` and `start` with a 2xx stay `InvalidMessage`, and
  // the client gets a 500.
  fn reject_connect_2xx(&mut self, status: StatusCode) -> bool {
    if self.is_connect && status.is_success() {
      self.answered = true;
      if let Some(reply) = self.watch.take() {
        let _ = reply.give_up();
      }
      let _ = tell(&self.hub, Command::Unanswered(self.key));
      true
    } else {
      false
    }
  }

  pub(crate) async fn upgrade(
    mut self,
    response: Response<()>,
  ) -> Result<TunnelInner<S>, Box<(Error, Option<Self>)>> {
    if !self.is_connect || !response.head().status().is_success() {
      return Err(Box::new((invalid_err(), Some(self))));
    }
    let Some(inbound) = self.tunnel_inbound.take() else {
      self.answered = true;
      return Err(Box::new((closed_err(), None)));
    };
    let datagrams = self.tunnel_datagrams.take();
    let (head, (), _info) = response.into_parts();
    let out = OutboundCell::<S>::new();
    self.answered = true;
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    let cmd = Command::Upgrade(Box::new(UpgradeCmd {
      key: self.key,
      head,
      out: out.clone(),
      datagrams: datagrams.clone(),
    }));
    if tell(&self.hub, cmd).is_err() {
      return Err(Box::new((closed_err(), None)));
    }
    Ok(TunnelInner::new_server(
      self.hub.clone(),
      self.key,
      inbound,
      out,
      datagrams,
    ))
  }

  pub(crate) fn respond(self, response: Response) -> RespondFuture<S> {
    RespondFuture(RespondState::Init {
      responder: self,
      response,
    })
  }

  pub(crate) fn start(self, response: Response<()>, length: BodyLength) -> StartFuture<S> {
    StartFuture(Some((self, response, length)))
  }

  pub(crate) fn inform<'a>(
    &'a mut self,
    status: StatusCode,
    fields: &'a Fields,
  ) -> InformFuture<'a, S> {
    InformFuture(Some((self, status, fields)))
  }

  pub(crate) async fn peer_closed(&mut self) {
    wait_peer_closed::<S>(&self.hub, self.key, &mut self.watch, &mut self.peer_gone).await;
  }

  pub(crate) fn reset(mut self, code: Code) {
    self.answered = true;
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    let _ = tell(&self.hub, Command::Reset(self.key, code));
  }
}

// Nobody has seen an exchange before `next_request` has returned it. One that is dropped before is
// rejected, and its client may send it again. One that is dropped behind it without an answer is
// answered: 500, or 413, or 408. A flag in the `Responder` says which, and its `Drop` does it, in
// whatever way an exchange gets lost.
impl<S: Sharing> Drop for ServerResponder<S> {
  fn drop(&mut self) {
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    if !self.answered {
      self.answered = true;
      let cmd = if self.seen {
        Command::Unanswered(self.key)
      } else {
        Command::Reset(self.key, Code::REQUEST_REJECTED)
      };
      let _ = tell(&self.hub, cmd);
    }
  }
}

impl<S: Sharing> fmt::Debug for ServerResponder<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Responder")
      .field("slot", &self.key.index)
      .field("answered", &self.answered)
      .field("interim_sent", &self.interim_sent)
      .field("peer_gone", &self.peer_gone)
      .finish()
  }
}

type ResponsePump = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;

enum RespondState<S: Sharing> {
  Init {
    responder: ServerResponder<S>,
    response: Response,
  },
  Pumping {
    // Field order matters: dropping `pump` ends `BodySender` before `_guard` posts `WriterReleased`.
    pump: ResponsePump,
    _guard: WriterGuard<S>,
  },
  Done,
}

/// Single-move future returned by [`Responder::respond`]; nothing happens before its first poll.
pub(crate) struct RespondFuture<S: Sharing>(RespondState<S>);

impl<S: Sharing> Unpin for RespondFuture<S> {}

impl<S: Sharing> Future for RespondFuture<S> {
  type Output = Result<(), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    let this = self.get_mut();
    match &mut this.0 {
      RespondState::Init { .. } => {
        let RespondState::Init {
          mut responder,
          response,
        } = mem::replace(&mut this.0, RespondState::Done)
        else {
          return Poll::Ready(Err(closed_err()));
        };
        if responder.reject_connect_2xx(response.head().status()) {
          return Poll::Ready(Err(invalid_err()));
        }
        let length = response.body().length();
        let (head, body, _info) = response.into_parts();
        let omit = responder.is_head
          || matches!(
            head.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
          );
        let (respond_body, pump_parts) = match body.into_parts() {
          BodyParts::Known { data, trailers } => (RespondBody::Known { data, trailers }, None),
          BodyParts::Channel(rx) => (RespondBody::Channel(rx), None),
          other if omit => {
            other.into_source().abandon();
            (RespondBody::Omitted, None)
          }
          other => {
            let source = other.into_source();
            let (sender, ch_body) = Body::channel(responder.hub.extra.send_high_water);
            let BodyParts::Channel(rx) = ch_body.into_parts() else {
              source.abandon();
              return Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)));
            };
            (RespondBody::Channel(rx), Some((source, sender)))
          }
        };

        responder.answered = true;
        if let Some(reply) = responder.watch.take() {
          let _ = reply.give_up();
        }
        let (hub, key) = (responder.hub.clone(), responder.key);
        let cmd = Command::Respond(Box::new(RespondCmd {
          key,
          head,
          length,
          body: respond_body,
          stays: pump_parts.is_some(),
        }));
        if tell(&hub, cmd).is_err() {
          if let Some((source, _)) = pump_parts {
            source.abandon();
          }
          return Poll::Ready(Err(closed_err()));
        }
        if let Some((source, sender)) = pump_parts {
          let mut pump: ResponsePump = Box::pin(pump_source_to_sender(source, sender));
          let guard = WriterGuard { hub, key };
          match pump.as_mut().poll(cx) {
            Poll::Ready(res) => {
              drop(pump);
              drop(guard);
              Poll::Ready(res)
            }
            Poll::Pending => {
              this.0 = RespondState::Pumping {
                pump,
                _guard: guard,
              };
              Poll::Pending
            }
          }
        } else {
          Poll::Ready(Ok(()))
        }
      }
      RespondState::Pumping { pump, .. } => {
        let res = ready!(pump.as_mut().poll(cx));
        this.0 = RespondState::Done;
        Poll::Ready(res)
      }
      RespondState::Done => Poll::Ready(Err(closed_err())),
    }
  }
}

/// Single-move future returned by [`Responder::start`]; nothing happens before its first poll.
pub(crate) struct StartFuture<S: Sharing>(Option<(ServerResponder<S>, Response<()>, BodyLength)>);

impl<S: Sharing> Unpin for StartFuture<S> {}

impl<S: Sharing> Future for StartFuture<S> {
  type Output = Result<ServerBodyWriter<S>, Error>;

  fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
    let Some((mut responder, response, length)) = self.get_mut().0.take() else {
      return Poll::Ready(Err(closed_err()));
    };
    if responder.reject_connect_2xx(response.head().status()) {
      return Poll::Ready(Err(invalid_err()));
    }
    let (head, (), _info) = response.into_parts();
    let (sender, ch_body) = Body::channel(responder.hub.extra.send_high_water);
    let BodyParts::Channel(rx) = ch_body.into_parts() else {
      return Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)));
    };
    responder.answered = true;
    let (watch, peer_gone, hub, key) = (
      responder.watch.take(),
      responder.peer_gone,
      responder.hub.clone(),
      responder.key,
    );
    let cmd = Command::Respond(Box::new(RespondCmd {
      key,
      head,
      length,
      body: RespondBody::Channel(rx),
      stays: true,
    }));
    if tell(&hub, cmd).is_err() {
      if let Some(reply) = watch {
        let _ = reply.give_up();
      }
      return Poll::Ready(Err(closed_err()));
    }
    Poll::Ready(Ok(ServerBodyWriter {
      sender: Some(sender),
      watch,
      peer_gone,
      guard: WriterGuard { hub, key },
    }))
  }
}

/// Single-move future returned by [`Responder::inform`]; nothing happens before its first poll.
pub(crate) struct InformFuture<'a, S: Sharing>(
  Option<(&'a mut ServerResponder<S>, StatusCode, &'a Fields)>,
);

impl<S: Sharing> Unpin for InformFuture<'_, S> {}

impl<S: Sharing> Future for InformFuture<'_, S> {
  type Output = Result<(), Error>;

  fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
    let Some((responder, status, fields)) = self.get_mut().0.take() else {
      return Poll::Ready(Err(closed_err()));
    };
    if !status.is_informational()
      || matches!(
        status,
        StatusCode::CONTINUE | StatusCode::SWITCHING_PROTOCOLS
      )
      || responder.interim_sent >= responder.max_interim
    {
      return Poll::Ready(Err(invalid_err()));
    }
    let mut head = ResponseHead::new(status);
    *head.fields_mut() = fields.clone();
    if tell(
      &responder.hub,
      Command::Inform(Box::new((responder.key, head))),
    )
    .is_err()
    {
      return Poll::Ready(Err(closed_err()));
    }
    responder.interim_sent = responder.interim_sent.saturating_add(1);
    Poll::Ready(Ok(()))
  }
}

/// Generic internal streaming response body writer paired with one server exchange.
pub(crate) struct ServerBodyWriter<S: Sharing> {
  // Field order matters: `sender` drops before `guard` posts `WriterReleased(key)`.
  sender: Option<BodySender>,
  watch: Option<S::Ref<Reply<(), S>>>,
  peer_gone: bool,
  guard: WriterGuard<S>,
}

impl<S: Sharing> ServerBodyWriter<S> {
  pub(crate) async fn closed(&mut self) {
    wait_peer_closed::<S>(
      &self.guard.hub,
      self.guard.key,
      &mut self.watch,
      &mut self.peer_gone,
    )
    .await;
  }

  pub(crate) async fn send(&mut self, data: impl Into<Bytes>) -> Result<(), Error> {
    let sender = self.sender.as_mut().ok_or_else(closed_err)?;
    if sender.send(data.into()).await.is_err() {
      self.sender = None;
      return Err(closed_err());
    }
    Ok(())
  }

  pub(crate) async fn finish(mut self, trailers: Option<&Fields>) -> Result<(), Error> {
    let sender = self.sender.as_mut().ok_or_else(closed_err)?;
    if sender.send(Bytes::new()).await.is_err() {
      self.sender = None;
      return Err(closed_err());
    }
    if let Some(sender) = self.sender.take() {
      sender.finish(trailers.cloned());
    }
    Ok(())
  }
}

impl<S: Sharing> Drop for ServerBodyWriter<S> {
  fn drop(&mut self) {
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    drop(self.sender.take());
  }
}

enum BoundSocket<U: Udp> {
  Std(std::net::UdpSocket, core::marker::PhantomData<fn() -> U>),
  #[cfg(test)]
  Test(U::Socket),
}

/// A server on UDP, bound by its caller.
///
/// Keep it: when it is dropped the server stops, as by [`EndpointHandle::shutdown`] within
/// `Timeouts::drain`, and what nobody has accepted is rejected. Behind a `shutdown` its drop
/// changes nothing.
pub struct ServerEndpoint {
  inner: ServerEp<Threads>,
}

impl ServerEndpoint {
  fn build<U: Udp>(
    sockets: Vec<BoundSocket<U>>,
    local_addr: SocketAddr,
    options: ServerOptions,
  ) -> Result<(Self, Vec<Driver<U>>), ServerError> {
    let count = sockets.len();
    let common = options.limits().common();
    let max_body = common.max_body_bytes();
    // The limit of a body is judged when somebody begins to read it, and not before, in the engine
    // neither.
    let engine_limits = options
      .limits()
      .with_common(common.with_max_body_bytes(None));
    let drain = options.timeouts().drain();
    // All engines share one `Arc<engine::ServerConfig>`, made with `with_shards(options,
    // sockets.len())`, and with it one secret, one key for Retry tokens and one memory of
    // sessions. The number of a shard is its place in the vector.
    let config = ServerConfig::with_shards(options.with_limits(engine_limits), count)?;

    let accepts = SharedRef::from(Inbox::new());
    let mut hubs = Vec::with_capacity(count);
    for idx in 0..count {
      let shard_num =
        u8::try_from(idx).map_err(|_| ServerError::Options(OptionsError::new("sockets")))?;
      hubs.push(SharedRef::from(Hub::new_server(
        engine::Stats::default(),
        LazyTimer::<<U as SealedUdp>::Runtime>::now,
        ServerHubExtra {
          left: AtomicUsize::new(0),
          unplaced_left: AtomicUsize::new(0),
          max_interim: common.max_interim(),
          max_request_streams: config.limits().max_request_streams(),
          send_high_water: common.send_high_water(),
          drain,
          shard: ShardId::new(shard_num),
          foreign: Inbox::new(),
        },
      )));
    }
    let shards = Shards::<Threads>::new(hubs);

    let mut drivers = Vec::with_capacity(count);
    for (socket, hub) in sockets.into_iter().zip(shards.hubs.iter()) {
      drivers.push(Driver {
        state: DriverState::Init {
          socket,
          config: Arc::clone(&config),
          hub: hub.clone(),
          shards: shards.clone(),
          accepts: accepts.clone(),
          local_addr,
          max_body,
        },
      });
    }
    let endpoint = Self {
      inner: ServerEp {
        shards,
        queue: Queue::new(accepts),
        local_addr,
        config: Some(config),
      },
    };
    Ok((endpoint, drivers))
  }

  /// Creates a server endpoint and one [`Driver`] for each supplied socket, in the same order.
  ///
  /// Somebody has to run each driver: spawn it, or give it a thread of its own. Between `1` and
  /// `256` sockets bound to the same local address are accepted (see [`bind_shards`](crate::bind_shards));
  /// zero sockets, more than `256`, or sockets whose `local_addr()` differ are refused by the name
  /// `sockets`.
  ///
  /// # Errors
  ///
  /// Returns [`ServerError::Options`] if `sockets` is empty, has more than `256` sockets, has
  /// mismatched local addresses, or `options` fails validation; or [`ServerError::Io`] if querying
  /// `local_addr` on a socket fails.
  pub fn new<U: Udp>(
    sockets: Vec<std::net::UdpSocket>,
    options: ServerOptions,
  ) -> Result<(Self, Vec<Driver<U>>), ServerError> {
    if sockets.is_empty() || sockets.len() > MAX_SERVER_SHARDS {
      return Err(ServerError::Options(OptionsError::new("sockets")));
    }
    let mut local_addr: Option<SocketAddr> = None;
    for sock in &sockets {
      let addr = sock.local_addr()?;
      match local_addr {
        None => local_addr = Some(addr),
        Some(first) if first == addr => {}
        Some(_) => return Err(ServerError::Options(OptionsError::new("sockets"))),
      }
    }
    let Some(local_addr) = local_addr else {
      return Err(ServerError::Options(OptionsError::new("sockets")));
    };
    let bound = sockets
      .into_iter()
      .map(|s| BoundSocket::Std(s, core::marker::PhantomData))
      .collect();
    Self::build(bound, local_addr, options)
  }

  #[cfg(test)]
  pub(crate) fn with_sockets<U: Udp>(
    sockets: Vec<U::Socket>,
    options: ServerOptions,
  ) -> Result<(Self, Vec<Driver<U>>), ServerError> {
    if sockets.is_empty() || sockets.len() > MAX_SERVER_SHARDS {
      return Err(ServerError::Options(OptionsError::new("sockets")));
    }
    let mut local_addr: Option<SocketAddr> = None;
    for sock in &sockets {
      let addr = sock.local_addr()?;
      match local_addr {
        None => local_addr = Some(addr),
        Some(first) if first == addr => {}
        Some(_) => return Err(ServerError::Options(OptionsError::new("sockets"))),
      }
    }
    let Some(local_addr) = local_addr else {
      return Err(ServerError::Options(OptionsError::new("sockets")));
    };
    let bound = sockets.into_iter().map(BoundSocket::Test).collect();
    Self::build(bound, local_addr, options)
  }

  #[cfg(test)]
  pub(crate) fn with_socket<U: Udp>(
    socket: U::Socket,
    options: ServerOptions,
  ) -> Result<(Self, Driver<U>), ServerError> {
    let (ep, mut drivers) = Self::with_sockets(vec![socket], options)?;
    let Some(drv) = drivers.pop() else {
      return Err(ServerError::Options(OptionsError::new("sockets")));
    };
    Ok((ep, drv))
  }

  /// The next connection, its handshake over. `None`: the server has stopped, and no other will
  /// come. Safe to cancel.
  pub async fn accept(&mut self) -> Option<ServerConnection> {
    self
      .inner
      .accept()
      .await
      .map(|inner| ServerConnection { inner })
  }

  /// Returns a cloneable [`EndpointHandle`] to stop this server or inspect its stats.
  pub fn handle(&self) -> EndpointHandle {
    EndpointHandle {
      shards: self.inner.shards.clone(),
    }
  }

  /// Returns the local UDP socket address bound for this server.
  pub const fn local_addr(&self) -> SocketAddr {
    self.inner.local_addr
  }

  /// Installs a pre-handshake admission gate shared across all shards of this endpoint and claims
  /// a place through `gate` for every connection already waiting in the accept queue.
  ///
  /// Returns `false` if a gate was already installed.
  #[doc(hidden)]
  pub fn __count_with(&mut self, gate: Arc<dyn Fn(bool) -> Entry + Send + Sync>) -> bool {
    let Some(config) = self.inner.config.as_ref() else {
      return false;
    };
    if !config.set_gate(Arc::clone(&gate)) {
      return false;
    }
    let isolate = config.isolate_panics;
    self.inner.queue.retain_ready(|conn| {
      if conn.place.is_some() {
        return true;
      }
      let place = match engine::wall(isolate, || gate(true)) {
        Ok(Entry::Place(place)) => place,
        Ok(Entry::Full | Entry::Prove) => {
          let _ = tell(&conn.hub, Command::RefuseConn(conn.conn));
          return false;
        }
        Err(engine::Fell) => {
          fulmar_trace::error!(place = "admission", "admission gate panicked");
          let _ = tell(&conn.hub, Command::RefuseConn(conn.conn));
          return false;
        }
      };
      let allowed = match conn.info.peer() {
        Some(addr) => match engine::wall(isolate, || place.proven(addr)) {
          Ok(ok) => ok,
          Err(engine::Fell) => {
            fulmar_trace::error!(place = "admission", "admission place panicked in proven");
            false
          }
        },
        None => true,
      };
      if !allowed {
        if engine::wall(isolate, || drop(place)).is_err() {
          fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
        }
        let _ = tell(&conn.hub, Command::RefuseConn(conn.conn));
        return false;
      }
      conn.place = Some(Arc::clone(&place));
      if let Err(err) = tell(&conn.hub, Command::HoldPlace(conn.conn, place)) {
        if engine::wall(isolate, || drop(err)).is_err() {
          fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
        }
        if let Some(old) = conn.place.take()
          && engine::wall(isolate, || drop(old)).is_err()
        {
          fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
        }
        return false;
      }
      true
    });
    true
  }
}

impl fmt::Debug for ServerEndpoint {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerEndpoint")
      .field("local_addr", &self.inner.local_addr)
      .field("stats", &self.handle().stats())
      .finish_non_exhaustive()
  }
}

/// Stops a server, from anywhere.
#[derive(Clone)]
pub struct EndpointHandle {
  shards: SharedRef<Shards<Threads>>,
}

impl EndpointHandle {
  /// Takes no new connection from now on, and no request but those that are on their way already.
  ///
  /// The server ends when the last answer has arrived, or when `within` is over, whoever still
  /// works: with 0 at once. When this returns, the socket is closed, and everybody who waited has
  /// been told.
  ///
  /// Gives the number of connections that were not over by then: 0 says that nobody was cut off.
  /// One that has just closed still counts, for about three round trips. With `None`, "as long as
  /// it takes" is as long as any one client likes: a peer that withholds an acknowledgement or
  /// keeps a request open can hold the stop indefinitely. A server on the internet should always
  /// give a timeout.
  ///
  /// The first poll begins it. Called twice, the earlier end counts. Dropped, it goes on, and only
  /// the waiting stops. Meanwhile go on calling [`ServerEndpoint::accept`] and
  /// [`ServerConnection::next_request`] until they say `None`, or drop what they belong to: what
  /// waits there holds it up, and so does a handler that waits for this.
  ///
  /// # Example
  ///
  /// ```no_run
  /// use core::time::Duration;
  /// use fulmar_h3::EndpointHandle;
  ///
  /// async fn stop(handle: EndpointHandle) -> usize {
  ///   handle.shutdown(Some(Duration::from_secs(10))).await
  /// }
  /// ```
  pub async fn shutdown(&self, within: Option<Duration>) -> usize {
    ShutdownFuture::<Threads> {
      shards: self.shards.clone(),
      within,
      replies: Vec::new(),
      started: false,
      unplaced_only: false,
    }
    .await
  }

  /// Stops the server like [`shutdown`](Self::shutdown) and returns how many cut-off connections
  /// had not yet acquired a shared admission place (excluding connections explicitly refused by
  /// the gate).
  #[doc(hidden)]
  pub async fn __shutdown_unplaced(&self, within: Option<Duration>) -> usize {
    ShutdownFuture::<Threads> {
      shards: self.shards.clone(),
      within,
      replies: Vec::new(),
      started: false,
      unplaced_only: true,
    }
    .await
  }

  /// Returns server statistics summed across all shards as published at the end of each driver's
  /// last poll.
  ///
  /// A datagram forwarded across shards counts in `datagrams_in` and `bytes_in` of both the
  /// receiving shard and the owning shard.
  pub fn stats(&self) -> engine::Stats {
    self
      .shards
      .hubs
      .iter()
      .fold(engine::Stats::default(), |acc, hub| {
        acc.plus(hub.load_stats())
      })
  }

  #[cfg(test)]
  pub(crate) fn with_engine(
    &self,
    f: impl FnOnce(&mut Engine<Server>, ConnId, std::time::Instant) + Send + 'static,
  ) -> bool {
    self
      .shards
      .hubs
      .first()
      .is_some_and(|hub| tell(hub, Command::With(Box::new(f))).is_ok())
  }

  #[cfg(test)]
  pub(crate) fn arm_panic_on_begin(&self) -> bool {
    self
      .shards
      .hubs
      .first()
      .is_some_and(|hub| tell(hub, Command::ArmPanicOnBegin).is_ok())
  }
}

impl fmt::Debug for EndpointHandle {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EndpointHandle")
      .field("stats", &self.stats())
      .finish_non_exhaustive()
  }
}

enum DriverState<U: Udp> {
  Init {
    socket: BoundSocket<U>,
    config: Arc<ServerConfig>,
    hub: SharedRef<Hub<Server, Threads>>,
    shards: SharedRef<Shards<Threads>>,
    accepts: SharedRef<Inbox<Next<ServerConn<Threads>>, Threads>>,
    local_addr: SocketAddr,
    max_body: Option<u64>,
  },
  Running(Box<Owner<Server, U, Threads>>),
  Done,
}

/// What moves a server: its socket and all its connections.
///
/// It ends when the server has stopped. Dropped before that, it cuts off everybody. If the runtime
/// refuses the socket it ends at once, and [`ServerEndpoint::accept`] says `None` once no other
/// shard can bring a connection.
pub struct Driver<U: Udp> {
  state: DriverState<U>,
}

fn finish_init_shard(
  hub: &Hub<Server, Threads>,
  accepts: &Inbox<Next<ServerConn<Threads>>, Threads>,
  shards: &Shards<Threads>,
) {
  hub.extra.left.store(0, Ordering::Release);
  let dropped_foreign = hub.extra.foreign.close().len();
  if dropped_foreign > 0 {
    let mut stats = hub.load_stats();
    stats.foreign_dropped = stats
      .foreign_dropped
      .saturating_add(u64::try_from(dropped_foreign).unwrap_or(u64::MAX));
    hub.stats.publish(&stats);
  }
  let mut wake = Vec::new();
  let cmds = hub.inbox.close();
  for cmd in cmds {
    match cmd {
      Command::Stop(stop) => {
        if let Some(w) = stop.1.and_then(|r| r.put(())) {
          wake.push(w);
        }
      }
      Command::Watch(_, reply) => {
        if let Some(w) = reply.put(()) {
          wake.push(w);
        }
      }
      Command::Collect(col) => {
        if let Some(w) = col.reply.put(Err(closed_err())) {
          wake.push(w);
        }
      }
      Command::Upgrade(up) => {
        if let Some(w) = up.out.fail() {
          wake.push(w);
        }
        if let Some(dg) = up.datagrams
          && let (_, _, Some(w)) = dg.end_both()
        {
          wake.push(w);
        }
      }
      _ => {}
    }
  }
  shards.leave(accepts);
  wake.into_iter().for_each(std::task::Waker::wake);
}

impl<U: Udp> Driver<U> {
  fn start(&mut self) -> bool {
    let DriverState::Init {
      socket,
      config,
      hub,
      shards,
      accepts,
      local_addr,
      max_body,
    } = mem::replace(&mut self.state, DriverState::Done)
    else {
      return false;
    };

    // Guard against unwinds (e.g. a Tokio runtime without I/O panicking in `from_std`) now that
    // `self.state` is already `Done` so `shutdown` and `accept` can never wait forever.
    struct InitGuard {
      hub: SharedRef<Hub<Server, Threads>>,
      accepts: SharedRef<Inbox<Next<ServerConn<Threads>>, Threads>>,
      shards: SharedRef<Shards<Threads>>,
      armed: bool,
    }

    impl Drop for InitGuard {
      fn drop(&mut self) {
        if self.armed {
          finish_init_shard(&self.hub, &self.accepts, &self.shards);
        }
      }
    }

    let mut init_guard = InitGuard {
      hub: hub.clone(),
      accepts: accepts.clone(),
      shards: shards.clone(),
      armed: true,
    };

    let io_res = match socket {
      BoundSocket::Std(s, _) => U::Socket::from_std(s, SERVER_SOCKET_BUFFER_BYTES),
      #[cfg(test)]
      BoundSocket::Test(io) => Ok(io),
    };

    let io = match io_res {
      Ok(io) => io,
      Err(err) => {
        fulmar_trace::error!(kind = ?err.kind(), "failed to initialize server UDP socket");
        return false;
      }
    };
    let now = LazyTimer::<<U as SealedUdp>::Runtime>::now();
    let engine =
      match Engine::<Server>::new(Arc::clone(&config), hub.extra.shard, io.may_fragment(), now) {
        Ok(engine) => engine,
        Err(err) => {
          drop(io);
          fulmar_trace::error!(kind = ?err.kind(), "failed to initialize HTTP/3 server engine");
          return false;
        }
      };
    let state = ServerState::new(
      accepts,
      shards,
      local_addr,
      max_body,
      config.timeouts().body(),
      config.limits().body_buffer(),
      usize::try_from(config.limits().stream_window()).unwrap_or(usize::MAX),
    )
    .with_datagram_buffer(config.limits().datagram_buffer());
    self.state = DriverState::Running(Box::new(Owner::new_server(engine, io, hub, state)));
    init_guard.armed = false;
    true
  }
}

impl<U: Udp> Future for Driver<U> {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let this = self.get_mut();
    if matches!(this.state, DriverState::Init { .. }) && !this.start() {
      return Poll::Ready(());
    }
    let DriverState::Running(owner) = &mut this.state else {
      return Poll::Ready(());
    };
    ready!(owner.poll(cx, PollMode::Running));
    this.state = DriverState::Done;
    Poll::Ready(())
  }
}

impl<U: Udp> Drop for Driver<U> {
  fn drop(&mut self) {
    match mem::replace(&mut self.state, DriverState::Done) {
      DriverState::Init {
        socket,
        hub,
        shards,
        accepts,
        ..
      } => {
        drop(socket);
        finish_init_shard(&hub, &accepts, &shards);
      }
      DriverState::Running(mut owner) => owner.abort_on_drop(true),
      DriverState::Done => {}
    }
  }
}

impl<U: Udp> fmt::Debug for Driver<U> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let stage = match &self.state {
      DriverState::Init { .. } => "init",
      DriverState::Running(_) => "running",
      DriverState::Done => "done",
    };
    f.debug_struct("Driver")
      .field("stage", &stage)
      .finish_non_exhaustive()
  }
}

/// One accepted HTTP/3 client connection.
///
/// Call [`next_request`](Self::next_request) until it says `None`, or drop it: then it is shut
/// down, and requests that nobody has taken are rejected. What had arrived when the server ended
/// is still handed out. Its client has been cut off, and its answer is [`ErrorKind::Closed`].
pub struct ServerConnection {
  inner: ServerConn<Threads>,
}

impl ServerConnection {
  /// The next request. Many may be out at once, and the connection moves by itself: a handler may
  /// be awaited before the next call.
  ///
  /// `None`: the connection has ended. An error is said once, and `None` behind it. Safe to
  /// cancel.
  ///
  /// # Errors
  ///
  /// Returns the connection [`Error`] once if the connection ended abnormally, then `Ok(None)`.
  pub async fn next_request(&mut self) -> Result<Option<Exchange>, Error> {
    poll_fn(|cx| self.poll_next_request(cx)).await
  }

  /// Single-poll form of [`next_request`](Self::next_request).
  ///
  /// # Errors
  ///
  /// As [`next_request`](Self::next_request).
  pub fn poll_next_request(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Option<Exchange>, Error>> {
    self
      .inner
      .poll_next_request(cx)
      .map_ok(|opt| opt.map(|inner| Exchange { inner }))
  }

  /// Accepts no request after those that are under way. Those have `Timeouts::drain`.
  pub fn shutdown(&mut self) {
    let _ = tell(&self.inner.hub, Command::ShutdownConn(self.inner.conn));
  }

  /// The shard that moves this connection: the place of its driver in the vector of
  /// [`ServerEndpoint::new`]. It never changes.
  // A connection never moves to another shard, and nothing balances. The kernel spreads by a hash
  // of the addresses.
  pub fn shard(&self) -> engine::ShardId {
    self.inner.hub.extra.shard
  }

  /// Maximum number of concurrent peer-initiated request streams configured for this server.
  pub fn max_request_streams(&self) -> u32 {
    self.inner.hub.extra.max_request_streams
  }

  /// Connection metadata, including peer address, local address, [`Version::H3`](fulmar_proto::Version::H3),
  /// and TLS details with client certificates if presented.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.inner.info
  }

  /// Clones the shared admission place carried by this connection, if any.
  #[doc(hidden)]
  pub fn __place(&self) -> Option<Arc<dyn Place>> {
    self.inner.place.clone()
  }

  /// Hands a shared admission place to the engine so it stays held until this connection retires.
  #[doc(hidden)]
  pub fn __hold(&self, place: Arc<dyn Place>) {
    let _ = tell(&self.inner.hub, Command::HoldPlace(self.inner.conn, place));
  }

  #[cfg(test)]
  pub(crate) const fn test_conn_id(&self) -> ConnId {
    self.inner.conn
  }
}

impl fmt::Debug for ServerConnection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerConnection")
      .field("shard", &self.shard())
      .field("info", self.info())
      .finish_non_exhaustive()
  }
}

/// One incoming HTTP/3 request and its [`Responder`].
///
/// Dropping an `Exchange` without answering responds with `500 Internal Server Error` (or `413`
/// or `408` if the request body was broken that way) and keeps the connection running.
pub struct Exchange {
  inner: ServerExchange<Threads>,
}

impl Exchange {
  /// The incoming request.
  pub const fn request(&self) -> &Request {
    &self.inner.request
  }

  /// The incoming request, for reading or mutating it before splitting with
  /// [`into_parts`](Self::into_parts).
  pub const fn request_mut(&mut self) -> &mut Request {
    &mut self.inner.request
  }

  /// Connection metadata for the underlying HTTP/3 connection.
  pub fn info(&self) -> &ConnectInfo {
    &self.inner.info
  }

  /// Splits this exchange into its [`Request`] and [`Responder`].
  pub fn into_parts(self) -> (Request, Responder) {
    (
      self.inner.request,
      Responder {
        inner: self.inner.responder,
      },
    )
  }

  /// Overrides one per-wait timeout for this exchange.
  ///
  /// [`Wait::ResponseHead`] has no effect on a server.
  pub fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    if wait != Wait::ResponseHead {
      let _ = tell(
        &self.inner.responder.hub,
        Command::SetLimit(Box::new((self.inner.responder.key, wait, limit))),
      );
    }
  }

  /// Overrides the maximum request body size in octets for this exchange.
  ///
  /// Call before the body is first read to raise the default limit.
  pub fn set_max_body(&mut self, octets: Option<u64>) {
    let _ = tell(
      &self.inner.responder.hub,
      Command::SetMaxBody(Box::new((self.inner.responder.key, octets))),
    );
  }
}

impl fmt::Debug for Exchange {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Exchange")
      .field("request", &self.inner.request)
      .field("responder", &self.inner.responder)
      .finish()
  }
}

/// Answers one incoming HTTP/3 request, from any task.
///
/// Dropped without an answer, the connection responds with `500 Internal Server Error` (or `413`
/// or `408` if the request body was broken that way) and an empty body, and the connection goes
/// on.
pub struct Responder {
  inner: ServerResponder<Threads>,
}

impl Responder {
  #[cfg(feature = "websocket")]
  #[inline]
  pub(crate) fn connect_head(&self) -> Option<&RequestHead> {
    self.inner.connect_head()
  }

  /// Accepts a `CONNECT` request, with a `:protocol` or without, answering with a `2xx` head and
  /// switching the stream into a bidirectional byte [`Tunnel`].
  ///
  /// The response is a `2xx` and carries no `content-length`. If the request is not a `CONNECT`
  /// or `response` is not `2xx`, returns [`UpgradeError`] carrying this responder back so the
  /// handler can still send a regular HTTP response.
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`] with [`ErrorKind::InvalidMessage`] and the responder still attached
  /// when the request or response cannot be upgraded, or [`ErrorKind::Closed`] with `None` if the
  /// server has ended.
  pub async fn upgrade(self, response: Response<()>) -> Result<Tunnel, UpgradeError> {
    match self.inner.upgrade(response).await {
      Ok(inner) => Ok(Tunnel::from_inner(inner)),
      Err(boxed) => {
        let (error, inner) = *boxed;
        Err(UpgradeError::from_upgrade(
          error,
          inner.map(|r| Self { inner: r }),
        ))
      }
    }
  }

  /// Sends the whole answer.
  ///
  /// Nothing happens before the first poll. Resolves when the driver has all of it; the socket may
  /// get it later, and `Ok` does not say that the client got it. A request body that nobody has
  /// begun to read by then cannot be read any more.
  ///
  /// For an answer that has no body (`HEAD`, `204`, or `304`), a [`BodySource`](fulmar_proto::BodySource)
  /// is abandoned without reading from it. A `2xx` answer to a `CONNECT` request is refused with
  /// [`ErrorKind::InvalidMessage`] and the client receives `500 Internal Server Error`.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] if the server or exchange ended before the answer could be
  /// handed over, [`ErrorKind::InvalidMessage`] on a `2xx` answer to a `CONNECT`, or the error
  /// produced by a [`BodySource`](fulmar_proto::BodySource).
  pub fn respond(self, response: Response) -> impl Future<Output = Result<(), Error>> + Send {
    self.inner.respond(response)
  }

  /// Sends the head now and returns a [`BodyWriter`] to stream the body by hand.
  ///
  /// Nothing happens before the first poll. A `2xx` answer to a `CONNECT` request is refused with
  /// [`ErrorKind::InvalidMessage`] and the client receives `500 Internal Server Error`.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] if the server has already ended, or
  /// [`ErrorKind::InvalidMessage`] on a `2xx` answer to a `CONNECT`.
  pub fn start(
    self,
    response: Response<()>,
    length: BodyLength,
  ) -> impl Future<Output = Result<BodyWriter, Error>> + Send {
    StartPublicFuture(self.inner.start(response, length))
  }

  /// Sends an informational `1xx` response head (at most `max_interim`, neither `100` nor `101`).
  ///
  /// Nothing happens before the first poll.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] for `100`, `101`, a non-`1xx` status, or once the
  /// per-exchange interim limit has been reached, and [`ErrorKind::Closed`] if the server has
  /// ended.
  pub fn inform<'a>(
    &'a mut self,
    status: StatusCode,
    fields: &'a Fields,
  ) -> impl Future<Output = Result<(), Error>> + Send + 'a {
    self.inner.inform(status, fields)
  }

  /// Resolves when the client has given up on this exchange, or the connection is gone.
  ///
  /// Intended for `select!` around slow handler work. Once ready, subsequent calls are ready
  /// immediately.
  pub async fn peer_closed(&mut self) {
    self.inner.peer_closed().await;
  }

  /// Resets this stream with HTTP/3 error `code` without sending a response.
  ///
  /// Passing [`Code::REQUEST_REJECTED`] tells the client that the application has done nothing for
  /// this request and that it may safely send it again.
  pub fn reset(self, code: engine::Code) {
    self.inner.reset(code);
  }
}

impl fmt::Debug for Responder {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}

#[cfg(feature = "websocket")]
#[derive(Clone, Copy)]
pub(crate) enum SuggestedStatus {
  BadRequest,
  BadVersion,
  NotImplemented,
}

/// Boxed interior of [`UpgradeError`] so `Result<_, UpgradeError>` stays pointer-sized.
struct UpgradeErrorInner {
  error: Error,
  responder: Option<Responder>,
  #[cfg(feature = "websocket")]
  suggested: SuggestedStatus,
}

/// Error returned by [`Responder::upgrade`] and, with the `websocket` feature,
/// `Responder::into_websocket`.
///
/// When [`into_responder`](Self::into_responder) yields `Some`, the stream is still open and the
/// handler may answer it with an ordinary HTTP response (such as `400 Bad Request` or
/// `501 Not Implemented`). When it yields `None`, the stream or connection has already failed.
pub struct UpgradeError(Box<UpgradeErrorInner>);

impl UpgradeError {
  pub(crate) fn from_upgrade(error: Error, responder: Option<Responder>) -> Self {
    Self(Box::new(UpgradeErrorInner {
      error,
      responder,
      #[cfg(feature = "websocket")]
      suggested: SuggestedStatus::BadRequest,
    }))
  }

  #[cfg(feature = "websocket")]
  pub(crate) fn from_websocket(
    error: Error,
    responder: Option<Responder>,
    suggested: SuggestedStatus,
  ) -> Self {
    Self(Box::new(UpgradeErrorInner {
      error,
      responder,
      suggested,
    }))
  }

  /// Why the upgrade failed.
  pub fn error(&self) -> &Error {
    &self.0.error
  }

  /// Returns the [`Responder`] if the request can still be answered, or `None` if the stream or
  /// connection has failed.
  pub fn into_responder(self) -> Option<Responder> {
    self.0.responder
  }

  /// Builds a refusal response for a failed WebSocket upgrade: `501 Not Implemented` if the
  /// `:protocol` is not `websocket` (RFC 9220 §3), otherwise `400 Bad Request` with
  /// `sec-websocket-version: 13` when an unsupported or missing WebSocket version caused the
  /// failure.
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub fn suggested_response(&self) -> Response {
    match self.0.suggested {
      SuggestedStatus::NotImplemented => Response::new(StatusCode::NOT_IMPLEMENTED),
      SuggestedStatus::BadVersion => {
        let mut response = Response::new(StatusCode::BAD_REQUEST);
        let _ = response
          .head_mut()
          .fields_mut()
          .append("sec-websocket-version", "13");
        response
      }
      SuggestedStatus::BadRequest => Response::new(StatusCode::BAD_REQUEST),
    }
  }
}

impl From<UpgradeError> for Error {
  fn from(err: UpgradeError) -> Self {
    err.0.error
  }
}

impl fmt::Display for UpgradeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(&self.0.error, f)
  }
}

impl fmt::Debug for UpgradeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UpgradeError")
      .field("error", &self.0.error)
      .field("has_responder", &self.0.responder.is_some())
      .finish()
  }
}

impl StdError for UpgradeError {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    self.0.error.source()
  }
}

struct StartPublicFuture(StartFuture<Threads>);

impl Future for StartPublicFuture {
  type Output = Result<BodyWriter, Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.get_mut().0)
      .poll(cx)
      .map_ok(|inner| BodyWriter { inner })
  }
}

/// Streaming response body writer returned by [`Responder::start`].
///
/// Dropped without calling [`finish`](Self::finish), the stream is reset with
/// [`Code::INTERNAL_ERROR`] unless the response carries no body (`HEAD`, `204`, or `304`), so the
/// client never takes a truncated body for a complete one.
pub struct BodyWriter {
  inner: ServerBodyWriter<Threads>,
}

impl BodyWriter {
  /// Waits until the client has given up this response, or its connection has ended.
  ///
  /// Once ready, subsequent calls are ready immediately. Safe to cancel.
  pub async fn closed(&mut self) {
    self.inner.closed().await;
  }

  /// Queues `data`, waiting while buffered output is at or above `send_high_water`.
  ///
  /// The whole chunk is queued, or nothing is queued if cancelled while waiting. For an answer
  /// without a body (`HEAD`, `204`, or `304`), chunks are accepted and discarded without error.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] when the exchange or connection is over.
  pub async fn send(&mut self, data: impl Into<Bytes>) -> Result<(), Error> {
    self.inner.send(data).await
  }

  /// Ends the response body cleanly, optionally followed by `trailers`.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] when the exchange or connection is over.
  pub async fn finish(self, trailers: Option<&Fields>) -> Result<(), Error> {
    self.inner.finish(trailers).await
  }
}

impl fmt::Debug for BodyWriter {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BodyWriter")
      .field("slot", &self.inner.guard.key.index)
      .field("peer_gone", &self.inner.peer_gone)
      .finish_non_exhaustive()
  }
}
