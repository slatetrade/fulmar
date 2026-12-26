//! Client-role commands, handle, [`ClientConnection`], and [`ClientDriver`].

use crate::{
  Options,
  driver::{
    body::{Collect, Pump, Received, ReleaseKind, make_pull_waker, make_pump},
    owner::{DriverRole, Hub, Owner, Published, park_waker},
    ports::{Answer, Outgoing, Port, Ports, ResponseAnswer, known_body},
  },
  engine::{Client, Engine, Inbound, RequestSettings, Stage, Stats, StreamKey},
};
use agnostic_net::Net;
use fulmar_net::{Change, LazyTimer, NetStream, SharedConnection};
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodyReceiver, Bytes, ConnectInfo, Error, ErrorKind, Fields, Method,
  OptionsError, Request, RequestHead, RequestOptions, Response, RetryClass, SendError, Version,
  mux::{Lock, PushError, Reply, Sharing, Threads},
  pool::Shared,
};
use std::{
  collections::VecDeque,
  fmt,
  future::Future,
  pin::Pin,
  sync::{Arc, atomic::Ordering},
  task::{Context, Poll, Waker},
  time::Instant,
};

/// Request body variant carried inside [`Open`].
pub(crate) enum OpenBody {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Channel(BodyReceiver),
  /// Channel receiver backed by a caller-polled [`Pump`]. Never restored into a [`Request`]
  /// once the [`Open`] push has been accepted.
  Pumped(BodyReceiver),
}

/// Client request queued for the owner through [`Hub::inbox`].
pub(crate) struct Open<S: Sharing> {
  pub(crate) head: RequestHead,
  pub(crate) length: BodyLength,
  pub(crate) body: OpenBody,
  pub(crate) options: RequestOptions,
  pub(crate) deadline: Option<Instant>,
  pub(crate) reply: S::Ref<Reply<Answer<S>, S>>,
}

impl<S: Sharing> Open<S> {
  pub(crate) fn into_request(self) -> Option<Request> {
    let body = match self.body {
      OpenBody::Known { data, trailers } => known_body(data, trailers),
      OpenBody::Channel(receiver) => Body::from_source(BodyParts::Channel(receiver).into_source()),
      OpenBody::Pumped(_) => return None,
    };
    Some(Request::from_parts(self.head, body, self.options))
  }
}

/// Command sent from a client handle or response body reader to the owner.
pub(crate) enum Command<S: Sharing> {
  Open(Box<Open<S>>),
  Cancel(S::Ref<Reply<Answer<S>, S>>),
  Credit(StreamKey),
  Collect(Box<Collect<S>>),
  Released(StreamKey, ReleaseKind),
  Shutdown,
  HandlesGone,
}

#[cfg(not(fulmar_loom))]
const _: () = assert!(std::mem::size_of::<Command<Threads>>() <= 32);

impl<S: Sharing> DriverRole<S> for Client {
  type Command = Command<S>;
  type Ports = Ports<S>;

  fn before_round(_engine: &mut Engine<Self, Bytes>) {}

  fn begin_cmd(_key: StreamKey) -> Option<Self::Command> {
    None
  }

  fn credit_cmd(key: StreamKey) -> Self::Command {
    Command::Credit(key)
  }

  fn collect_cmd(collect: Box<Collect<S>>) -> Self::Command {
    Command::Collect(collect)
  }

  fn into_collect(cmd: Self::Command) -> Option<Box<Collect<S>>> {
    match cmd {
      Command::Collect(collect) => Some(collect),
      _ => None,
    }
  }

  fn released_cmd(key: StreamKey, kind: ReleaseKind) -> Self::Command {
    Command::Released(key, kind)
  }

  fn enqueue_command(commands: &mut VecDeque<Self::Command>, cmd: Self::Command) {
    if let Command::Cancel(cancel_reply) = cmd {
      let target: *const Reply<Answer<S>, S> = &*cancel_reply;
      if let Some(pos) = commands.iter().position(|queued| match queued {
        Command::Open(open) => std::ptr::eq(&*open.reply, target),
        _ => false,
      }) {
        let _ = commands.remove(pos);
        return;
      }
      commands.push_back(Command::Cancel(cancel_reply));
    } else {
      commands.push_back(cmd);
    }
  }

  fn handle_command(
    cmd: Self::Command,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    ports: &mut Self::Ports,
    hub: &S::Ref<Hub<Self, S>>,
    handles_gone: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool {
    match cmd {
      Command::Open(open) => {
        let Open {
          head,
          length,
          body,
          options,
          deadline,
          reply,
        } = *open;
        let is_head = head.method() == &Method::HEAD;
        let (req_length, end) = match &body {
          OpenBody::Known { data, trailers } => (
            BodyLength::Exact(data.len() as u64),
            data.is_empty() && trailers.is_none(),
          ),
          OpenBody::Channel(_) | OpenBody::Pumped(_) => (length, false),
        };
        let mut settings = RequestSettings::from(&options);
        if let Some(at) = deadline {
          settings = settings.with_deadline(at);
        }
        match engine.request(now, head, req_length, end, settings) {
          Ok(key) => {
            let default_body_limit = ports.default_body_limit();
            match body {
              OpenBody::Known { data, trailers } => {
                let data_for_engine = data.clone();
                let trailers_for_engine = trailers.clone();
                let port = Port::new(
                  key,
                  reply,
                  Outgoing::Known { data, trailers },
                  options,
                  is_head,
                  default_body_limit,
                );
                ports.insert(key, port);
                if !end {
                  if !data_for_engine.is_empty() {
                    let _ = engine.send(now, key, data_for_engine);
                  }
                  let _ = engine.finish(now, key, trailers_for_engine);
                }
              }
              OpenBody::Channel(receiver) => {
                let waker = make_pull_waker(key, &hub.pulls);
                let port = Port::new(
                  key,
                  reply,
                  Outgoing::Channel {
                    receiver,
                    waker,
                    wants: true,
                    chunk_taken: false,
                  },
                  options,
                  is_head,
                  default_body_limit,
                );
                ports.insert(key, port);
                let _ = ports.feed(key, now, engine);
              }
              OpenBody::Pumped(receiver) => {
                let waker = make_pull_waker(key, &hub.pulls);
                let port = Port::new(
                  key,
                  reply,
                  Outgoing::Pumped {
                    receiver,
                    waker,
                    wants: true,
                  },
                  options,
                  is_head,
                  default_body_limit,
                );
                ports.insert(key, port);
                let _ = ports.feed(key, now, engine);
              }
            }
          }
          Err(refused) => {
            let (err, head) = refused.into_parts();
            let returned = match body {
              OpenBody::Known { data, trailers } => Some(Box::new(Request::from_parts(
                head,
                known_body(data, trailers),
                options,
              ))),
              OpenBody::Channel(receiver) => Some(Box::new(Request::from_parts(
                head,
                Body::from_source(BodyParts::Channel(receiver).into_source()),
                options,
              ))),
              OpenBody::Pumped(_) => None,
            };
            if let Some(waker) = reply.put(Err(SendError::new(err, returned))) {
              wake.push(waker);
            }
          }
        }
        true
      }
      Command::Cancel(reply) => {
        if let Some(port) = ports.remove_by_reply(&reply) {
          engine.release(now, port.key());
          if *handles_gone
            && ports.is_empty()
            && matches!(engine.stage(), Stage::Handshake | Stage::Open)
          {
            engine.shutdown(now);
          }
        }
        true
      }
      Command::Credit(key) => {
        ports.handle_credit(key, now, engine);
        true
      }
      Command::Collect(collect) => {
        ports.handle_collect(*collect, now, engine, wake);
        true
      }
      Command::Released(key, kind) => {
        ports.handle_released(key, kind, now, engine);
        if *handles_gone
          && ports.is_empty()
          && matches!(engine.stage(), Stage::Handshake | Stage::Open)
        {
          engine.shutdown(now);
        }
        true
      }
      Command::Shutdown => {
        fulmar_trace::debug!("client requested graceful http2 shutdown");
        engine.shutdown(now);
        true
      }
      Command::HandlesGone => {
        *handles_gone = true;
        if ports.is_empty() && matches!(engine.stage(), Stage::Handshake | Stage::Open) {
          fulmar_trace::debug!("all client handles dropped while idle; shutting down");
          engine.shutdown(now);
        }
        true
      }
    }
  }

  fn has_open_receivers(ports: &Self::Ports) -> bool {
    ports.has_open_receivers()
  }

  fn feed(
    ports: &mut Self::Ports,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    _wake: &mut Vec<Waker>,
  ) -> bool {
    ports.feed(key, now, engine)
  }

  fn on_hungry(
    ports: &mut Self::Ports,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    _wake: &mut Vec<Waker>,
  ) -> bool {
    ports.on_hungry(key, now, engine)
  }

  fn retire_flushed(
    ports: &mut Self::Ports,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
  ) -> bool {
    ports.retire_flushed(now, engine)
  }

  fn on_item(ports: &mut Self::Ports, item: Inbound<'_>, info: &Arc<ConnectInfo>) {
    ports.on_item(item, info);
  }

  fn apply_notes(ports: &mut Self::Ports, now: Instant, engine: &mut Engine<Self, Bytes>) {
    ports.apply_notes(now, engine);
  }

  fn hand_over(
    ports: &mut Self::Ports,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    hub: &S::Ref<Hub<Self, S>>,
    was_low: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool {
    ports.hand_over(now, engine, hub, was_low, wake)
  }

  fn publish_hub(
    engine: &Engine<Self, Bytes>,
    hub: &Hub<Self, S>,
    published: &mut Published,
    wake: &mut Vec<Waker>,
  ) {
    let is_open = engine.is_open();
    let free = engine.free_streams();
    let queued = engine.queued();

    if published.open != is_open {
      published.open = is_open;
      hub.open.store(is_open, Ordering::Relaxed);
      if !is_open {
        let janitor = hub.change.with(|told| {
          if told.state == Change::Open {
            told.state = Change::NotOpen;
            told.waker.take()
          } else {
            None
          }
        });
        if let Some(waker) = janitor {
          wake.push(waker);
        }
      }
    }
    if published.free != free {
      published.free = free;
      hub.free.store(free, Ordering::Relaxed);
    }
    if published.queued != queued {
      published.queued = queued;
      hub.queued.store(queued, Ordering::Relaxed);
    }
  }

  fn has_ready(_ports: &Self::Ports) -> bool {
    false
  }

  fn has_unfinished(ports: &Self::Ports, _engine: &Engine<Self, Bytes>) -> bool {
    ports.has_unfinished()
  }

  fn is_ports_empty(ports: &Self::Ports) -> bool {
    ports.is_empty()
  }

  fn ports_len(ports: &Self::Ports) -> usize {
    ports.len()
  }

  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
    hub: &S::Ref<Hub<Self, S>>,
    conn_error: Option<&Error>,
    panicking: bool,
    wake: &mut Vec<Waker>,
  ) {
    while let Some(cmd) = commands.pop_front() {
      match cmd {
        Command::Open(open) => {
          let reply = open.reply.clone();
          let returned = open.into_request().map(Box::new);
          let err = closed_error(hub);
          if let Some(waker) = reply.put(Err(SendError::new(err, returned))) {
            wake.push(waker);
          }
        }
        Command::Collect(collect) => {
          ports.finish_collect(*collect, conn_error, panicking, wake);
        }
        Command::Cancel(_)
        | Command::Credit(_)
        | Command::Released(_, _)
        | Command::Shutdown
        | Command::HandlesGone => {}
      }
    }
    ports.finish_all(hub, conn_error, panicking, wake);
  }
}

/// Builds the error for a request refused after the client inbox has closed, preserving any
/// refusal reason recorded by the engine (such as a peer `GOAWAY` error code).
fn closed_error<S: Sharing>(hub: &Hub<Client, S>) -> Error {
  match hub.change.with(|told| told.refuse) {
    Some(fault) => Error::from(fault),
    None => Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
  }
}

/// Sentinel held exclusively by client handles; its drop notifies the owner that all handles are gone.
struct HandleGuard<S: Sharing> {
  hub: S::Ref<Hub<Client, S>>,
}

impl<S: Sharing> Drop for HandleGuard<S> {
  fn drop(&mut self) {
    let _ = self.hub.inbox.push(Command::HandlesGone, None);
  }
}

/// Generic internal client handle parameterized by [`Sharing`] so tests can inject counting locks.
pub(crate) struct Handle<S: Sharing> {
  guard: S::Ref<HandleGuard<S>>,
}

impl<S: Sharing> Clone for Handle<S> {
  fn clone(&self) -> Self {
    Self {
      guard: self.guard.clone(),
    }
  }
}

impl<S: Sharing> Handle<S> {
  /// Constructs a handle and matching owner over `stream` using `options`.
  #[cfg(test)]
  pub(crate) fn new<N: Net>(
    stream: NetStream<N::TcpStream>,
    options: &Options,
  ) -> Result<(Self, Owner<Client, N, S>), OptionsError> {
    options.check()?;
    Ok(Self::new_checked::<N>(stream, options))
  }

  /// Constructs a handle and matching owner over `stream` using options that have already passed
  /// [`Options::check`].
  pub(crate) fn new_checked<N: Net>(
    stream: NetStream<N::TcpStream>,
    options: &Options,
  ) -> (Self, Owner<Client, N, S>) {
    let clock: fn() -> Instant = LazyTimer::<N::Runtime>::now;
    let now = clock();
    let engine = Engine::<Client, Bytes>::new_checked(options, now);
    let info = if stream.info().version().is_none() {
      Arc::new((**stream.info()).clone().with_version(Version::H2))
    } else {
      Arc::clone(stream.info())
    };
    let published = Published {
      open: engine.is_open(),
      free: engine.free_streams(),
      queued: engine.queued(),
    };
    let stats = engine.stats();

    let hub = <S::Ref<Hub<Client, S>>>::from(Hub::new(
      published,
      options.max_queued(),
      options.limits().send_high_water(),
      stats,
      info,
      clock,
    ));
    let guard = <S::Ref<HandleGuard<S>>>::from(HandleGuard { hub: hub.clone() });
    let ports = Ports::new(options.stream_window(), options.timeouts().body());
    let owner = Owner::new(engine, stream, now, hub, ports, published);
    (Self { guard }, owner)
  }

  /// Creates the future for one request. Nothing is sent until its first poll.
  pub(crate) fn send_request(&self, request: Request) -> SendRequest<S> {
    SendRequest {
      hub: self.guard.hub.clone(),
      request: Some(request),
      reply: None,
      pump: None,
    }
  }

  #[inline]
  pub(crate) fn info(&self) -> &Arc<ConnectInfo> {
    &self.guard.hub.info
  }

  pub(crate) fn shutdown(&self) {
    let _ = self.guard.hub.inbox.push(Command::Shutdown, None);
  }

  pub(crate) fn stats(&self) -> Stats {
    self.guard.hub.stats.load()
  }

  #[inline]
  pub(crate) fn is_open(&self) -> bool {
    self.guard.hub.open.load(Ordering::Relaxed)
  }

  #[inline]
  pub(crate) fn free_streams(&self) -> usize {
    self.guard.hub.free.load(Ordering::Relaxed)
  }

  #[inline]
  pub(crate) fn queued(&self) -> usize {
    self.guard.hub.queued.load(Ordering::Relaxed)
  }

  pub(crate) fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    let (res, replaced) = self.guard.hub.change.with(|told| {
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
}

/// Request future backed by [`Hub::inbox`], a per-request [`Reply`], and an optional
/// caller-polled request body [`Pump`].
pub(crate) struct SendRequest<S: Sharing> {
  hub: S::Ref<Hub<Client, S>>,
  request: Option<Request>,
  reply: Option<S::Ref<Reply<Answer<S>, S>>>,
  pump: Option<Pump>,
}

impl<S: Sharing> Unpin for SendRequest<S> {}

impl<S: Sharing> Future for SendRequest<S>
where
  Received<Client, S>: Send,
{
  type Output = Result<Response, SendError>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if let Some(request) = self.request.take() {
      // 1. Refuse protocol-upgrade requests (extended CONNECT uses a separate API).
      if request.head().protocol().is_some() {
        let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed);
        return Poll::Ready(Err(SendError::new(err, Some(Box::new(request)))));
      }

      // 2. Inspect body length before splitting into known, channel, or caller-pumped source.
      let length = request.body().length();
      let (head, body, options) = request.into_parts();
      let (open_body, pending_source) = match body.into_parts() {
        BodyParts::Known { data, trailers } => (OpenBody::Known { data, trailers }, None),
        BodyParts::Channel(receiver) => (OpenBody::Channel(receiver), None),
        other => {
          let source = other.into_source();
          let (sender, ch_body) = Body::channel(self.hub.send_high_water);
          let BodyParts::Channel(receiver) = ch_body.into_parts() else {
            let restored = Request::from_parts(head, Body::from_source(source), options);
            let err = Error::new(ErrorKind::Internal, RetryClass::Unprocessed);
            return Poll::Ready(Err(SendError::new(err, Some(Box::new(restored)))));
          };
          (OpenBody::Pumped(receiver), Some((sender, source)))
        }
      };

      // 3. Turn relative `total_timeout` into an absolute deadline on the driver's clock.
      let deadline = options
        .total_timeout()
        .and_then(|limit| (self.hub.clock)().checked_add(limit));

      // 4. Create reply with caller's waker already registered and push into inbox.
      let reply = Reply::<Answer<S>, S>::waiting(cx.waker());
      let cmd = Command::Open(Box::new(Open {
        head,
        length,
        body: open_body,
        options,
        deadline,
        reply: reply.clone(),
      }));
      match self.hub.inbox.push(cmd, Some(self.hub.max_queued)) {
        Ok(()) => {
          self.reply = Some(reply);
          if let Some((sender, source)) = pending_source {
            let mut pump = make_pump(source, sender);
            if pump.as_mut().poll(cx).is_pending() {
              self.pump = Some(pump);
            }
          }
          return Poll::Pending;
        }
        Err(err) => {
          let (err, cmd) = match err {
            PushError::Full(cmd) => (
              Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed),
              cmd,
            ),
            PushError::Closed(cmd) => (closed_error(&self.hub), cmd),
          };
          let returned = match (cmd, pending_source) {
            (Command::Open(open), Some((_sender, source))) => {
              // Drop the unused channel endpoints and restore the caller's source untouched.
              let Open { head, options, .. } = *open;
              Some(Box::new(Request::from_parts(
                head,
                Body::from_source(source),
                options,
              )))
            }
            (Command::Open(open), None) => open.into_request().map(Box::new),
            _ => None,
          };
          return Poll::Ready(Err(SendError::new(err, returned)));
        }
      }
    }

    if let Some(pump) = self.pump.as_mut()
      && pump.as_mut().poll(cx).is_ready()
    {
      self.pump = None;
    }

    if let Some(reply) = &self.reply {
      match reply.poll_take(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(ResponseAnswer::Inline { response, key })) => {
          self.reply = None;
          if self.pump.take().is_some() {
            let _ = self
              .hub
              .inbox
              .push(Command::Released(key, ReleaseKind::Cut), None);
          }
          Poll::Ready(Ok(response))
        }
        Poll::Ready(Ok(ResponseAnswer::Streamed {
          head,
          info,
          mut received,
        })) => {
          self.reply = None;
          received.attach_pump(self.pump.take());
          let body = Body::from_source(received);
          Poll::Ready(Ok(Response::from_parts(head, body, Some(info))))
        }
        Poll::Ready(Err(send_err)) => {
          self.reply = None;
          self.pump = None;
          Poll::Ready(Err(send_err))
        }
      }
    } else {
      let err = Error::new(ErrorKind::Closed, RetryClass::Unprocessed);
      Poll::Ready(Err(SendError::new(err, None)))
    }
  }
}

impl<S: Sharing> Drop for SendRequest<S> {
  fn drop(&mut self) {
    self.pump = None;
    if let Some(reply) = self.reply.take() {
      if let Some(answer) = reply.give_up() {
        drop(answer);
      } else {
        let _ = self.hub.inbox.push(Command::Cancel(reply), None);
      }
    }
  }
}

/// A connection that many requests share. It is a handle: [`ClientDriver`] does the work.
///
/// Cloning is cheap and shares the same underlying HTTP/2 connection. Once the last handle
/// is dropped and no open exchange remains, the driver sends `GOAWAY`, closes the stream,
/// and finishes.
#[derive(Clone)]
pub struct ClientConnection {
  handle: Handle<Threads>,
}

impl ClientConnection {
  /// Creates a new client connection handle and its [`ClientDriver`] over `stream`.
  ///
  /// Performs no I/O and spawns no task. The [`ConnectInfo`] returned by [`info`](Self::info)
  /// and attached to every response carries [`Version::H2`] when `stream` had no negotiated
  /// version.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `options` fails validation.
  pub fn new<N: Net>(
    stream: NetStream<N::TcpStream>,
    options: &Options,
  ) -> Result<(Self, ClientDriver<N>), OptionsError> {
    options.check()?;
    Ok(Self::new_checked::<N>(stream, options))
  }

  /// Creates a client connection handle and driver from options that have already passed
  /// [`Options::check`].
  pub(crate) fn new_checked<N: Net>(
    stream: NetStream<N::TcpStream>,
    options: &Options,
  ) -> (Self, ClientDriver<N>) {
    let (handle, owner) = Handle::<Threads>::new_checked::<N>(stream, options);
    (Self { handle }, ClientDriver { owner })
  }

  /// Resolves with the response's head.
  ///
  /// **Nothing is sent before the first poll.** A caller that keeps this future unpolled and
  /// waits for something else — for example, for room in the
  /// [`BodySender`](fulmar_proto::BodySender) of this very request — waits forever. Poll both,
  /// or spawn one of them.
  ///
  /// **A body from [`Body::channel`] moves by itself** once queued. A
  /// [`BodySource`](fulmar_proto::BodySource) moves only while this future or the response's
  /// body is polled.
  ///
  /// Dropping the returned future before completion cancels the request (without transmitting
  /// anything if it is still queued, or by sending `RST_STREAM(CANCEL)` once opened). A
  /// request with [`Request::with_upgrade`] is refused with [`ErrorKind::InvalidMessage`].
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] carrying the original [`Request`] whenever the error is classified as
  /// [`RetryClass::Unprocessed`] and no chunk was taken from the request body (a
  /// [`BodySource`](fulmar_proto::BodySource) comes back only if the queue refused the push).
  pub async fn send_request(&self, request: Request) -> Result<Response, SendError> {
    self.handle.send_request(request).await
  }

  /// Connection metadata shared with every response delivered over this connection.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    self.handle.info()
  }

  /// Starts graceful shutdown: no new requests are accepted from now on.
  ///
  /// Requests already open continue for at most the configured `drain` timeout; requests
  /// waiting in the queue fail with [`ErrorKind::ShutDown`].
  pub fn shutdown(&self) {
    self.handle.shutdown();
  }

  /// Latest connection statistics published by the driver when it last parked.
  pub fn stats(&self) -> Stats {
    self.handle.stats()
  }
}

impl fmt::Debug for ClientConnection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientConnection")
      .field("open", &self.handle.is_open())
      .field("free_streams", &self.handle.free_streams())
      .field("queued", &self.handle.queued())
      .field("info", self.handle.info())
      .finish()
  }
}

impl Shared for ClientConnection {
  fn version(&self) -> Version {
    Version::H2
  }

  fn is_open(&self) -> bool {
    self.handle.is_open()
  }

  fn free_streams(&self) -> usize {
    self.handle.free_streams()
  }

  fn queued(&self) -> usize {
    self.handle.queued()
  }
}

impl SharedConnection for ClientConnection {
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change> {
    self.handle.poll_change(cx)
  }
}

/// The owner task driving a [`ClientConnection`].
///
/// Somebody must spawn or poll this future, or nothing moves. Resolves to `Ok(())` when the
/// connection ended by [`ClientConnection::shutdown`], `idle` timeout, dropping the last
/// handle, or the transport ending while no request was open. Otherwise resolves to the
/// [`Error`] that ended the connection.
#[must_use = "a ClientDriver does nothing unless polled or spawned"]
pub struct ClientDriver<N: Net> {
  owner: Owner<Client, N, Threads>,
}

impl<N: Net> Future for ClientDriver<N> {
  type Output = Result<(), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    self.get_mut().owner.poll(cx)
  }
}

impl<N: Net> fmt::Debug for ClientDriver<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientDriver")
      .field("owner", &self.owner)
      .finish()
  }
}
