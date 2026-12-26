//! Client-role commands, handle, [`ClientConnection`], and [`ClientDriver`].

use crate::{
  Options,
  driver::{
    owner::{DriverRole, Hub, Owner, Published, park_waker},
    ports::{Answer, Port, Ports, known_body},
  },
  engine::{
    Client, Engine, Inbound, RequestSettings, Stage, Stats,
    slot::{GATE_CANCELLED, GATE_CLAIMING, GATE_QUEUED},
  },
};
use agnostic_net::Net;
use fulmar_net::{Change, LazyTimer, NetStream, SharedConnection};
use fulmar_proto::{
  Body, BodyLength, BodyParts, Bytes, ConnectInfo, Error, ErrorKind, Fields, Method, OptionsError,
  Request, RequestHead, RequestOptions, Response, RetryClass, SendError, Version,
  mux::{Lock, PushError, Reply, Sharing, Threads},
  pool::Shared,
};
use std::{
  collections::VecDeque,
  fmt,
  future::Future,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
  },
  task::{Context, Poll, Waker},
  time::Instant,
};

/// Client request queued for the owner through [`Hub::inbox`].
pub(crate) struct Open<S: Sharing> {
  pub(crate) head: RequestHead,
  pub(crate) body: Bytes,
  pub(crate) trailers: Option<Fields>,
  pub(crate) options: RequestOptions,
  pub(crate) deadline: Option<Instant>,
  pub(crate) reply: S::Ref<Reply<Answer, S>>,
  pub(crate) gate: Arc<AtomicU8>,
}

impl<S: Sharing> Open<S> {
  pub(crate) fn into_request(self) -> Request {
    let body = known_body(self.body, self.trailers);
    Request::from_parts(self.head, body, self.options)
  }
}

/// Command sent from a client handle to the owner.
pub(crate) enum Command<S: Sharing> {
  Open(Box<Open<S>>),
  Cancel(S::Ref<Reply<Answer, S>>),
  Shutdown(Instant),
  HandlesGone,
}

const _: () = assert!(std::mem::size_of::<Command<Threads>>() <= 32);

impl<S: Sharing> DriverRole<S> for Client {
  type Command = Command<S>;
  type Ports = Ports<S>;

  fn enqueue_command(commands: &mut VecDeque<Self::Command>, cmd: Self::Command) {
    if let Command::Cancel(cancel_reply) = cmd {
      let target: *const Reply<Answer, S> = &*cancel_reply;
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
    handles_gone: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool {
    match cmd {
      Command::Open(open) => {
        let Open {
          head,
          body,
          trailers,
          options,
          deadline,
          reply,
          gate,
        } = *open;
        if gate.load(Ordering::Acquire) == GATE_CANCELLED {
          return true;
        }
        let is_head = head.method() == &Method::HEAD;
        let length = BodyLength::Exact(body.len() as u64);
        let end = body.is_empty() && trailers.is_none();
        let mut settings = RequestSettings::from(&options);
        if let Some(at) = deadline {
          settings = settings.with_deadline(at);
        }
        match engine.request_with_gate(now, head, length, end, settings, Some(Arc::clone(&gate))) {
          Ok(key) => {
            let body_for_engine = body.clone();
            let trailers_for_engine = trailers.clone();
            ports.insert(
              key,
              Port::new(
                key,
                reply,
                Arc::clone(&gate),
                body,
                trailers,
                options,
                is_head,
              ),
            );
            if !end {
              let mut send_failed = false;
              let mut recovered_head = None;
              if !body_for_engine.is_empty()
                && let Err((_, head)) = engine.send_for_driver(now, key, body_for_engine)
              {
                send_failed = true;
                recovered_head = head;
              }
              if !send_failed && engine.finish(now, key, trailers_for_engine).is_err() {
                send_failed = true;
                if !engine.has_pending_failure(key) {
                  recovered_head = engine.take_unencoded_head_and_reset(now, key);
                }
              }
              if send_failed
                && !engine.has_pending_failure(key)
                && let Some(port) = ports.remove(key)
              {
                // A failed send/finish without a deferred engine failure resets the stream
                // locally without queuing `Inbound::Failed`, so complete the reply and release.
                engine.release(now, key);
                if gate.load(Ordering::Acquire) != GATE_CANCELLED {
                  let class = if recovered_head.is_some() {
                    RetryClass::Unprocessed
                  } else {
                    RetryClass::Unknown
                  };
                  port.fail_immediately(
                    Error::new(ErrorKind::Internal, class),
                    recovered_head,
                    wake,
                  );
                }
              }
            }
          }
          Err(refused) => {
            let (err, head) = refused.into_parts();
            let req = Request::from_parts(head, known_body(body, trailers), options);
            if let Some(waker) = reply.put(Err(SendError::new(err, Some(Box::new(req))))) {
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
      Command::Shutdown(requested_at) => {
        fulmar_trace::debug!("client requested graceful http2 shutdown");
        engine.shutdown_at(now, requested_at);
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
    wake: &mut Vec<Waker>,
  ) -> bool {
    ports.hand_over(now, engine, wake)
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
      hub.open.store(is_open, Ordering::Release);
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
      hub.free.store(free, Ordering::Release);
    }
    if published.queued != queued {
      published.queued = queued;
      hub.queued.store(queued, Ordering::Release);
    }
  }

  fn has_unfinished(ports: &Self::Ports) -> bool {
    ports.has_unfinished()
  }

  fn is_ports_empty(ports: &Self::Ports) -> bool {
    ports.is_empty()
  }

  fn ports_len(ports: &Self::Ports) -> usize {
    ports.len()
  }

  fn fail_queued_commands(
    commands: &mut VecDeque<Self::Command>,
    shutdown_requested: bool,
    wake: &mut Vec<Waker>,
  ) {
    let kind = if shutdown_requested {
      ErrorKind::ShutDown
    } else {
      ErrorKind::Closed
    };
    while let Some(cmd) = commands.pop_front() {
      if let Command::Open(open) = cmd {
        let Open {
          head,
          body,
          trailers,
          options,
          reply,
          ..
        } = *open;
        let req = Request::from_parts(head, known_body(body, trailers), options);
        let err = Error::new(kind, RetryClass::Unprocessed);
        if let Some(waker) = reply.put(Err(SendError::new(err, Some(Box::new(req))))) {
          wake.push(waker);
        }
      }
    }
  }

  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
    panicking: bool,
    shutdown_requested: bool,
    wake: &mut Vec<Waker>,
  ) {
    ports.finish_all(panicking, wake);
    Self::fail_queued_commands(commands, shutdown_requested, wake);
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
  pub(crate) fn new<N: Net>(
    stream: NetStream<N::TcpStream>,
    options: &Options,
  ) -> Result<(Self, Owner<Client, N, S>), OptionsError> {
    options.check()?;
    let clock: fn() -> Instant = LazyTimer::<N::Runtime>::now;
    let now = clock();
    let engine = Engine::<Client, Bytes>::new(options, now)?;
    let info = if stream.info().version().is_none() {
      Arc::new((**stream.info()).clone().with_version(Version::H2))
    } else {
      Arc::clone(stream.info())
    };
    let open = engine.is_open();
    let free = engine.free_streams();
    let queued = engine.queued();
    let stats = engine.stats();

    let hub = <S::Ref<Hub<Client, S>>>::from(Hub::new(
      open,
      free,
      queued,
      options.max_queued(),
      stats,
      info,
      clock,
    ));
    let guard = <S::Ref<HandleGuard<S>>>::from(HandleGuard { hub: hub.clone() });
    let owner = Owner::new(
      engine,
      stream,
      now,
      options.timeouts().linger(),
      hub,
      Ports::new(),
      Published { open, free, queued },
    );
    Ok((Self { guard }, owner))
  }

  /// Creates the future for one request. Nothing is sent until its first poll.
  pub(crate) fn send_request(&self, request: Request) -> SendRequest<S> {
    SendRequest {
      hub: self.guard.hub.clone(),
      request: Some(request),
      reply: None,
      gate: None,
    }
  }

  #[inline]
  pub(crate) fn info(&self) -> &Arc<ConnectInfo> {
    &self.guard.hub.info
  }

  pub(crate) fn shutdown(&self) {
    let requested_at = (self.guard.hub.clock)();
    self
      .guard
      .hub
      .shutdown_requested
      .store(true, Ordering::Release);
    let _ = self
      .guard
      .hub
      .inbox
      .push(Command::Shutdown(requested_at), None);
  }

  pub(crate) fn stats(&self) -> Stats {
    self.guard.hub.stats.load()
  }

  #[inline]
  pub(crate) fn is_open(&self) -> bool {
    self.guard.hub.open.load(Ordering::Acquire)
  }

  #[inline]
  pub(crate) fn free_streams(&self) -> usize {
    self.guard.hub.free.load(Ordering::Acquire)
  }

  #[inline]
  pub(crate) fn queued(&self) -> usize {
    self.guard.hub.queued.load(Ordering::Acquire)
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

/// Request future backed by [`Hub::inbox`] and a per-request [`Reply`].
pub(crate) struct SendRequest<S: Sharing> {
  hub: S::Ref<Hub<Client, S>>,
  request: Option<Request>,
  reply: Option<S::Ref<Reply<Answer, S>>>,
  gate: Option<Arc<AtomicU8>>,
}

impl<S: Sharing> Unpin for SendRequest<S> {}

impl<S: Sharing> Future for SendRequest<S> {
  type Output = Answer;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if let Some(request) = self.request.take() {
      // 1. Refuse protocol-upgrade requests (extended CONNECT uses a separate API).
      if request.head().protocol().is_some() {
        let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed);
        return Poll::Ready(Err(SendError::new(err, Some(Box::new(request)))));
      }

      // 2. Refuse channel and source bodies until streaming bodies are supported.
      let (head, body, options) = request.into_parts();
      let (data, trailers) = match body.into_parts() {
        BodyParts::Known { data, trailers } => (data, trailers),
        other => {
          let restored = Request::from_parts(head, Body::from_source(other.into_source()), options);
          let err = Error::new(ErrorKind::Internal, RetryClass::Unprocessed);
          return Poll::Ready(Err(SendError::new(err, Some(Box::new(restored)))));
        }
      };

      // 3. Turn relative `total_timeout` into an absolute deadline on the driver's clock.
      let deadline = options
        .total_timeout()
        .and_then(|limit| (self.hub.clock)().checked_add(limit));

      // 4. Create reply with caller's waker already registered and push into inbox.
      let reply = Reply::<Answer, S>::waiting(cx.waker());
      let gate = Arc::new(AtomicU8::new(GATE_QUEUED));
      let cmd = Command::Open(Box::new(Open {
        head,
        body: data,
        trailers,
        options,
        deadline,
        reply: reply.clone(),
        gate: Arc::clone(&gate),
      }));
      match self.hub.inbox.push(cmd, Some(self.hub.max_queued)) {
        Ok(()) => {
          self.reply = Some(reply);
          self.gate = Some(gate);
          return Poll::Pending;
        }
        Err(PushError::Full(cmd)) => {
          let returned = match cmd {
            Command::Open(open) => Some(Box::new(open.into_request())),
            _ => None,
          };
          let err = Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed);
          return Poll::Ready(Err(SendError::new(err, returned)));
        }
        Err(PushError::Closed(cmd)) => {
          let returned = match cmd {
            Command::Open(open) => Some(Box::new(open.into_request())),
            _ => None,
          };
          let err = Error::new(ErrorKind::Closed, RetryClass::Unprocessed);
          return Poll::Ready(Err(SendError::new(err, returned)));
        }
      }
    }

    if let Some(reply) = &self.reply {
      match reply.poll_take(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(answer) => {
          self.reply = None;
          self.gate = None;
          Poll::Ready(answer)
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
    if let Some(gate) = self.gate.take() {
      let mut cur = gate.load(Ordering::Acquire);
      loop {
        match cur {
          GATE_QUEUED | GATE_CLAIMING => {
            match gate.compare_exchange_weak(
              cur,
              GATE_CANCELLED,
              Ordering::AcqRel,
              Ordering::Acquire,
            ) {
              Ok(_) => break,
              Err(next) => cur = next,
            }
          }
          _ => break,
        }
      }
    }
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
    let (handle, owner) = Handle::<Threads>::new::<N>(stream, options)?;
    Ok((Self { handle }, ClientDriver { owner }))
  }

  /// Resolves with the response to `request`.
  ///
  /// **Nothing is sent before the first poll.** Dropping the returned future before completion
  /// cancels the request (without transmitting anything if it is still queued, or by sending
  /// `RST_STREAM(CANCEL)` once opened).
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] carrying the original [`Request`] whenever the error is classified as
  /// [`RetryClass::Unprocessed`] and the request body was not consumed.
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
///
/// On an orderly close, the last octets sent by the client are guaranteed to be flushed and
/// closed cleanly with the peer only once this future has resolved.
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
