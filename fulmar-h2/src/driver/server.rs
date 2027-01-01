//! Server-role commands, port table, [`ServerConnection`], [`Exchange`], [`Responder`], and
//! [`BodyWriter`].

use crate::{
  Options, Reason,
  driver::{
    body::{
      Collect, CollectAnswer, Received, ReleaseKind, make_pull_waker, pump_source_to_sender,
      refused_collect,
    },
    credit::{self, EngineCredit},
    owner::{DriverRole, Hub, Owner, OwnerParts, Published},
    ports::{empty, is_over, known_body, parse_content_length},
    tunnel::{OutboundCell, Tunnel, TunnelInner},
  },
  engine::{BodyRule, Engine, Fault, Inbound, SendRefused, Server, Stage, Stats, StreamKey},
};
use agnostic_net::Net;
use fulmar_net::{LazyTimer, NetStream};
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodyReceiver, BodySender, BodySource, Bytes, ConnectInfo, Error,
  ErrorKind, Fields, Limit, Method, OptionsError, Phase, Request, RequestHead, RequestOptions,
  Response, ResponseHead, RetryClass, Scheme, StatusCode, Version, Wait, date,
  mux::{Flag, InboundCell, Reply, Sharing, Threads},
};
use std::{
  collections::VecDeque,
  error::Error as StdError,
  fmt,
  future::{Future, poll_fn},
  hash::{BuildHasher, RandomState},
  mem,
  pin::pin,
  sync::Arc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

/// Upper bound on an inline request body that travels with its head without an [`InboundCell`].
const INLINE_BODY_LIMIT: usize = 16 * 1024;

/// Pieces below this size are joined into one chunk in the port before being pushed to a cell.
const JOINED_CHUNK_SIZE: usize = 4 * 1024;

/// Extra capacity reserved on joined buffers so `Bytes::from(Vec<u8>)` needs no second allocation.
const PACKVEC_HEADER_ROOM: usize = 64;

/// Maximum omitted response body octets drained from one stream in one owner round.
const OMIT_ROUND_BYTES: usize = 32 * 1024;

/// Maximum omitted response body pieces drained from one stream in one owner round.
const OMIT_ROUND_PIECES: usize = 64;

/// Takes off up to 10 % of `max_age` at random so many connections do not end together.
fn jitter_max_age(max_age: Duration) -> Duration {
  let total_nanos = max_age.as_nanos();
  let max_take = total_nanos.checked_div(10).unwrap_or(0);
  if max_take == 0 {
    return max_age;
  }
  let span = max_take.saturating_add(1);
  let sample = u128::from(RandomState::new().hash_one(0u64));
  let take = sample.checked_rem(span).unwrap_or(0);
  let keep = total_nanos.saturating_sub(take);
  let secs = u64::try_from(keep.checked_div(1_000_000_000).unwrap_or(0)).unwrap_or(u64::MAX);
  let nanos = u32::try_from(keep.checked_rem(1_000_000_000).unwrap_or(0)).unwrap_or(0);
  Duration::new(secs, nanos)
}

/// Response body variant carried inside [`RespondCmd`].
pub(crate) enum RespondBody {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Channel(BodyReceiver),
  Omitted,
}

/// Boxed payload for [`ServerCommand::Respond`].
pub(crate) struct RespondCmd {
  key: StreamKey,
  head: ResponseHead,
  length: BodyLength,
  body: RespondBody,
  writer_held: bool,
}

/// Boxed payload for [`ServerCommand::Inform`].
pub(crate) struct InformCmd {
  key: StreamKey,
  head: ResponseHead,
}

/// Boxed payload for [`ServerCommand::SetLimit`].
pub(crate) struct SetLimitCmd {
  key: StreamKey,
  wait: Wait,
  limit: Option<Duration>,
}

/// Boxed payload for [`ServerCommand::SetMaxBody`].
pub(crate) struct SetMaxBodyCmd {
  key: StreamKey,
  octets: Option<u64>,
}

/// Boxed payload for [`ServerCommand::Upgrade`].
pub(crate) struct UpgradeCmd<S: Sharing> {
  key: StreamKey,
  head: ResponseHead,
  outbound: S::Ref<OutboundCell<S>>,
}

/// Command sent from a server exchange, responder, tunnel, or request body reader to the owner.
pub(crate) enum ServerCommand<S: Sharing> {
  Respond(Box<RespondCmd>),
  Upgrade(Box<UpgradeCmd<S>>),
  Inform(Box<InformCmd>),
  Reset(StreamKey, Reason),
  WriterReleased(StreamKey, ReleaseKind),
  SetLimit(Box<SetLimitCmd>),
  SetMaxBody(Box<SetMaxBodyCmd>),
  Begin(StreamKey),
  /// A body that was handed over whole is longer than its limit, and the reader has been told.
  TooLong(StreamKey),
  Watch(StreamKey, S::Ref<Reply<(), S>>),
  Unanswered(StreamKey),
  Credit(StreamKey),
  Collect(Box<Collect<S>>),
  Wrote(StreamKey),
  Released(StreamKey, ReleaseKind),
}

#[cfg(not(fulmar_loom))]
const _: () = assert!(std::mem::size_of::<ServerCommand<Threads>>() <= 32);

/// Active owner-side collector gathering a request body into a single vector.
struct Collecting<S: Sharing> {
  buf: Vec<u8>,
  limit: usize,
  reply: S::Ref<Reply<CollectAnswer, S>>,
  started: Instant,
}

/// Outbound response body or tunnel write state owned by one live server port.
enum ServerOutgoing<S: Sharing> {
  None,
  Channel {
    receiver: BodyReceiver,
    waker: Waker,
    wants: bool,
    omit: bool,
  },
  Tunnel {
    cell: S::Ref<OutboundCell<S>>,
    wants: bool,
  },
}

impl<S: Sharing> ServerOutgoing<S> {
  #[inline]
  const fn has_receiver(&self) -> bool {
    matches!(self, Self::Channel { .. })
  }

  fn receiver_mut(&mut self) -> Option<(&mut BodyReceiver, &Waker, &mut bool)> {
    match self {
      Self::Channel {
        receiver,
        waker,
        wants,
        ..
      } => Some((receiver, waker, wants)),
      Self::None | Self::Tunnel { .. } => None,
    }
  }

  fn set_wants(&mut self, value: bool) {
    if let Self::Channel { wants, .. } | Self::Tunnel { wants, .. } = self {
      *wants = value;
    }
  }
}

/// State held by the owner for one live server exchange or tunnel.
pub(crate) struct ServerPort<S: Sharing> {
  key: StreamKey,
  head: Option<RequestHead>,
  is_connect: bool,
  is_tunnel: bool,
  fail_outbound: bool,
  expects_continue: bool,
  announced_len: Option<u64>,
  max_body: Option<u64>,
  body_limit: Option<Duration>,
  arrived: VecDeque<Bytes>,
  arrived_small: Vec<u8>,
  arrived_bytes: usize,
  cell: Option<S::Ref<InboundCell<S>>>,
  in_cell: usize,
  cell_ended: bool,
  end: Option<Result<Option<Fields>, Error>>,
  recv_ended: bool,
  saw_data: bool,
  begun: bool,
  collecting: Option<Collecting<S>>,
  watch: Option<S::Ref<Reply<(), S>>>,
  broken: Option<StatusCode>,
  peer_failed: bool,
  in_ready: bool,
  responder_held: bool,
  responded: bool,
  send_ended: bool,
  reads: bool,
  writes: bool,
  outgoing: ServerOutgoing<S>,
  received_in_call: usize,
  in_news: bool,
  in_consumed: bool,
  in_late: bool,
  needs_stop_reading: bool,
}

impl<S: Sharing> ServerPort<S> {
  fn new(
    key: StreamKey,
    head: RequestHead,
    is_end: bool,
    expects_continue: bool,
    max_body: Option<u64>,
    body_limit: Option<Duration>,
  ) -> Self {
    let is_connect = head.method() == &Method::CONNECT;
    let announced_len = if is_connect {
      None
    } else {
      parse_content_length(head.fields().get("content-length"))
    };
    Self {
      key,
      head: Some(head),
      is_connect,
      is_tunnel: false,
      fail_outbound: false,
      expects_continue,
      announced_len,
      max_body,
      body_limit,
      arrived: VecDeque::new(),
      arrived_small: Vec::new(),
      arrived_bytes: 0,
      cell: None,
      in_cell: 0,
      cell_ended: false,
      end: is_end.then_some(Ok(None)),
      recv_ended: is_end,
      saw_data: false,
      begun: false,
      collecting: None,
      watch: None,
      broken: None,
      peer_failed: false,
      in_ready: false,
      responder_held: false,
      responded: false,
      send_ended: false,
      reads: false,
      writes: false,
      outgoing: ServerOutgoing::None,
      received_in_call: 0,
      in_news: false,
      in_consumed: false,
      in_late: false,
      needs_stop_reading: false,
    }
  }

  #[inline]
  fn arrived_is_empty(&self) -> bool {
    self.arrived.is_empty() && self.arrived_small.is_empty()
  }

  fn flush_small(&mut self) {
    if !self.arrived_small.is_empty() {
      let chunk = Bytes::from(mem::take(&mut self.arrived_small));
      self.arrived.push_back(chunk);
    }
  }

  /// Copies `payload` once into `arrived`, joining pieces below 4 KiB into one chunk.
  fn push_arrived(&mut self, payload: &[u8]) {
    if payload.is_empty() {
      return;
    }
    self.arrived_bytes = self.arrived_bytes.saturating_add(payload.len());
    if payload.len() >= JOINED_CHUNK_SIZE {
      self.flush_small();
      self.arrived.push_back(Bytes::copy_from_slice(payload));
    } else {
      self
        .arrived_small
        .reserve(payload.len().saturating_add(PACKVEC_HEADER_ROOM));
      self.arrived_small.extend_from_slice(payload);
      if self.arrived_small.len() >= JOINED_CHUNK_SIZE {
        self.flush_small();
      }
    }
  }

  /// Consumes all arrived bytes into one [`Bytes`] handle for inline request delivery.
  fn take_arrived_single(&mut self) -> Bytes {
    let total = mem::take(&mut self.arrived_bytes);
    if total == 0 {
      self.arrived.clear();
      self.arrived_small.clear();
      return Bytes::new();
    }
    if self.arrived.is_empty() {
      return Bytes::from(mem::take(&mut self.arrived_small));
    }
    self.flush_small();
    if self.arrived.len() == 1
      && let Some(only) = self.arrived.pop_front()
    {
      return only;
    }
    let mut joined = Vec::with_capacity(total.saturating_add(PACKVEC_HEADER_ROOM));
    for chunk in self.arrived.drain(..) {
      joined.extend_from_slice(&chunk);
    }
    Bytes::from(joined)
  }

  fn clear_arrived(&mut self) {
    self.arrived.clear();
    self.arrived_small.clear();
    self.arrived_bytes = 0;
  }

  /// Whether this exchange lacks its answer and nothing else: nobody reads its body, writes to it
  /// or has still to be given the request.
  #[inline]
  const fn lacks_answer_only(&self) -> bool {
    !self.responded
      && !self.peer_failed
      && !self.is_connect
      && !self.reads
      && !self.writes
      && !self.in_ready
      && self.cell.is_none()
  }

  /// Whether the application no longer holds any handle (request in list, responder, writer, or body).
  #[inline]
  const fn can_retire(&self) -> bool {
    !self.in_ready && !self.responder_held && !self.writes && !self.reads
  }
}

/// Slot-indexed collection of live server ports beside the engine.
pub(crate) struct ServerPorts<S: Sharing> {
  slots: Vec<Option<ServerPort<S>>>,
  live: usize,
  open_receivers: usize,
  ready: VecDeque<StreamKey>,
  max_concurrent: usize,
  stream_window: usize,
  tell_at: usize,
  default_body_limit: Option<Duration>,
  default_max_body: Option<u64>,
  max_interim: u32,
  news_keys: Vec<StreamKey>,
  refused_keys: Vec<StreamKey>,
  consumed_keys: Vec<StreamKey>,
  late_keys: Vec<StreamKey>,
  stop_reading_keys: Vec<StreamKey>,
}

impl<S: Sharing> ServerPorts<S> {
  pub(crate) fn new(
    stream_window: u32,
    default_body_limit: Option<Duration>,
    default_max_body: Option<u64>,
    max_interim: u32,
    max_concurrent: u32,
  ) -> Self {
    let win = stream_window as usize;
    let tell_at = win.checked_div(4).unwrap_or(1).max(1);
    Self {
      slots: Vec::new(),
      live: 0,
      open_receivers: 0,
      ready: VecDeque::new(),
      max_concurrent: max_concurrent as usize,
      stream_window: win,
      tell_at,
      default_body_limit,
      default_max_body,
      max_interim,
      news_keys: Vec::new(),
      refused_keys: Vec::new(),
      consumed_keys: Vec::new(),
      late_keys: Vec::new(),
      stop_reading_keys: Vec::new(),
    }
  }

  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.live
  }

  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.live == 0
  }

  #[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
  pub(crate) fn slots_capacity(&self) -> usize {
    self.slots.capacity()
  }

  #[inline]
  pub(crate) fn has_ready(&self) -> bool {
    self.ready.iter().any(|&key| {
      usize::try_from(key.index())
        .ok()
        .and_then(|idx| self.slots.get(idx))
        .and_then(Option::as_ref)
        .is_some_and(|port| port.key == key && !port.peer_failed && port.head.is_some())
    })
  }

  #[inline]
  pub(crate) fn has_open_receivers(&self) -> bool {
    self.open_receivers > 0
  }

  fn insert(&mut self, key: StreamKey, port: ServerPort<S>) {
    let Ok(idx) = usize::try_from(key.index()) else {
      return;
    };
    if idx >= self.slots.len() {
      self.slots.resize_with(idx.saturating_add(1), || None);
    }
    if let Some(slot) = self.slots.get_mut(idx) {
      if let Some(old) = slot.as_ref() {
        if old.outgoing.has_receiver() {
          self.open_receivers = self.open_receivers.saturating_sub(1);
        }
      } else {
        self.live = self.live.saturating_add(1);
      }
      if port.outgoing.has_receiver() {
        self.open_receivers = self.open_receivers.saturating_add(1);
      }
      *slot = Some(port);
    }
  }

  /// Drops the port of `key` where it lies.
  fn remove(&mut self, key: StreamKey) {
    let Some(slot) = usize::try_from(key.index())
      .ok()
      .and_then(|idx| self.slots.get_mut(idx))
    else {
      return;
    };
    let Some(port) = slot.as_ref().filter(|port| port.key == key) else {
      return;
    };
    if port.outgoing.has_receiver() {
      self.open_receivers = self.open_receivers.saturating_sub(1);
    }
    *slot = None;
    self.live = self.live.saturating_sub(1);
    if self.live == 0 {
      self.slots.clear();
    }
  }

  fn remove_from_ready(&mut self, key: StreamKey) {
    if let Some(pos) = self.ready.iter().position(|&k| k == key) {
      let _ = self.ready.remove(pos);
    }
  }

  fn drop_outgoing_on(port: &mut ServerPort<S>, open_receivers: &mut usize) {
    if port.outgoing.has_receiver() {
      *open_receivers = open_receivers.saturating_sub(1);
    }
    port.outgoing = ServerOutgoing::None;
    port.writes = false;
  }

  fn drop_port_outgoing(&mut self, key: StreamKey) {
    if let Some(port) = Self::slot_mut(&mut self.slots, key) {
      Self::drop_outgoing_on(port, &mut self.open_receivers);
    }
  }

  fn fail_tunnel_outgoing(&mut self, key: StreamKey, wake: &mut Vec<Waker>) {
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      return;
    };
    port.fail_outbound = false;
    if let ServerOutgoing::Tunnel { cell, .. } =
      mem::replace(&mut port.outgoing, ServerOutgoing::None)
    {
      port.writes = false;
      if let Some(waker) = cell.fail() {
        wake.push(waker);
      }
    }
  }

  fn take_outgoing_trailers_and_drop(&mut self, key: StreamKey) -> Option<Fields> {
    let port = Self::slot_mut(&mut self.slots, key)?;
    if port.outgoing.has_receiver() {
      self.open_receivers = self.open_receivers.saturating_sub(1);
    }
    port.writes = false;
    let mut outgoing = mem::replace(&mut port.outgoing, ServerOutgoing::None);
    match &mut outgoing {
      ServerOutgoing::Channel { receiver, .. } => receiver.trailers(),
      ServerOutgoing::None | ServerOutgoing::Tunnel { .. } => None,
    }
  }

  fn mark_port_news(port: &mut ServerPort<S>, news_keys: &mut Vec<StreamKey>) {
    if !port.in_news {
      port.in_news = true;
      news_keys.push(port.key);
    }
  }

  fn mark_news(&mut self, key: StreamKey) {
    if let Some(port) = Self::slot_mut(&mut self.slots, key) {
      Self::mark_port_news(port, &mut self.news_keys);
    }
  }

  fn try_retire(&mut self, key: StreamKey, now: Instant, engine: &mut Engine<Server, Bytes>) {
    let can = usize::try_from(key.index())
      .ok()
      .and_then(|idx| self.slots.get(idx))
      .and_then(Option::as_ref)
      .is_some_and(|port| port.key == key && port.can_retire());
    if can {
      self.remove(key);
      engine.release(now, key);
    }
  }

  /// Fails any active inbound body reader or collector on `key` with `Closed` (used when the
  /// server resets the stream locally, for example after `Responder::reset` or a cut `BodyWriter`).
  fn fail_inbound_locally(&mut self, key: StreamKey, wake: &mut Vec<Waker>) {
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      return;
    };
    port.clear_arrived();
    port.recv_ended = true;
    let err = Error::new(ErrorKind::Closed, RetryClass::Unknown);
    if let Some(collecting) = port.collecting.take()
      && let Some(waker) = collecting.reply.put(Err(err.clone()))
    {
      wake.push(waker);
    }
    if let Some(cell) = port.cell.as_ref()
      && !port.cell_ended
    {
      port.cell_ended = true;
      if let Some(waker) = cell.end(Err(err)) {
        wake.push(waker);
      }
    }
  }

  /// Marks the response complete: detaches an unread request body (if nobody has begun reading)
  /// with `Closed`, tells the engine to stop reading it, and releases the slot if nothing else is
  /// held by the application.
  fn on_answer_whole(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    let mut should_stop_reading = false;
    if let Some(port) = Self::slot_mut(&mut self.slots, key) {
      port.send_ended = true;
      if !port.begun && port.cell.is_some() {
        port.clear_arrived();
        port.recv_ended = true;
        if let Some(cell) = port.cell.take()
          && !port.cell_ended
        {
          port.cell_ended = true;
          if let Some(waker) = cell.end(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))) {
            wake.push(waker);
          }
        }
        port.reads = false;
        should_stop_reading = true;
      }
    }
    if should_stop_reading {
      engine.stop_reading(now, key);
    }
    self.try_retire(key, now, engine);
  }

  /// Pops the oldest ready request and builds its [`ServerExchange`], choosing inline delivery
  /// when the body has ended, is at most 16 KiB, and is within `max_body_bytes`.
  pub(crate) fn pop_ready(
    &mut self,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    hub: &S::Ref<Hub<Server, S>>,
  ) -> Option<ServerExchange<S>>
  where
    Received<Server, S>: Send,
  {
    let tell_at = self.tell_at;
    let max_interim = self.max_interim;

    while let Some(key) = self.ready.pop_front() {
      let Some(port) = Self::slot_mut(&mut self.slots, key) else {
        continue;
      };
      port.in_ready = false;
      if port.peer_failed {
        self.try_retire(key, now, engine);
        continue;
      }
      let Some(head) = port.head.take() else {
        continue;
      };

      if port.is_connect {
        let cell = InboundCell::<S>::new(usize::MAX, hub.clock);
        #[cfg(feature = "websocket")]
        let connect_head = head.protocol().is_some().then(|| Box::new(head.clone()));
        port.cell = Some(cell.clone());
        port.reads = true;
        port.responder_held = true;
        let request = Request::from_parts(head, Body::empty(), RequestOptions::default());
        let responder = ServerResponder::new_connect(
          hub.clone(),
          key,
          max_interim,
          cell,
          tell_at,
          #[cfg(feature = "websocket")]
          connect_head,
        );
        return Some(ServerExchange {
          request,
          responder,
          inlined: None,
          too_long: None,
        });
      }

      let inline_ok = matches!(port.end, Some(Ok(_)))
        && port.arrived_bytes <= INLINE_BODY_LIMIT
        && port
          .max_body
          .is_none_or(|lim| (port.arrived_bytes as u64) <= lim)
        && port
          .announced_len
          .is_none_or(|cl| port.max_body.is_none_or(|lim| cl <= lim));

      let inlined = inline_ok.then(|| Inlined {
        length: port.arrived_bytes as u64,
        is_declared: port.announced_len.is_some(),
      });
      let body = if inline_ok {
        let trailers = match port.end.take() {
          Some(Ok(tr)) => tr,
          _ => None,
        };
        let total = port.arrived_bytes;
        let data = port.take_arrived_single();
        if total > 0 {
          engine.consumed(now, key, total, true);
        }
        known_body(data, trailers)
      } else {
        let cell = InboundCell::<S>::new(usize::MAX, hub.clock);
        let length = port
          .announced_len
          .map_or(BodyLength::Unknown, BodyLength::Exact);
        let received = Box::new(Received::new_server(
          hub.clone(),
          key,
          cell.clone(),
          tell_at,
          length,
        ));
        port.cell = Some(cell);
        port.reads = true;
        Body::from_source(received)
      };

      port.responder_held = true;
      let is_head = head.method() == &Method::HEAD;
      let request = Request::from_parts(head, body, RequestOptions::default());
      let responder = ServerResponder::new(hub.clone(), key, max_interim, is_head);
      return Some(ServerExchange {
        request,
        responder,
        inlined,
        too_long: None,
      });
    }
    None
  }

  fn attach_outgoing_channel(
    &mut self,
    key: StreamKey,
    receiver: BodyReceiver,
    waker: Waker,
    omit: bool,
  ) {
    if let Some(port) = Self::slot_mut(&mut self.slots, key) {
      if !port.outgoing.has_receiver() {
        self.open_receivers = self.open_receivers.saturating_add(1);
      }
      port.outgoing = ServerOutgoing::Channel {
        receiver,
        waker,
        wants: true,
        omit,
      };
      port.writes = true;
    }
  }

  /// Sends an answer whose body is in hand, and forgets its exchange, in one step.
  ///
  /// `false`: nothing has changed, and [`handle_respond`](Self::handle_respond) has to do it.
  fn respond_whole(
    &mut self,
    cmd: &mut RespondCmd,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
  ) -> bool {
    if cmd.writer_held
      || !Self::slot_mut(&mut self.slots, cmd.key).is_some_and(|port| port.lacks_answer_only())
    {
      return false;
    }
    let (data, length) = match &mut cmd.body {
      RespondBody::Known {
        data,
        trailers: None,
      } => {
        let length = BodyLength::Exact(data.len() as u64);
        (mem::take(data), length)
      }
      RespondBody::Omitted => (Bytes::new(), cmd.length),
      RespondBody::Known { .. } | RespondBody::Channel(_) => return false,
    };
    match engine.respond_whole(now, cmd.key, &cmd.head, length, data) {
      Ok(()) => {
        self.remove(cmd.key);
        true
      }
      Err(back) => {
        if let RespondBody::Known { data, .. } = &mut cmd.body {
          *data = back;
        }
        false
      }
    }
  }

  /// Carries out one `RespondCmd` (used both by the inbox command handler and by
  /// `ServerConnection::respond` on the owner's task).
  pub(crate) fn handle_respond(
    &mut self,
    cmd: RespondCmd,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    hub: &S::Ref<Hub<Server, S>>,
    wake: &mut Vec<Waker>,
  ) {
    let RespondCmd {
      key,
      head,
      length,
      body,
      writer_held,
    } = cmd;

    let (peer_failed, is_connect) = match Self::slot_mut(&mut self.slots, key) {
      Some(port) => {
        port.responder_held = writer_held;
        if !writer_held {
          port.watch = None;
        }
        if port.responded {
          drop(body);
          self.try_retire(key, now, engine);
          return;
        }
        port.responded = true;
        let connect = port.is_connect;
        if connect && !port.begun && port.cell.is_some() {
          port.clear_arrived();
          port.recv_ended = true;
          port.cell = None;
          port.reads = false;
        }
        (port.peer_failed, connect)
      }
      None => {
        drop(body);
        return;
      }
    };

    if is_connect {
      engine.stop_reading(now, key);
    }

    if peer_failed {
      drop(body);
      self.on_answer_whole(key, now, engine, wake);
      return;
    }

    // Only `upgrade` may accept a `CONNECT` with a 2xx status.
    if is_connect && head.status().is_success() {
      fulmar_trace::warn!(
        slot = key.index(),
        "handler answered CONNECT with 2xx outside upgrade; answering 500"
      );
      drop(body);
      let fallback = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
      let _ = engine.respond(now, key, fallback, BodyLength::Exact(0), true);
      self.on_answer_whole(key, now, engine, wake);
      return;
    }

    let (resp_len, end) = match &body {
      RespondBody::Known { data, trailers } => (
        BodyLength::Exact(data.len() as u64),
        data.is_empty() && trailers.is_none(),
      ),
      RespondBody::Channel(_) => (length, false),
      RespondBody::Omitted => (length, true),
    };

    match engine.respond(now, key, head, resp_len, end) {
      Ok(BodyRule::Omit) => {
        if let RespondBody::Channel(receiver) = body {
          let waker = make_pull_waker(key, &hub.pulls);
          self.attach_outgoing_channel(key, receiver, waker, true);
        }
        self.on_answer_whole(key, now, engine, wake);
        let _ = self.feed(key, now, engine, wake);
      }
      Ok(BodyRule::Send) => match body {
        RespondBody::Known { data, trailers } => {
          if !end {
            if !data.is_empty() {
              let _ = engine.send(now, key, data);
            }
            let _ = engine.finish(now, key, trailers);
          }
          self.on_answer_whole(key, now, engine, wake);
        }
        RespondBody::Channel(receiver) => {
          let waker = make_pull_waker(key, &hub.pulls);
          self.attach_outgoing_channel(key, receiver, waker, false);
          let _ = self.feed(key, now, engine, wake);
        }
        RespondBody::Omitted => self.on_answer_whole(key, now, engine, wake),
      },
      Err(SendRefused::Gone) => {
        drop(body);
        self.on_answer_whole(key, now, engine, wake);
      }
      Err(SendRefused::Invalid | SendRefused::NotNow) => {
        fulmar_trace::warn!(
          slot = key.index(),
          "handler gave invalid response; answering 500"
        );
        drop(body);
        let fallback = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
        let _ = engine.respond(now, key, fallback, BodyLength::Exact(0), true);
        self.on_answer_whole(key, now, engine, wake);
      }
    }
  }

  /// Sends a 500 (or broken-exchange 413/408 when `use_broken` is `true`) with an empty body.
  pub(crate) fn handle_unanswered(
    &mut self,
    key: StreamKey,
    use_broken: bool,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    let status = match Self::slot_mut(&mut self.slots, key) {
      Some(port) => {
        port.responder_held = false;
        port.watch = None;
        if port.peer_failed {
          self.on_answer_whole(key, now, engine, wake);
          return;
        }
        if port.responded {
          self.try_retire(key, now, engine);
          return;
        }
        port.responded = true;
        if use_broken {
          port.broken.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        } else {
          StatusCode::INTERNAL_SERVER_ERROR
        }
      }
      None => return,
    };

    let head = ResponseHead::new(status);
    let _ = engine.respond(now, key, head, BodyLength::Exact(0), true);
    self.on_answer_whole(key, now, engine, wake);
  }

  /// Carries out one `UpgradeCmd`, answering the `CONNECT` with a `2xx` head, disabling stream
  /// body/write timeouts and `max_body`, and attaching the tunnel's outbound cell.
  fn handle_upgrade(
    &mut self,
    cmd: UpgradeCmd<S>,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    let UpgradeCmd {
      key,
      head,
      outbound,
    } = cmd;

    let peer_failed = match Self::slot_mut(&mut self.slots, key) {
      Some(port) => {
        port.responder_held = false;
        port.watch = None;
        if port.responded || !port.is_connect || !head.status().is_success() {
          if let Some(waker) = outbound.fail() {
            wake.push(waker);
          }
          self.try_retire(key, now, engine);
          return;
        }
        port.responded = true;
        port.peer_failed
      }
      None => {
        if let Some(waker) = outbound.fail() {
          wake.push(waker);
        }
        return;
      }
    };

    if peer_failed {
      if let Some(waker) = outbound.fail() {
        wake.push(waker);
      }
      if let Some(port) = Self::slot_mut(&mut self.slots, key) {
        port.begun = true;
        port.is_tunnel = true;
        Self::mark_port_news(port, &mut self.news_keys);
      }
      self.try_retire(key, now, engine);
      return;
    }

    match engine.respond(now, key, head, BodyLength::Unknown, false) {
      Ok(_) => {
        engine.set_limit_for(now, key, Wait::ResponseHead, None);
        engine.set_limit_for(now, key, Wait::Body, None);
        engine.set_limit_for(now, key, Wait::Write, None);
        engine.set_max_body(key, None);
        if let Some(port) = Self::slot_mut(&mut self.slots, key) {
          port.begun = true;
          port.is_tunnel = true;
          port.body_limit = None;
          port.max_body = None;
          port.outgoing = ServerOutgoing::Tunnel {
            cell: outbound,
            wants: true,
          };
          port.writes = true;
          if !port.arrived_is_empty() || port.end.is_some() {
            Self::mark_port_news(port, &mut self.news_keys);
          }
        }
        let _ = self.feed(key, now, engine, wake);
      }
      Err(_) => {
        if let Some(waker) = outbound.fail() {
          wake.push(waker);
        }
        if let Some(port) = Self::slot_mut(&mut self.slots, key) {
          port.begun = true;
          port.is_tunnel = true;
          if !port.recv_ended {
            port.clear_arrived();
            port.recv_ended = true;
            port.end = Some(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)));
          }
          Self::mark_port_news(port, &mut self.news_keys);
        }
        self.try_retire(key, now, engine);
      }
    }
  }

  /// Feeds outbound chunks from `key`'s channel receiver or tunnel cell (or drains an omit sink)
  /// into `engine`.
  pub(crate) fn feed(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool {
    let omit = Self::slot_mut(&mut self.slots, key)
      .is_some_and(|port| matches!(port.outgoing, ServerOutgoing::Channel { omit: true, .. }));
    if omit {
      let mut did_work = false;
      let mut drained_bytes: usize = 0;
      let mut drained_pieces: usize = 0;
      loop {
        let poll = {
          let Some(port) = Self::slot_mut(&mut self.slots, key) else {
            break;
          };
          let Some((receiver, waker, _)) = port.outgoing.receiver_mut() else {
            break;
          };
          receiver.poll_data(&mut Context::from_waker(waker))
        };
        match poll {
          Poll::Pending => break,
          Poll::Ready(Some(Ok(chunk))) => {
            did_work = true;
            drained_bytes = drained_bytes.saturating_add(chunk.len());
            drained_pieces = drained_pieces.saturating_add(1);
            if drained_bytes >= OMIT_ROUND_BYTES || drained_pieces >= OMIT_ROUND_PIECES {
              if let Some(port) = Self::slot_mut(&mut self.slots, key)
                && let Some((_, waker, _)) = port.outgoing.receiver_mut()
              {
                waker.wake_by_ref();
              }
              break;
            }
          }
          Poll::Ready(Some(Err(_))) => {
            did_work = true;
            self.drop_port_outgoing(key);
            self.try_retire(key, now, engine);
            break;
          }
          Poll::Ready(None) => {
            did_work = true;
            if let Some(port) = Self::slot_mut(&mut self.slots, key) {
              port.responder_held = false;
            }
            self.drop_port_outgoing(key);
            self.try_retire(key, now, engine);
            break;
          }
        }
      }
      return did_work;
    }

    let is_tunnel = Self::slot_mut(&mut self.slots, key)
      .is_some_and(|port| matches!(port.outgoing, ServerOutgoing::Tunnel { .. }));
    if is_tunnel {
      let Some(taken) = ({
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return false;
        };
        let ServerOutgoing::Tunnel { cell, wants } = &port.outgoing else {
          return false;
        };
        cell.take(*wants)
      }) else {
        return false;
      };

      if let Some(waker) = taken.waker {
        wake.push(waker);
      }

      let mut did_work = false;
      if !taken.data.is_empty() {
        did_work = true;
        match engine.send(now, key, Bytes::from(taken.data)) {
          Ok(more) => {
            if let Some(port) = Self::slot_mut(&mut self.slots, key) {
              port.outgoing.set_wants(more);
            }
          }
          Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
            self.fail_tunnel_outgoing(key, wake);
            self.try_retire(key, now, engine);
            return true;
          }
        }
      }
      if taken.ended {
        did_work = true;
        if let Some(port) = Self::slot_mut(&mut self.slots, key) {
          port.outgoing = ServerOutgoing::None;
          port.writes = false;
          port.send_ended = true;
        }
        let _ = engine.finish(now, key, None);
        self.try_retire(key, now, engine);
      }
      return did_work;
    }

    let mut did_work = false;
    loop {
      let poll = {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          break;
        };
        let Some((receiver, waker, wants)) = port.outgoing.receiver_mut() else {
          break;
        };
        let mut cx = Context::from_waker(waker);
        if !*wants {
          match receiver.poll_failed(&mut cx) {
            Poll::Ready(err) => Poll::Ready(Some(Err(err))),
            Poll::Pending => break,
          }
        } else {
          receiver.poll_data(&mut cx)
        }
      };

      match poll {
        Poll::Pending => break,
        Poll::Ready(Some(Ok(chunk))) => {
          if chunk.is_empty() {
            continue;
          }
          did_work = true;
          match engine.send(now, key, chunk) {
            Ok(more) => {
              if let Some(port) = Self::slot_mut(&mut self.slots, key) {
                port.outgoing.set_wants(more);
              }
            }
            Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
              self.drop_port_outgoing(key);
              self.on_answer_whole(key, now, engine, wake);
              break;
            }
          }
        }
        Poll::Ready(Some(Err(_err))) => {
          did_work = true;
          self.drop_port_outgoing(key);
          engine.reset(now, key, Reason::InternalError);
          self.fail_inbound_locally(key, wake);
          self.on_answer_whole(key, now, engine, wake);
          break;
        }
        Poll::Ready(None) => {
          did_work = true;
          if let Some(port) = Self::slot_mut(&mut self.slots, key) {
            port.responder_held = false;
          }
          let trailers = self.take_outgoing_trailers_and_drop(key);
          let _ = engine.finish(now, key, trailers);
          self.on_answer_whole(key, now, engine, wake);
          break;
        }
      }
    }
    did_work
  }

  /// Re-enables feeding on `key` after [`Engine::next_hungry`] reports space below 32 KiB.
  pub(crate) fn on_hungry(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool {
    if let Some(port) = Self::slot_mut(&mut self.slots, key) {
      port.outgoing.set_wants(true);
    }
    self.feed(key, now, engine, wake)
  }

  /// Handles `Begin(key)` pushed on a request body's first poll.
  fn handle_begin(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    enum BeginAction {
      Skip,
      TooLong,
      Start {
        max_body: Option<u64>,
        send_100: bool,
      },
    }

    let action = {
      let Some(port) = Self::slot_mut(&mut self.slots, key) else {
        return;
      };
      if port.begun || port.peer_failed {
        BeginAction::Skip
      } else {
        port.begun = true;
        let over_announced = port
          .max_body
          .is_some_and(|lim| port.announced_len.is_some_and(|cl| cl > lim));
        let over_arrived = port
          .max_body
          .is_some_and(|lim| (port.arrived_bytes as u64) > lim);
        if over_announced || over_arrived {
          port.broken.get_or_insert(StatusCode::CONTENT_TOO_LARGE);
          port.clear_arrived();
          port.recv_ended = true;
          let err = Error::new(ErrorKind::Refused(Limit::Body), RetryClass::Unknown);
          if let Some(cell) = port.cell.as_ref()
            && !port.cell_ended
          {
            port.cell_ended = true;
            if let Some(waker) = cell.end(Err(err)) {
              wake.push(waker);
            }
          } else {
            port.end = Some(Err(err));
          }
          BeginAction::TooLong
        } else {
          let send_100 =
            port.expects_continue && !port.saw_data && !port.recv_ended && !port.responded;
          if !port.arrived_is_empty() || port.end.is_some() {
            Self::mark_port_news(port, &mut self.news_keys);
          }
          BeginAction::Start {
            max_body: port.max_body,
            send_100,
          }
        }
      }
    };

    match action {
      BeginAction::Skip => {}
      BeginAction::TooLong => {
        engine.stop_reading(now, key);
      }
      BeginAction::Start { max_body, send_100 } => {
        engine.set_max_body(key, max_body);
        if send_100 {
          let head = ResponseHead::new(StatusCode::CONTINUE);
          let _ = engine.inform(key, &head);
        }
      }
    }
  }

  /// Handles `Credit(key)` from a request body reader.
  fn handle_credit(&mut self, key: StreamKey, now: Instant, engine: &mut Engine<Server, Bytes>) {
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      return;
    };
    let arrived_empty = port.arrived_is_empty();
    if let Some(cell) = port.cell.as_ref() {
      let mut sink = EngineCredit { engine, now };
      let _ = credit::collect_on_credit(&mut sink, key, cell, &mut port.in_cell, arrived_empty);
    }
  }

  /// Handles `Collect` from a request body reader.
  fn handle_collect(
    &mut self,
    collect: Collect<S>,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    let Collect {
      key,
      limit,
      have,
      reply,
    } = collect;

    let stream_window = self.stream_window;
    // Without a cell the body has been given up, because the answer was whole before this reader
    // had begun. It looked into the cell just before the end was put there.
    let Some(port) = Self::slot_mut(&mut self.slots, key).filter(|port| port.cell.is_some()) else {
      let err = Error::new(ErrorKind::Closed, RetryClass::Unknown);
      if let Some(waker) = reply.put(Err(err)) {
        wake.push(waker);
      }
      return;
    };

    if let Some(cell) = port.cell.as_ref() {
      let arrived_empty = port.arrived_is_empty();
      let mut sink = EngineCredit { engine, now };
      let _ = credit::collect_credit(&mut sink, key, cell, &mut port.in_cell, arrived_empty);
    }

    let mut cell_chunks = VecDeque::new();
    let mut cell_end = None;
    if let Some(cell) = port.cell.take() {
      let mut noop_cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(taken) = cell.poll_take(&mut noop_cx, &mut cell_chunks, usize::MAX) {
        cell_end = taken.into_end();
      }
      let arrived_empty = port.arrived_is_empty();
      let mut sink = EngineCredit { engine, now };
      let _ = credit::collect_credit(&mut sink, key, &cell, &mut port.in_cell, arrived_empty);
    }

    port.flush_small();
    let arrived_chunks = mem::take(&mut port.arrived);
    let arrived_bytes = mem::take(&mut port.arrived_bytes);
    if arrived_bytes > 0 {
      engine.consumed(now, key, arrived_bytes, true);
    }

    let end = cell_end.or_else(|| port.end.take());
    if let Some(Err(err)) = end {
      if let Some(waker) = reply.put(Err(err)) {
        wake.push(waker);
      }
      return;
    }

    let have_bytes = have
      .iter()
      .fold(0usize, |acc, b| acc.saturating_add(b.len()));
    let cell_bytes = cell_chunks
      .iter()
      .fold(0usize, |acc, b| acc.saturating_add(b.len()));
    let total_so_far = have_bytes
      .checked_add(cell_bytes)
      .and_then(|n| n.checked_add(arrived_bytes));

    let Some(total_so_far) = total_so_far.filter(|&n| n <= limit) else {
      port.recv_ended = true;
      port.end = None;
      engine.stop_reading(now, key);
      if let Some(waker) = reply.put(Err(refused_collect())) {
        wake.push(waker);
      }
      return;
    };

    let announced_len = port.announced_len;
    let hint = announced_len
      .and_then(|n| usize::try_from(n).ok())
      .map_or(0, |n| n.min(stream_window));
    let reserve = hint.max(total_so_far).min(limit);
    let mut buf = Vec::new();
    if buf.try_reserve_exact(reserve).is_err() {
      port.recv_ended = true;
      port.end = None;
      engine.stop_reading(now, key);
      if let Some(waker) = reply.put(Err(refused_collect())) {
        wake.push(waker);
      }
      return;
    }

    for chunk in have {
      buf.extend_from_slice(&chunk);
    }
    for chunk in cell_chunks {
      buf.extend_from_slice(&chunk);
    }
    for chunk in arrived_chunks {
      buf.extend_from_slice(&chunk);
    }

    if let Some(Ok(trailers)) = end {
      if let Some(waker) = reply.put(Ok((buf, trailers))) {
        wake.push(waker);
      }
      return;
    }

    port.collecting = Some(Collecting {
      buf,
      limit,
      reply,
      started: now,
    });
  }

  /// Handles `Released(key, kind)` when a request body reader or tunnel completes or abandons its
  /// stream.
  fn handle_released(
    &mut self,
    key: StreamKey,
    kind: ReleaseKind,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    enum ReleaseAction {
      Body { stop: bool },
      TunnelClosed,
      TunnelCut,
    }

    let action = {
      let Some(port) = Self::slot_mut(&mut self.slots, key) else {
        return;
      };
      if port.begun
        && let Some(cell) = port.cell.as_ref()
      {
        let arrived_empty = port.arrived_is_empty();
        let mut sink = EngineCredit { engine, now };
        let _ = credit::collect_credit(&mut sink, key, cell, &mut port.in_cell, arrived_empty);
      }
      port.cell = None;
      port.collecting = None;
      port.clear_arrived();
      port.reads = false;
      if port.is_tunnel {
        match kind {
          ReleaseKind::Closed | ReleaseKind::Whole => ReleaseAction::TunnelClosed,
          ReleaseKind::Cut => ReleaseAction::TunnelCut,
        }
      } else {
        let stop = if kind == ReleaseKind::Cut {
          port.recv_ended = true;
          true
        } else {
          false
        };
        ReleaseAction::Body { stop }
      }
    };

    match action {
      ReleaseAction::Body { stop } => {
        if stop {
          engine.stop_reading(now, key);
        }
        self.try_retire(key, now, engine);
      }
      ReleaseAction::TunnelClosed => {
        let outgoing = Self::slot_mut(&mut self.slots, key).map(|port| {
          port.writes = false;
          mem::replace(&mut port.outgoing, ServerOutgoing::None)
        });
        if let Some(ServerOutgoing::Tunnel { cell, .. }) = outgoing {
          let taken = cell.drain_for_close();
          if let Some(waker) = taken.waker {
            wake.push(waker);
          }
          if !taken.data.is_empty() {
            let _ = engine.send(now, key, Bytes::from(taken.data));
          }
          let _ = engine.finish(now, key, None);
        }
        self.try_retire(key, now, engine);
      }
      ReleaseAction::TunnelCut => {
        self.fail_tunnel_outgoing(key, wake);
        engine.reset(now, key, Reason::Cancel);
        self.try_retire(key, now, engine);
      }
    }
  }

  /// Handles one inbound item emitted by the server engine while the engine is borrowed.
  pub(crate) fn on_item(&mut self, item: Inbound<'_>, _info: &Arc<ConnectInfo>) {
    match item {
      Inbound::Request(mut req) => {
        let key = req.key();
        if self.live >= self.max_concurrent {
          self.refused_keys.push(key);
          return;
        }
        let is_end = req.is_end();
        let expects_continue = req.expects_continue();
        let Some(head) = req.take_head() else {
          return;
        };
        let port = ServerPort::new(
          key,
          head,
          is_end,
          expects_continue,
          self.default_max_body,
          self.default_body_limit,
        );
        self.insert(key, port);
        self.mark_news(key);
      }
      Inbound::Data(data) => {
        let key = data.key();
        let is_end = data.is_end();
        let payload = data.payload();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.recv_ended || port.peer_failed || port.needs_stop_reading {
          return;
        }
        port.saw_data = true;

        if let Some(collecting) = port.collecting.as_mut() {
          if !payload.is_empty() {
            let over = collecting
              .buf
              .len()
              .checked_add(payload.len())
              .is_none_or(|n| n > collecting.limit);
            if over || collecting.buf.try_reserve(payload.len()).is_err() {
              collecting.buf.clear();
              collecting.buf.shrink_to_fit();
              port.end = Some(Err(refused_collect()));
              port.recv_ended = true;
              port.received_in_call = 0;
              port.needs_stop_reading = true;
              self.stop_reading_keys.push(key);
              Self::mark_port_news(port, &mut self.news_keys);
              return;
            }
            collecting.buf.extend_from_slice(payload);
            port.received_in_call = port.received_in_call.saturating_add(payload.len());
            if !port.in_consumed {
              port.in_consumed = true;
              self.consumed_keys.push(key);
            }
          }
          if is_end {
            port.end = Some(Ok(None));
            port.recv_ended = true;
            Self::mark_port_news(port, &mut self.news_keys);
          }
          return;
        }

        if !payload.is_empty() {
          port.push_arrived(payload);
          if port.begun {
            Self::mark_port_news(port, &mut self.news_keys);
          }
        }
        if is_end {
          port.end = Some(Ok(None));
          port.recv_ended = true;
          if port.begun {
            Self::mark_port_news(port, &mut self.news_keys);
          }
        }
      }
      Inbound::Trailers(mut trailers) => {
        let key = trailers.key();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.recv_ended || port.peer_failed || port.needs_stop_reading {
          return;
        }
        let fields = trailers.take_fields();
        port.end = Some(Ok(fields));
        port.recv_ended = true;
        if port.begun || port.collecting.is_some() {
          Self::mark_port_news(port, &mut self.news_keys);
        }
      }
      Inbound::BodyTooLong(key) => {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.peer_failed {
          return;
        }
        port.broken.get_or_insert(StatusCode::CONTENT_TOO_LARGE);
        port.clear_arrived();
        port.recv_ended = true;
        port.received_in_call = 0;
        port.end = Some(Err(Error::new(
          ErrorKind::Refused(Limit::Body),
          RetryClass::Unknown,
        )));
        Self::mark_port_news(port, &mut self.news_keys);
      }
      Inbound::BodyLate(key) => {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.recv_ended || port.peer_failed || port.needs_stop_reading {
          return;
        }
        if !port.in_late {
          port.in_late = true;
          self.late_keys.push(key);
        }
      }
      Inbound::Failed(failure) => {
        let key = failure.key();
        let Some(is_tunnel_out) = Self::slot_mut(&mut self.slots, key)
          .map(|port| matches!(port.outgoing, ServerOutgoing::Tunnel { .. }))
        else {
          return;
        };
        if is_tunnel_out {
          if let Some(port) = Self::slot_mut(&mut self.slots, key) {
            port.fail_outbound = true;
          }
        } else {
          self.drop_port_outgoing(key);
        }
        let err = Error::from(failure);
        if let Some(port) = Self::slot_mut(&mut self.slots, key) {
          port.peer_failed = true;
          port.received_in_call = 0;
          port.needs_stop_reading = false;
          // A body that nobody has begun to read goes with its stream, even if it has come whole.
          if !port.recv_ended || !port.begun {
            port.clear_arrived();
            port.recv_ended = true;
            port.end = Some(Err(err));
          }
          Self::mark_port_news(port, &mut self.news_keys);
        }
      }
      Inbound::Interim(_) | Inbound::Response(_) | Inbound::Stopped(_) => {}
    }
  }

  /// Applies credit (`consumed`), `BodyLate` checks, and `stop_reading` notes from the preceding
  /// engine call.
  pub(crate) fn apply_notes(&mut self, now: Instant, engine: &mut Engine<Server, Bytes>) {
    let mut consumed = mem::take(&mut self.consumed_keys);
    for key in consumed.drain(..) {
      let amount = match Self::slot_mut(&mut self.slots, key) {
        Some(port) => {
          port.in_consumed = false;
          if port.needs_stop_reading || port.peer_failed {
            port.received_in_call = 0;
            0
          } else {
            mem::take(&mut port.received_in_call)
          }
        }
        None => 0,
      };
      if amount > 0 {
        engine.consumed(now, key, amount, true);
        if engine.stage() == Stage::Closed {
          break;
        }
      }
    }
    self.consumed_keys = consumed;

    let mut lates = mem::take(&mut self.late_keys);
    for key in lates.drain(..) {
      if engine.stage() == Stage::Closed {
        break;
      }
      enum LateAction {
        Skip,
        WaitLonger(Instant),
        Timeout,
      }
      let action = match Self::slot_mut(&mut self.slots, key) {
        Some(port) => {
          port.in_late = false;
          if port.recv_ended || port.peer_failed || port.needs_stop_reading {
            LateAction::Skip
          } else if !port.begun {
            LateAction::WaitLonger(now)
          } else if let Some(limit) = port.body_limit {
            let waiting = if let Some(collecting) = port.collecting.as_ref() {
              Some(collecting.started)
            } else if let Some(cell) = port.cell.as_ref() {
              cell.waiting_since()
            } else {
              None
            };
            match waiting {
              None => LateAction::WaitLonger(now),
              Some(t) if t.checked_add(limit).is_some_and(|end| end > now) => {
                LateAction::WaitLonger(t)
              }
              Some(_) => LateAction::Timeout,
            }
          } else {
            LateAction::Skip
          }
        }
        None => LateAction::Skip,
      };
      match action {
        LateAction::Skip => {}
        LateAction::WaitLonger(from) => {
          engine.wait_longer(key, from);
        }
        LateAction::Timeout => {
          if let Some(port) = Self::slot_mut(&mut self.slots, key) {
            port.broken.get_or_insert(StatusCode::REQUEST_TIMEOUT);
            port.clear_arrived();
            port.recv_ended = true;
            port.end = Some(Err(Error::new(
              ErrorKind::Timeout(Phase::Body),
              RetryClass::Unknown,
            )));
          }
          self.mark_news(key);
          engine.stop_reading(now, key);
        }
      }
    }
    self.late_keys = lates;

    let mut stops = mem::take(&mut self.stop_reading_keys);
    for key in stops.drain(..) {
      let should_stop = match Self::slot_mut(&mut self.slots, key) {
        Some(port) => mem::take(&mut port.needs_stop_reading),
        None => false,
      };
      if should_stop {
        if engine.stage() == Stage::Closed {
          break;
        }
        engine.stop_reading(now, key);
      }
    }
    self.stop_reading_keys = stops;
  }

  /// Enqueues arrived requests into `ready`, removes and releases requests
  /// reset before being taken, pushes chunks into open cells, finishes collectors, wakes
  /// `peer_closed` watchers, and updates the low-window flag.
  pub(crate) fn hand_over(
    &mut self,
    now: Instant,
    engine: &mut Engine<Server, Bytes>,
    hub: &S::Ref<Hub<Server, S>>,
    was_low: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool {
    let mut did_work = false;
    for key in self.refused_keys.drain(..) {
      engine.stats.refused = engine.stats.refused.saturating_add(1);
      engine.reset(now, key, Reason::RefusedStream);
      engine.release(now, key);
      did_work = true;
    }

    let mut keys = mem::take(&mut self.news_keys);
    let mut retry_keys = Vec::new();

    for key in keys.drain(..) {
      let detach_unread = Self::slot_mut(&mut self.slots, key).is_some_and(|port| {
        port.peer_failed && port.responded && !port.begun && port.cell.is_some()
      });
      if detach_unread {
        self.on_answer_whole(key, now, engine, wake);
      }
      enum StepAction {
        None,
        Retry,
        DropUntaken,
        Retire,
      }

      let action = {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          continue;
        };
        port.in_news = false;

        if port.fail_outbound {
          port.fail_outbound = false;
          if let ServerOutgoing::Tunnel { cell, .. } =
            mem::replace(&mut port.outgoing, ServerOutgoing::None)
          {
            port.writes = false;
            if let Some(waker) = cell.fail() {
              wake.push(waker);
            }
            did_work = true;
          }
        }

        // A request reset/failed before `next_request` handed it out: remove from list and release.
        if port.peer_failed
          && (port.in_ready || (!port.responder_held && !port.reads && !port.writes))
        {
          let was_in_ready = port.in_ready;
          port.in_ready = false;
          did_work = true;
          if was_in_ready {
            StepAction::DropUntaken
          } else {
            StepAction::Retire
          }
        } else {
          // Newly arrived request head ready to be added to `ready`.
          if port.head.is_some() && !port.in_ready && !port.responder_held {
            port.in_ready = true;
            self.ready.push_back(key);
            did_work = true;
          }

          // Wake `peer_closed` if the exchange failed.
          if port.peer_failed
            && let Some(watch) = port.watch.take()
          {
            if let Some(waker) = watch.put(()) {
              wake.push(waker);
            }
            did_work = true;
          }

          if port.collecting.is_some() {
            if let Some(end) = port.end.take()
              && let Some(collecting) = port.collecting.take()
            {
              let answer = match end {
                Ok(trailers) => Ok((collecting.buf, trailers)),
                Err(err) => Err(err),
              };
              if let Some(waker) = collecting.reply.put(answer) {
                wake.push(waker);
              }
              did_work = true;
            }
            if port.can_retire() {
              StepAction::Retire
            } else {
              StepAction::None
            }
          } else if port.cell.is_some() {
            if port.begun {
              port.flush_small();
              let mut refused = false;
              if !port.arrived.is_empty() {
                let added = port.arrived_bytes;
                if let Some(cell) = port.cell.as_ref() {
                  match cell.push(&mut port.arrived, 0) {
                    Some(pushed) => {
                      port.arrived_bytes = 0;
                      port.in_cell = port.in_cell.saturating_add(added);
                      let collected = pushed.collected();
                      if let Some(waker) = pushed.into_waker() {
                        wake.push(waker);
                      }
                      if collected > 0 {
                        port.in_cell = port.in_cell.saturating_sub(collected);
                        let caught_up = port.in_cell == 0 && port.arrived_bytes == 0;
                        engine.consumed(now, key, collected, caught_up);
                      }
                      did_work = true;
                    }
                    None => {
                      refused = true;
                      did_work = true;
                    }
                  }
                }
              }
              if refused {
                port.in_news = true;
                StepAction::Retry
              } else {
                if port.arrived.is_empty()
                  && !port.cell_ended
                  && let Some(end) = port.end.take()
                  && let Some(cell) = port.cell.as_ref()
                {
                  port.cell_ended = true;
                  if let Some(waker) = cell.end(end) {
                    wake.push(waker);
                  }
                  did_work = true;
                }
                if port.can_retire() {
                  StepAction::Retire
                } else {
                  StepAction::None
                }
              }
            } else if port.peer_failed
              && !port.cell_ended
              && let Some(end) = port.end.take()
              && let Some(cell) = port.cell.as_ref()
            {
              port.cell_ended = true;
              if let Some(waker) = cell.end(end) {
                wake.push(waker);
              }
              did_work = true;
              if port.can_retire() {
                StepAction::Retire
              } else {
                StepAction::None
              }
            } else if port.can_retire() {
              StepAction::Retire
            } else {
              StepAction::None
            }
          } else if port.can_retire() {
            StepAction::Retire
          } else {
            StepAction::None
          }
        }
      };

      match action {
        StepAction::None => {}
        StepAction::Retry => {
          retry_keys.push(key);
        }
        StepAction::DropUntaken => {
          self.remove_from_ready(key);
          self.try_retire(key, now, engine);
          did_work = true;
        }
        StepAction::Retire => {
          self.try_retire(key, now, engine);
          did_work = true;
        }
      }
    }

    keys.extend(retry_keys);
    self.news_keys = keys;

    if engine.stage() != Stage::Closed {
      let mut sink = EngineCredit { engine, now };
      let swept = credit::update_low_window::<S, _>(&mut sink, &hub.low, was_low, |sink| {
        let mut total = 0usize;
        for slot in &mut self.slots {
          let Some(port) = slot.as_mut() else {
            continue;
          };
          if !port.begun {
            continue;
          }
          let key = port.key;
          let arrived_empty = port.arrived_is_empty();
          if let Some(cell) = port.cell.as_ref() {
            let taken = credit::collect_credit(sink, key, cell, &mut port.in_cell, arrived_empty);
            total = total.saturating_add(taken);
          }
        }
        total
      });
      if swept {
        did_work = true;
      }
    }

    did_work
  }

  fn finish_collect(
    &mut self,
    collect: Collect<S>,
    conn_error: Option<&Error>,
    panicking: bool,
    wake: &mut Vec<Waker>,
  ) {
    let Collect {
      key,
      limit,
      have,
      reply,
    } = collect;

    if panicking {
      let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
      if let Some(waker) = reply.put(Err(err)) {
        wake.push(waker);
      }
      return;
    }

    let fallback_err = || {
      conn_error
        .cloned()
        .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown))
    };

    let port = Self::slot_mut(&mut self.slots, key);
    let Some(port) = port.filter(|port| port.begun && port.cell.is_some()) else {
      if let Some(waker) = reply.put(Err(fallback_err())) {
        wake.push(waker);
      }
      return;
    };

    let mut cell_chunks = VecDeque::new();
    let mut cell_end = None;
    if let Some(cell) = port.cell.take() {
      let mut noop_cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(taken) = cell.poll_take(&mut noop_cx, &mut cell_chunks, usize::MAX) {
        cell_end = taken.into_end();
      }
    }

    port.flush_small();
    let arrived_chunks = mem::take(&mut port.arrived);
    port.arrived_bytes = 0;

    let end = cell_end.or_else(|| port.end.take());
    let answer = match end {
      Some(Ok(trailers)) => {
        let mut total = 0usize;
        let mut ok = true;
        for chunk in have
          .iter()
          .chain(cell_chunks.iter())
          .chain(arrived_chunks.iter())
        {
          match total.checked_add(chunk.len()) {
            Some(next) if next <= limit => total = next,
            _ => {
              ok = false;
              break;
            }
          }
        }
        if !ok {
          Err(refused_collect())
        } else {
          let mut buf = Vec::new();
          if buf.try_reserve_exact(total).is_err() {
            Err(refused_collect())
          } else {
            for chunk in have {
              buf.extend_from_slice(&chunk);
            }
            for chunk in cell_chunks {
              buf.extend_from_slice(&chunk);
            }
            for chunk in arrived_chunks {
              buf.extend_from_slice(&chunk);
            }
            Ok((buf, trailers))
          }
        }
      }
      Some(Err(err)) => Err(err),
      None => Err(fallback_err()),
    };

    if let Some(waker) = reply.put(answer) {
      wake.push(waker);
    }
  }

  fn finish_all(&mut self, conn_error: Option<&Error>, panicking: bool, wake: &mut Vec<Waker>) {
    let fallback_err = || {
      if panicking {
        Error::new(ErrorKind::Internal, RetryClass::Unknown)
      } else {
        conn_error
          .cloned()
          .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown))
      }
    };

    self.ready.clear();
    self.ready.shrink_to_fit();
    empty(&mut self.refused_keys);

    for slot in &mut self.slots {
      let Some(mut port) = slot.take() else {
        continue;
      };
      // Drop outbound receiver or fail any live tunnel outbound cell so waiting writers wake.
      if let ServerOutgoing::Tunnel { cell, .. } =
        mem::replace(&mut port.outgoing, ServerOutgoing::None)
        && let Some(waker) = cell.fail()
      {
        wake.push(waker);
      }
      port.writes = false;

      if let Some(watch) = port.watch.take()
        && let Some(waker) = watch.put(())
      {
        wake.push(waker);
      }

      if let Some(collecting) = port.collecting.take() {
        let answer = if panicking {
          Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))
        } else {
          match port.end.take() {
            Some(Ok(trailers)) => Ok((collecting.buf, trailers)),
            Some(Err(err)) => Err(err),
            None => Err(fallback_err()),
          }
        };
        if let Some(waker) = collecting.reply.put(answer) {
          wake.push(waker);
        }
      }

      if let Some(cell) = port.cell.take() {
        if !panicking && port.begun {
          port.flush_small();
          while !port.arrived.is_empty() {
            if let Some(pushed) = cell.push(&mut port.arrived, 0) {
              if let Some(waker) = pushed.into_waker() {
                wake.push(waker);
              }
              break;
            }
            std::thread::yield_now();
          }
        }
        let end = if panicking {
          Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))
        } else if port.begun {
          port.end.take().unwrap_or_else(|| Err(fallback_err()))
        } else {
          Err(fallback_err())
        };
        if !port.cell_ended
          && let Some(waker) = cell.end(end)
        {
          wake.push(waker);
        }
      }
    }

    self.live = 0;
    self.open_receivers = 0;
    self.maybe_shrink();
  }

  fn slot_mut(slots: &mut [Option<ServerPort<S>>], key: StreamKey) -> Option<&mut ServerPort<S>> {
    let idx = usize::try_from(key.index()).ok()?;
    slots.get_mut(idx)?.as_mut().filter(|port| port.key == key)
  }

  pub(crate) fn maybe_shrink(&mut self) {
    if self.live > 0 {
      return;
    }
    empty(&mut self.slots);
    empty(&mut self.news_keys);
    if self.refused_keys.is_empty() {
      empty(&mut self.refused_keys);
    }
    empty(&mut self.consumed_keys);
    empty(&mut self.late_keys);
    empty(&mut self.stop_reading_keys);
    if self.ready.is_empty() && is_over(self.ready.capacity()) {
      self.ready.shrink_to_fit();
    }
  }

  /// Whether [`maybe_shrink`](Self::maybe_shrink) would give memory back.
  pub(crate) fn has_grown(&self) -> bool {
    self.live == 0
      && (is_over(self.slots.capacity())
        || is_over(self.news_keys.capacity())
        || (self.refused_keys.is_empty() && is_over(self.refused_keys.capacity()))
        || is_over(self.consumed_keys.capacity())
        || is_over(self.late_keys.capacity())
        || is_over(self.stop_reading_keys.capacity())
        || (self.ready.is_empty() && is_over(self.ready.capacity())))
  }
}

impl<S: Sharing> DriverRole<S> for Server {
  type Command = ServerCommand<S>;
  type Ports = ServerPorts<S>;

  fn before_round(engine: &mut Engine<Self, Bytes>) {
    date::with_date(|d| engine.set_date(*d));
  }

  fn begin_cmd(key: StreamKey) -> Option<Self::Command> {
    Some(ServerCommand::Begin(key))
  }

  fn credit_cmd(key: StreamKey) -> Self::Command {
    ServerCommand::Credit(key)
  }

  fn collect_cmd(collect: Box<Collect<S>>) -> Self::Command {
    ServerCommand::Collect(collect)
  }

  fn into_collect(cmd: Self::Command) -> Option<Box<Collect<S>>> {
    match cmd {
      ServerCommand::Collect(collect) => Some(collect),
      _ => None,
    }
  }

  fn released_cmd(key: StreamKey, kind: ReleaseKind) -> Self::Command {
    ServerCommand::Released(key, kind)
  }

  fn is_shutdown_cmd(_cmd: &Self::Command) -> bool {
    false
  }

  fn enqueue_command(commands: &mut VecDeque<Self::Command>, cmd: Self::Command) {
    commands.push_back(cmd);
  }

  fn handle_command(
    cmd: Self::Command,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    ports: &mut Self::Ports,
    hub: &S::Ref<Hub<Self, S>>,
    _handles_gone: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool {
    match cmd {
      ServerCommand::Respond(mut respond) => {
        if !ports.respond_whole(&mut respond, now, engine) {
          ports.handle_respond(*respond, now, engine, hub, wake);
        }
        true
      }
      ServerCommand::Upgrade(upgrade) => {
        ports.handle_upgrade(*upgrade, now, engine, wake);
        true
      }
      ServerCommand::Inform(inform) => {
        let InformCmd { key, head } = *inform;
        let _ = engine.inform(key, &head);
        true
      }
      ServerCommand::Reset(key, reason) => {
        let detach_tunnel_or_connect =
          if let Some(port) = ServerPorts::slot_mut(&mut ports.slots, key) {
            port.responder_held = false;
            port.responded = true;
            port.watch = None;
            port.is_tunnel || port.is_connect
          } else {
            false
          };
        if detach_tunnel_or_connect {
          ports.fail_tunnel_outgoing(key, wake);
          ports.drop_port_outgoing(key);
          engine.reset(now, key, reason);
          ports.fail_inbound_locally(key, wake);
          if let Some(port) = ServerPorts::slot_mut(&mut ports.slots, key) {
            port.cell = None;
            port.reads = false;
          }
          ports.try_retire(key, now, engine);
        } else {
          ports.drop_port_outgoing(key);
          engine.reset(now, key, reason);
          ports.fail_inbound_locally(key, wake);
          ports.on_answer_whole(key, now, engine, wake);
        }
        true
      }
      ServerCommand::WriterReleased(key, kind) => {
        let Some(port) = ServerPorts::slot_mut(&mut ports.slots, key) else {
          return true;
        };
        port.responder_held = false;
        port.watch = None;
        if port.send_ended {
          ports.drop_port_outgoing(key);
        } else if kind == ReleaseKind::Cut && !port.peer_failed {
          ports.drop_port_outgoing(key);
          engine.reset(now, key, Reason::InternalError);
          ports.fail_inbound_locally(key, wake);
          ports.on_answer_whole(key, now, engine, wake);
        } else {
          let _ = ports.feed(key, now, engine, wake);
        }
        ports.try_retire(key, now, engine);
        true
      }
      ServerCommand::SetLimit(set) => {
        let SetLimitCmd { key, wait, limit } = *set;
        match wait {
          Wait::Body => {
            if let Some(port) = ServerPorts::slot_mut(&mut ports.slots, key) {
              port.body_limit = limit;
            }
            engine.set_limit_for(now, key, Wait::Body, limit);
          }
          Wait::Write => {
            engine.set_limit_for(now, key, Wait::Write, limit);
          }
          // `Wait::ResponseHead` and any unknown wait kinds have no effect on a server.
          _ => {}
        }
        true
      }
      ServerCommand::SetMaxBody(set) => {
        let SetMaxBodyCmd { key, octets } = *set;
        let already_begun = match ServerPorts::slot_mut(&mut ports.slots, key) {
          Some(port) => {
            port.max_body = octets;
            port.begun
          }
          None => false,
        };
        if already_begun {
          engine.set_max_body(key, octets);
        }
        true
      }
      ServerCommand::Begin(key) => {
        ports.handle_begin(key, now, engine, wake);
        true
      }
      ServerCommand::TooLong(key) => {
        if let Some(port) = ServerPorts::slot_mut(&mut ports.slots, key) {
          port.broken.get_or_insert(StatusCode::CONTENT_TOO_LARGE);
        }
        true
      }
      ServerCommand::Watch(key, reply) => {
        let failed = match ServerPorts::slot_mut(&mut ports.slots, key) {
          Some(port) if !port.peer_failed => {
            port.watch = Some(reply);
            None
          }
          _ => Some(reply),
        };
        if let Some(reply) = failed
          && let Some(waker) = reply.put(())
        {
          wake.push(waker);
        }
        true
      }
      ServerCommand::Unanswered(key) => {
        ports.handle_unanswered(key, true, now, engine, wake);
        true
      }
      ServerCommand::Credit(key) => {
        ports.handle_credit(key, now, engine);
        true
      }
      ServerCommand::Collect(collect) => {
        ports.handle_collect(*collect, now, engine, wake);
        true
      }
      ServerCommand::Wrote(key) => {
        ports.feed(key, now, engine, wake);
        true
      }
      ServerCommand::Released(key, kind) => {
        ports.handle_released(key, kind, now, engine, wake);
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
    wake: &mut Vec<Waker>,
  ) -> bool {
    ports.feed(key, now, engine, wake)
  }

  fn on_hungry(
    ports: &mut Self::Ports,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool {
    ports.on_hungry(key, now, engine, wake)
  }

  fn retire_flushed(
    _ports: &mut Self::Ports,
    _now: Instant,
    _engine: &mut Engine<Self, Bytes>,
  ) -> bool {
    false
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
    _engine: &Engine<Self, Bytes>,
    _hub: &Hub<Self, S>,
    _published: &mut Published,
    _wake: &mut Vec<Waker>,
  ) {
  }

  fn has_ready(ports: &Self::Ports) -> bool {
    ports.has_ready()
  }

  fn is_ports_empty(ports: &Self::Ports) -> bool {
    ports.is_empty()
  }

  fn ports_len(ports: &Self::Ports) -> usize {
    ports.len()
  }

  fn maybe_shrink(ports: &mut Self::Ports) {
    ports.maybe_shrink();
  }

  fn has_grown(ports: &Self::Ports) -> bool {
    ports.has_grown()
  }

  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
    _hub: &S::Ref<Hub<Self, S>>,
    conn_error: Option<&Error>,
    _refused: Option<Fault>,
    panicking: bool,
    wake: &mut Vec<Waker>,
  ) {
    while let Some(cmd) = commands.pop_front() {
      match cmd {
        ServerCommand::Watch(_, reply) => {
          if let Some(waker) = reply.put(()) {
            wake.push(waker);
          }
        }
        ServerCommand::Collect(collect) => {
          ports.finish_collect(*collect, conn_error, panicking, wake);
        }
        ServerCommand::Respond(respond) => {
          drop(respond);
        }
        ServerCommand::Upgrade(upgrade) => {
          if let Some(waker) = upgrade.outbound.fail() {
            wake.push(waker);
          }
        }
        ServerCommand::Inform(_)
        | ServerCommand::Reset(_, _)
        | ServerCommand::WriterReleased(_, _)
        | ServerCommand::SetLimit(_)
        | ServerCommand::SetMaxBody(_)
        | ServerCommand::Begin(_)
        | ServerCommand::TooLong(_)
        | ServerCommand::Unanswered(_)
        | ServerCommand::Credit(_)
        | ServerCommand::Wrote(_)
        | ServerCommand::Released(_, _) => {}
      }
    }
    ports.finish_all(conn_error, panicking, wake);
  }
}

/// Generic internal server connection parameterized by [`Sharing`] so unit tests can inject
/// counting locks.
pub(crate) struct ServerConn<N: Net, S: Sharing> {
  pub(crate) owner: Owner<Server, N, S>,
  write_burst: usize,
  max_concurrent_streams: u32,
  ended: bool,
  end_error: Option<Error>,
}

impl<N: Net, S: Sharing> fmt::Debug for ServerConn<N, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerConnection")
      .field("owner", &self.owner)
      .field("ended", &self.ended)
      .field("has_error", &self.end_error.is_some())
      .field("info", &self.owner.hub().info)
      .finish()
  }
}

impl<N: Net, S: Sharing> ServerConn<N, S> {
  pub(crate) fn new(
    stream: NetStream<N::TcpStream>,
    options: &Options,
  ) -> Result<Self, OptionsError> {
    options.check()?;
    let default_max_body = options.limits().max_body_bytes();
    let default_body_limit = options.timeouts().body();
    let linger = options.timeouts().linger();
    let write_burst = options.write_burst();
    let max_interim = options.limits().max_interim();

    // The driver owns `max_body_bytes` until a handler begins reading so handlers may raise it.
    let mut engine_opts = options
      .clone()
      .with_limits(options.limits().with_max_body_bytes(None));
    if let Some(age) = engine_opts.max_age() {
      engine_opts = engine_opts.with_max_age(Some(jitter_max_age(age)));
    }

    let clock: fn() -> Instant = LazyTimer::<N::Runtime>::now;
    let now = clock();
    let mut engine = Engine::<Server, Bytes>::new(&engine_opts, now)?;
    let scheme = if stream.info().tls().is_some() {
      Scheme::Https
    } else {
      Scheme::Http
    };
    engine.set_scheme(scheme);
    date::with_date(|d| engine.set_date(*d));

    let info = if stream.info().version().is_none() {
      Arc::new((**stream.info()).clone().with_version(Version::H2))
    } else {
      Arc::clone(stream.info())
    };
    let published = Published {
      open: true,
      free: 0,
      queued: 0,
    };
    let stats = engine.stats();

    let hub = <S::Ref<Hub<Server, S>>>::from(Hub::new(
      published,
      0,
      options.limits().send_high_water(),
      stats,
      info,
      clock,
    ));
    let max_concurrent_streams = options.max_concurrent_streams();
    let ports = ServerPorts::new(
      options.stream_window(),
      default_body_limit,
      default_max_body,
      max_interim,
      max_concurrent_streams,
    );
    let owner = Owner::new(engine, stream, now, hub, ports, published).with_linger(linger);
    Ok(Self {
      owner,
      write_burst,
      max_concurrent_streams,
      ended: false,
      end_error: None,
    })
  }

  pub(crate) const fn max_concurrent_streams(&self) -> u32 {
    self.max_concurrent_streams
  }

  fn try_pop_ready(&mut self) -> Option<ServerExchange<S>>
  where
    Received<Server, S>: Send,
  {
    if self.owner.outbound_len() >= self.write_burst {
      return None;
    }
    let now = (self.owner.hub().clock)();
    let OwnerParts {
      engine, ports, hub, ..
    } = self.owner.parts_mut();
    ports.pop_ready(now, engine, hub)
  }

  pub(crate) fn poll_next_request(
    &mut self,
    cx: &mut Context<'_>,
  ) -> Poll<Result<Option<ServerExchange<S>>, Error>>
  where
    Received<Server, S>: Send,
  {
    // 1. Hand out an already-ready request without a turn while outbound stays below write_burst.
    if let Some(exchange) = self.try_pop_ready() {
      return Poll::Ready(Ok(Some(exchange)));
    }
    // 2. Once ended, return the connection error once, then `None` forever.
    if self.ended {
      return match self.end_error.take() {
        Some(err) => Poll::Ready(Err(err)),
        None => Poll::Ready(Ok(None)),
      };
    }
    // 3. Run one turn of the owner, then re-check 1 and 2.
    if let Poll::Ready(res) = self.owner.poll_with_options(cx, true) {
      self.ended = true;
      if let Err(err) = res {
        self.end_error.get_or_insert(err);
      }
    }
    if let Some(exchange) = self.try_pop_ready() {
      return Poll::Ready(Ok(Some(exchange)));
    }
    if self.ended {
      return match self.end_error.take() {
        Some(err) => Poll::Ready(Err(err)),
        None => Poll::Ready(Ok(None)),
      };
    }
    Poll::Pending
  }

  pub(crate) async fn drive_with<F: Future>(&mut self, work: F) -> F::Output {
    let mut work = pin!(work);
    poll_fn(|cx| {
      // Poll `work` first so anything it pushes goes out in the owner poll immediately behind it.
      let work_poll = work.as_mut().poll(cx);
      if !self.ended
        && let Poll::Ready(res) = self.owner.poll_with_options(cx, false)
      {
        self.ended = true;
        if let Err(err) = res {
          self.end_error.get_or_insert(err);
        }
      }
      work_poll
    })
    .await
  }

  pub(crate) fn respond(
    &mut self,
    mut responder: ServerResponder<S>,
    response: Response,
  ) -> Result<(), Error> {
    if !std::ptr::eq(&*responder.hub, &**self.owner.hub()) {
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }
    if self.ended || self.owner.is_finished() || self.owner.in_orderly_end() {
      responder.answered = true;
      if let Some(reply) = responder.watch.take() {
        let _ = reply.give_up();
      }
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }

    let now = (self.owner.hub().clock)();
    if let Err(err) = self.owner.drain_inbox_direct(now) {
      self.ended = true;
      self.end_error.get_or_insert(err);
    }
    if self.owner.is_finished() {
      self.ended = true;
    }
    if self.ended {
      responder.answered = true;
      if let Some(reply) = responder.watch.take() {
        let _ = reply.give_up();
      }
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }

    if responder.is_connect && response.head().status().is_success() {
      responder.answered = true;
      if let Some(reply) = responder.watch.take() {
        let _ = reply.give_up();
      }
      let OwnerParts {
        engine,
        ports,
        wake,
        ..
      } = self.owner.parts_mut();
      date::with_date(|d| engine.set_date(*d));
      ports.handle_unanswered(responder.key, false, now, engine, wake);
      for waker in wake.drain(..) {
        waker.wake();
      }
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }

    let length = response.body().length();
    let (head, body, _info) = response.into_parts();
    let respond_body = match body.into_parts() {
      BodyParts::Known { data, trailers } => RespondBody::Known { data, trailers },
      BodyParts::Channel(receiver) => RespondBody::Channel(receiver),
      other => {
        other.into_source().abandon();
        responder.answered = true;
        if let Some(reply) = responder.watch.take() {
          let _ = reply.give_up();
        }
        let OwnerParts {
          engine,
          ports,
          wake,
          ..
        } = self.owner.parts_mut();
        date::with_date(|d| engine.set_date(*d));
        ports.handle_unanswered(responder.key, false, now, engine, wake);
        for waker in wake.drain(..) {
          waker.wake();
        }
        return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
      }
    };

    responder.answered = true;
    if let Some(reply) = responder.watch.take() {
      let _ = reply.give_up();
    }
    let OwnerParts {
      engine,
      ports,
      hub,
      wake,
    } = self.owner.parts_mut();
    date::with_date(|d| engine.set_date(*d));
    let mut cmd = RespondCmd {
      key: responder.key,
      head,
      length,
      body: respond_body,
      writer_held: false,
    };
    if ports.respond_whole(&mut cmd, now, engine) {
      // The next turn may be far away.
      engine.settle_now(now);
    } else {
      ports.handle_respond(cmd, now, engine, hub, wake);
    }
    for waker in wake.drain(..) {
      waker.wake();
    }
    Ok(())
  }

  pub(crate) fn shutdown(&mut self) {
    if !self.ended {
      self.owner.shutdown_direct();
    }
  }

  #[inline]
  pub(crate) fn info(&self) -> &Arc<ConnectInfo> {
    &self.owner.hub().info
  }

  pub(crate) fn stats(&self) -> Stats {
    self.owner.stats()
  }
}

/// A body that was handed over whole with its request, and then got a limit below its length.
///
/// It is judged when it is read, as a body that is still coming is. So the last limit counts that
/// was set before, and a body that nobody reads is not refused.
pub(crate) struct HeldBody<S: Sharing> {
  hub: S::Ref<Hub<Server, S>>,
  key: StreamKey,
  /// What the last limit says. The exchange sets it.
  too_long: S::Ref<S::Flag>,
  /// See [`Inlined`].
  is_declared: bool,
  body: Body,
}

impl<S: Sharing> BodySource for HeldBody<S>
where
  Self: Send,
{
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if self.too_long.get() && !self.body.is_end() {
      let _ = self.hub.inbox.push(ServerCommand::TooLong(self.key), None);
      let error = Error::new(ErrorKind::Refused(Limit::Body), RetryClass::Unknown);
      return Poll::Ready(Some(Err(error)));
    }
    self.body.poll_data(cx)
  }

  /// As a body that is still coming says it: only what was declared. So whoever collects this one
  /// asks for its octets too, and meets the limit of the exchange there.
  fn length(&self) -> BodyLength {
    if self.is_declared {
      self.body.length()
    } else {
      BodyLength::Unknown
    }
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.body.trailers()
  }
}

/// A body that was handed over whole with its request.
#[derive(Clone, Copy)]
struct Inlined {
  length: u64,
  /// Whether the request has a `content-length`.
  is_declared: bool,
}

/// Generic internal exchange carrying the request and its responder.
pub(crate) struct ServerExchange<S: Sharing> {
  pub(crate) request: Request,
  pub(crate) responder: ServerResponder<S>,
  inlined: Option<Inlined>,
  /// Shared with the [`HeldBody`] in the request, if there is one.
  too_long: Option<S::Ref<S::Flag>>,
}

impl<S: Sharing> ServerExchange<S> {
  #[inline]
  pub(crate) fn request(&self) -> &Request {
    &self.request
  }

  #[inline]
  pub(crate) fn request_mut(&mut self) -> &mut Request {
    &mut self.request
  }

  #[inline]
  pub(crate) fn info(&self) -> &ConnectInfo {
    &self.responder.hub.info
  }

  #[inline]
  pub(crate) fn into_parts(self) -> (Request, ServerResponder<S>) {
    (self.request, self.responder)
  }

  pub(crate) fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    if wait == Wait::ResponseHead {
      return;
    }
    let _ = self.responder.hub.inbox.push(
      ServerCommand::SetLimit(Box::new(SetLimitCmd {
        key: self.responder.key,
        wait,
        limit,
      })),
      None,
    );
  }

  pub(crate) fn set_max_body(&mut self, octets: Option<u64>)
  where
    HeldBody<S>: Send,
  {
    if let Some(inlined) = self.inlined {
      let is_too_long = octets.is_some_and(|octets| inlined.length > octets);
      if let Some(too_long) = &self.too_long {
        too_long.set(is_too_long);
      } else if is_too_long && !self.request.body().is_end() {
        let too_long = S::Ref::from(<S::Flag as Flag>::new(true));
        let body = mem::take(self.request.body_mut());
        *self.request.body_mut() = Body::from_source(Box::new(HeldBody {
          hub: self.responder.hub.clone(),
          key: self.responder.key,
          too_long: too_long.clone(),
          is_declared: inlined.is_declared,
          body,
        }));
        self.too_long = Some(too_long);
      }
    }
    let _ = self.responder.hub.inbox.push(
      ServerCommand::SetMaxBody(Box::new(SetMaxBodyCmd {
        key: self.responder.key,
        octets,
      })),
      None,
    );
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
    let reply = if let Some(reply) = watch.as_ref() {
      reply
    } else {
      let reply = Reply::<(), S>::waiting(cx.waker());
      if hub
        .inbox
        .push(ServerCommand::Watch(key, reply.clone()), None)
        .is_err()
      {
        *peer_gone = true;
        return Poll::Ready(());
      }
      *watch = Some(reply);
      return Poll::Pending;
    };
    match reply.poll_take(cx) {
      Poll::Ready(()) => {
        *peer_gone = true;
        *watch = None;
        Poll::Ready(())
      }
      Poll::Pending => Poll::Pending,
    }
  })
  .await;
}

/// Generic internal responder for one server exchange.
pub(crate) struct ServerResponder<S: Sharing> {
  hub: S::Ref<Hub<Server, S>>,
  key: StreamKey,
  answered: bool,
  interim_sent: u32,
  max_interim: u32,
  watch: Option<S::Ref<Reply<(), S>>>,
  peer_gone: bool,
  is_connect: bool,
  is_head: bool,
  writer_held: bool,
  writer_clean: bool,
  tunnel_inbound: Option<S::Ref<InboundCell<S>>>,
  tell_at: usize,
  #[cfg(feature = "websocket")]
  connect_head: Option<Box<RequestHead>>,
}

impl<S: Sharing> ServerResponder<S> {
  fn new(hub: S::Ref<Hub<Server, S>>, key: StreamKey, max_interim: u32, is_head: bool) -> Self {
    Self {
      hub,
      key,
      answered: false,
      interim_sent: 0,
      max_interim,
      watch: None,
      peer_gone: false,
      is_connect: false,
      is_head,
      writer_held: false,
      writer_clean: false,
      tunnel_inbound: None,
      tell_at: 1,
      #[cfg(feature = "websocket")]
      connect_head: None,
    }
  }

  fn new_connect(
    hub: S::Ref<Hub<Server, S>>,
    key: StreamKey,
    max_interim: u32,
    inbound: S::Ref<InboundCell<S>>,
    tell_at: usize,
    #[cfg(feature = "websocket")] connect_head: Option<Box<RequestHead>>,
  ) -> Self {
    Self {
      hub,
      key,
      answered: false,
      interim_sent: 0,
      max_interim,
      watch: None,
      peer_gone: false,
      is_connect: true,
      is_head: false,
      writer_held: false,
      writer_clean: false,
      tunnel_inbound: Some(inbound),
      tell_at,
      #[cfg(feature = "websocket")]
      connect_head,
    }
  }

  #[cfg(feature = "websocket")]
  #[inline]
  pub(crate) fn connect_head(&self) -> Option<&RequestHead> {
    self.connect_head.as_deref()
  }

  pub(crate) async fn respond(mut self, response: Response) -> Result<(), Error> {
    if self.is_connect && response.head().status().is_success() {
      self.answered = true;
      if let Some(reply) = self.watch.take() {
        let _ = reply.give_up();
      }
      let _ = self
        .hub
        .inbox
        .push(ServerCommand::Unanswered(self.key), None);
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }

    let length = response.body().length();
    let (head, body, _info) = response.into_parts();
    let omit = self.is_head
      || head.status() == StatusCode::NO_CONTENT
      || head.status() == StatusCode::NOT_MODIFIED;
    let (respond_body, pump_parts) = match body.into_parts() {
      BodyParts::Known { data, trailers } => (RespondBody::Known { data, trailers }, None),
      BodyParts::Channel(receiver) => (RespondBody::Channel(receiver), None),
      other if omit => {
        other.into_source().abandon();
        (RespondBody::Omitted, None)
      }
      other => {
        let source = other.into_source();
        let (sender, ch_body) = Body::channel(self.hub.send_high_water);
        let BodyParts::Channel(receiver) = ch_body.into_parts() else {
          source.abandon();
          return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown));
        };
        (RespondBody::Channel(receiver), Some((source, sender)))
      }
    };

    self.answered = true;
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    let cmd = ServerCommand::Respond(Box::new(RespondCmd {
      key: self.key,
      head,
      length,
      body: respond_body,
      writer_held: pump_parts.is_some(),
    }));
    if self.hub.inbox.push(cmd, None).is_err() {
      if let Some((source, _sender)) = pump_parts {
        source.abandon();
      }
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }

    if let Some((source, sender)) = pump_parts {
      self.writer_held = true;
      let result = pump_source_to_sender(source, sender).await;
      self.writer_clean = result.is_ok();
      result?;
    }
    Ok(())
  }

  pub(crate) async fn start(
    mut self,
    response: Response<()>,
    length: BodyLength,
  ) -> Result<ServerBodyWriter<S>, Error> {
    if self.is_connect && response.head().status().is_success() {
      self.answered = true;
      if let Some(reply) = self.watch.take() {
        let _ = reply.give_up();
      }
      let _ = self
        .hub
        .inbox
        .push(ServerCommand::Unanswered(self.key), None);
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }
    let (head, (), _info) = response.into_parts();
    let expected = if self.is_head
      || head.status() == StatusCode::NO_CONTENT
      || head.status() == StatusCode::NOT_MODIFIED
    {
      BodyLength::Unknown
    } else {
      length
    };
    let (sender, ch_body) = Body::channel(self.hub.send_high_water);
    let BodyParts::Channel(receiver) = ch_body.into_parts() else {
      return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown));
    };

    self.answered = true;
    let watch = self.watch.take();
    let peer_gone = self.peer_gone;
    let cmd = ServerCommand::Respond(Box::new(RespondCmd {
      key: self.key,
      head,
      length,
      body: RespondBody::Channel(receiver),
      writer_held: true,
    }));
    if self.hub.inbox.push(cmd, None).is_err() {
      if let Some(reply) = watch {
        let _ = reply.give_up();
      }
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }
    Ok(ServerBodyWriter {
      hub: self.hub.clone(),
      key: self.key,
      sender: Some(sender),
      expected,
      sent: 0,
      clean: false,
      watch,
      peer_gone,
    })
  }

  pub(crate) async fn upgrade(
    mut self,
    response: Response<()>,
  ) -> Result<TunnelInner<S>, Box<(Error, Option<Self>)>> {
    if !self.is_connect || !response.head().status().is_success() {
      return Err(Box::new((
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown),
        Some(self),
      )));
    }

    let Some(inbound) = self.tunnel_inbound.take() else {
      self.answered = true;
      return Err(Box::new((
        Error::new(ErrorKind::Closed, RetryClass::Unknown),
        None,
      )));
    };

    let (head, (), _info) = response.into_parts();
    let outbound = OutboundCell::<S>::new();

    self.answered = true;
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    let cmd = ServerCommand::Upgrade(Box::new(UpgradeCmd {
      key: self.key,
      head,
      outbound: outbound.clone(),
    }));
    if self.hub.inbox.push(cmd, None).is_err() {
      return Err(Box::new((
        Error::new(ErrorKind::Closed, RetryClass::Unknown),
        None,
      )));
    }
    Ok(TunnelInner::new_server(
      self.hub.clone(),
      self.key,
      inbound,
      outbound,
      self.tell_at,
    ))
  }

  pub(crate) async fn inform(&mut self, status: StatusCode, fields: &Fields) -> Result<(), Error> {
    if !status.is_informational()
      || status == StatusCode::CONTINUE
      || status == StatusCode::SWITCHING_PROTOCOLS
      || self.interim_sent >= self.max_interim
    {
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }

    let mut head = ResponseHead::new(status);
    *head.fields_mut() = fields.clone();
    let cmd = ServerCommand::Inform(Box::new(InformCmd {
      key: self.key,
      head,
    }));
    if self.hub.inbox.push(cmd, None).is_err() {
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }
    self.interim_sent = self.interim_sent.saturating_add(1);
    Ok(())
  }

  pub(crate) async fn peer_closed(&mut self) {
    wait_peer_closed::<S>(&self.hub, self.key, &mut self.watch, &mut self.peer_gone).await;
  }

  pub(crate) fn reset(mut self, reason: Reason) {
    self.answered = true;
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    let _ = self
      .hub
      .inbox
      .push(ServerCommand::Reset(self.key, reason), None);
  }
}

impl<S: Sharing> Drop for ServerResponder<S> {
  fn drop(&mut self) {
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    if !self.answered {
      self.answered = true;
      let _ = self
        .hub
        .inbox
        .push(ServerCommand::Unanswered(self.key), None);
    } else if self.writer_held {
      let kind = if self.writer_clean {
        ReleaseKind::Whole
      } else {
        ReleaseKind::Cut
      };
      let _ = self
        .hub
        .inbox
        .push(ServerCommand::WriterReleased(self.key, kind), None);
    }
  }
}

impl<S: Sharing> fmt::Debug for ServerResponder<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Responder")
      .field("slot", &self.key.index())
      .field("answered", &self.answered)
      .field("interim_sent", &self.interim_sent)
      .field("peer_gone", &self.peer_gone)
      .finish()
  }
}

/// Generic internal streaming response body writer paired with one server exchange.
pub(crate) struct ServerBodyWriter<S: Sharing> {
  hub: S::Ref<Hub<Server, S>>,
  key: StreamKey,
  sender: Option<BodySender>,
  expected: BodyLength,
  sent: u64,
  clean: bool,
  watch: Option<S::Ref<Reply<(), S>>>,
  peer_gone: bool,
}

impl<S: Sharing> ServerBodyWriter<S> {
  pub(crate) async fn closed(&mut self) {
    wait_peer_closed::<S>(&self.hub, self.key, &mut self.watch, &mut self.peer_gone).await;
  }

  fn fail_length(&mut self) -> Error {
    let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
    if let Some(sender) = self.sender.take() {
      // Failing the channel preserves any chunks already queued ahead of this error, then causes
      // the owner's `feed` to reset the stream with `Reason::InternalError`.
      sender.fail(err.clone());
    }
    self.clean = true;
    err
  }

  pub(crate) async fn send(&mut self, data: impl Into<Bytes>) -> Result<(), Error> {
    if self.sender.is_none() {
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }
    let data = data.into();
    let next = if let BodyLength::Exact(max) = self.expected {
      match u64::try_from(data.len())
        .ok()
        .and_then(|len| self.sent.checked_add(len))
      {
        Some(next) if next <= max => Some(next),
        _ => return Err(self.fail_length()),
      }
    } else {
      None
    };
    let Some(sender) = self.sender.as_mut() else {
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    };
    if sender.send(data).await.is_err() {
      let _ = self.sender.take();
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }
    if let Some(next) = next {
      self.sent = next;
    }
    Ok(())
  }

  pub(crate) async fn finish(mut self, trailers: Option<&Fields>) -> Result<(), Error> {
    if self.sender.is_none() {
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }
    if let BodyLength::Exact(max) = self.expected
      && self.sent < max
    {
      return Err(self.fail_length());
    }
    let Some(sender) = self.sender.as_mut() else {
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    };
    if sender.send(Bytes::new()).await.is_err() {
      let _ = self.sender.take();
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    }
    if let Some(sender) = self.sender.take() {
      sender.finish(trailers.cloned());
    }
    self.clean = true;
    Ok(())
  }
}

impl<S: Sharing> Drop for ServerBodyWriter<S> {
  fn drop(&mut self) {
    if let Some(reply) = self.watch.take() {
      let _ = reply.give_up();
    }
    drop(self.sender.take());
    let kind = if self.clean {
      ReleaseKind::Whole
    } else {
      ReleaseKind::Cut
    };
    let _ = self
      .hub
      .inbox
      .push(ServerCommand::WriterReleased(self.key, kind), None);
  }
}

/// One HTTP/2 server connection, driven by the application that pulls it.
///
/// The connection spawns no background task. Pull incoming requests with
/// [`next_request`](Self::next_request) and spawn each handler onto its own task, or drive
/// in-place work with [`drive_with`](Self::drive_with):
///
/// One task for each handler:
///
/// ```rust,no_run
/// # #[cfg(feature = "tokio")]
/// # async fn serve(
/// #   mut connection: fulmar_h2::ServerConnection<agnostic_net::tokio::Net>,
/// # ) -> Result<(), fulmar_proto::Error> {
/// # use fulmar_h2::Exchange;
/// # use fulmar_proto::{Response, StatusCode};
/// # async fn handle(exchange: Exchange) {
/// #   let (_req, responder) = exchange.into_parts();
/// #   let _ = responder.respond(Response::new(StatusCode::OK)).await;
/// # }
/// while let Some(exchange) = connection.next_request().await? {
///   tokio::spawn(handle(exchange));
/// }
/// # Ok(())
/// # }
/// ```
///
/// One thread for each core, running `!Send` handlers inside a `FuturesUnordered` with a
/// concurrency limit:
///
/// ```rust,no_run
/// # use fulmar_h2::{Exchange, ServerConnection};
/// # use fulmar_proto::{Response, StatusCode};
/// # use futures_util::{
/// #   future::{Either, select},
/// #   stream::{FuturesUnordered, StreamExt},
/// # };
/// # use std::pin::pin;
/// # async fn handle(exchange: Exchange) {
/// #   let (_req, responder) = exchange.into_parts();
/// #   let _ = responder.respond(Response::new(StatusCode::OK)).await;
/// # }
/// # async fn serve<N: agnostic_net::Net>(
/// #   mut connection: ServerConnection<N>,
/// #   limit: usize,
/// # ) -> Result<(), fulmar_proto::Error> {
/// let mut handlers = FuturesUnordered::new();
/// loop {
///   if handlers.len() >= limit {
///     let _ = connection.drive_with(handlers.next()).await;
///     continue;
///   }
///   if handlers.is_empty() {
///     let Some(exchange) = connection.next_request().await? else {
///       break;
///     };
///     handlers.push(handle(exchange));
///     continue;
///   }
///   let ready = {
///     let next = pin!(connection.next_request());
///     let done = pin!(handlers.next());
///     match select(next, done).await {
///       Either::Left((res, _)) => Some(res?),
///       Either::Right((_, _)) => None,
///     }
///   };
///   match ready {
///     Some(Some(exchange)) => handlers.push(handle(exchange)),
///     Some(None) => break,
///     None => {}
///   }
/// }
/// while handlers.next().await.is_some() {}
/// # Ok(())
/// # }
/// ```
pub struct ServerConnection<N: Net> {
  inner: ServerConn<N, Threads>,
}

impl<N: Net> ServerConnection<N> {
  /// Wraps an accepted [`NetStream`] as an HTTP/2 server connection using `options`.
  ///
  /// Performs no I/O and spawns no task. When `options.max_age()` is set, up to 10 % is taken off
  /// at random so many connections do not end together.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `options` fails validation.
  pub fn new(stream: NetStream<N::TcpStream>, options: &Options) -> Result<Self, OptionsError> {
    Ok(Self {
      inner: ServerConn::new(stream, options)?,
    })
  }

  /// Moves the connection and returns the next request. `None`: the connection has ended well.
  /// Safe to cancel.
  ///
  /// **Nothing of this connection moves while nobody polls it:** no request, no answer, no body,
  /// no PING. So spawn the handler and come back at once, or run it with
  /// [`drive_with`](Self::drive_with). A loop that awaits its handler in place works over
  /// HTTP/1.1, and here it stops for ever as soon as that handler waits for a body or for room to
  /// write.
  ///
  /// # Errors
  ///
  /// Returns the connection [`Error`] once after any refusal has been flushed and the connection
  /// has closed, then `Ok(None)` on subsequent calls.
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

  /// Runs `work` on this task and moves the connection meanwhile.
  ///
  /// For a handler that is awaited in place, for one thread on each core where a handler need not
  /// be `Send`, and for a caller at its own limit that waits for a permit. Requests that arrive
  /// meanwhile wait for the next [`next_request`](Self::next_request), and so does an error of
  /// the connection.
  pub async fn drive_with<F: Future>(&mut self, work: F) -> F::Output {
    self.inner.drive_with(work).await
  }

  /// Answers on this task: no lock and no wakeup.
  ///
  /// The body must be known or from [`Body::channel`]. It goes out with the next poll of
  /// [`next_request`](Self::next_request) or [`drive_with`](Self::drive_with).
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] if the connection has already ended, or
  /// [`ErrorKind::InvalidMessage`] if the response body is a [`BodySource`](fulmar_proto::BodySource)
  /// (in which case the client receives `500 Internal Server Error`) or `responder` belongs to
  /// another connection.
  pub fn respond(&mut self, responder: Responder, response: Response) -> Result<(), Error> {
    self.inner.respond(responder.inner, response)
  }

  /// Accepts no request after those that are under way.
  ///
  /// Keep calling [`next_request`](Self::next_request) until it returns `Ok(None)`.
  pub fn shutdown(&mut self) {
    self.inner.shutdown();
  }

  /// Connection metadata, carrying [`Version::H2`] when the stream had no negotiated version.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    self.inner.info()
  }

  /// Current connection statistics.
  pub fn stats(&self) -> Stats {
    self.inner.stats()
  }

  /// Maximum number of concurrent peer-initiated streams configured for this connection.
  pub const fn max_concurrent_streams(&self) -> u32 {
    self.inner.max_concurrent_streams()
  }
}

impl<N: Net> fmt::Debug for ServerConnection<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}

/// One incoming HTTP/2 request and its [`Responder`].
///
/// Dropping an `Exchange` without answering responds with `500 Internal Server Error` (or `413`
/// or `408` if the request body was broken that way) and keeps the connection running.
pub struct Exchange {
  inner: ServerExchange<Threads>,
}

impl Exchange {
  /// The incoming request.
  pub fn request(&self) -> &Request {
    self.inner.request()
  }

  /// The incoming request, for reading or mutating it before splitting with
  /// [`into_parts`](Self::into_parts).
  pub fn request_mut(&mut self) -> &mut Request {
    self.inner.request_mut()
  }

  /// Connection metadata for the underlying HTTP/2 connection.
  pub fn info(&self) -> &ConnectInfo {
    self.inner.info()
  }

  /// Splits this exchange into its [`Request`] and [`Responder`].
  pub fn into_parts(self) -> (Request, Responder) {
    let (request, responder) = self.inner.into_parts();
    (request, Responder { inner: responder })
  }

  /// Overrides one per-wait timeout for this exchange.
  ///
  /// [`Wait::ResponseHead`] has no effect on a server.
  pub fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    self.inner.set_limit_for(wait, limit);
  }

  /// Overrides the maximum request body size in octets for this exchange.
  ///
  /// Call it before the body is first read, taken out or replaced. The last limit counts.
  pub fn set_max_body(&mut self, octets: Option<u64>) {
    self.inner.set_max_body(octets);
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

/// Answers one request, from any task.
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
  /// The response carries no `content-length`. If the request is not a `CONNECT` or `response` is
  /// not `2xx`, returns [`UpgradeError`] carrying this responder back so the handler can still
  /// send a regular HTTP response.
  ///
  /// # Errors
  ///
  /// Returns [`UpgradeError`] with [`ErrorKind::InvalidMessage`] and the responder still attached
  /// when the request or response cannot be upgraded, or [`ErrorKind::Closed`] with `None` if the
  /// connection has ended.
  pub async fn upgrade(self, response: Response<()>) -> Result<Tunnel, UpgradeError> {
    match self.inner.upgrade(response).await {
      Ok(inner) => Ok(Tunnel::from_inner(inner)),
      Err(boxed) => {
        let (error, inner) = *boxed;
        Err(UpgradeError::from_parts(
          error,
          inner.map(|r| Self { inner: r }),
          false,
        ))
      }
    }
  }

  /// Sends the whole answer.
  ///
  /// Resolves when the connection has all of it. The socket may get it later, and `Ok` does not
  /// say that the client got it. A request body that nobody has begun to read by then cannot be
  /// read any more.
  ///
  /// A `2xx` answer to a `CONNECT` request is refused with [`ErrorKind::InvalidMessage`] and the
  /// client receives `500 Internal Server Error`; use [`upgrade`](Self::upgrade) instead.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] if the connection or stream ended before the answer could be
  /// handed over, [`ErrorKind::InvalidMessage`] on a `2xx` answer to a `CONNECT`, or the error
  /// produced by a [`BodySource`](fulmar_proto::BodySource).
  pub async fn respond(self, response: Response) -> Result<(), Error> {
    self.inner.respond(response).await
  }

  /// Sends the head now and returns a [`BodyWriter`] to stream the body by hand.
  ///
  /// A `2xx` answer to a `CONNECT` request is refused with [`ErrorKind::InvalidMessage`] and the
  /// client receives `500 Internal Server Error`; use [`upgrade`](Self::upgrade) instead.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] if the connection has already ended, or
  /// [`ErrorKind::InvalidMessage`] on a `2xx` answer to a `CONNECT`.
  pub async fn start(
    self,
    response: Response<()>,
    length: BodyLength,
  ) -> Result<BodyWriter, Error> {
    self
      .inner
      .start(response, length)
      .await
      .map(|inner| BodyWriter { inner })
  }

  /// Sends an informational `1xx` response head (at most `max_interim`, neither `100` nor `101`).
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] for `100`, `101`, a non-`1xx` status, or once the
  /// per-exchange interim limit has been reached, and [`ErrorKind::Closed`] if the connection has
  /// ended.
  pub async fn inform(&mut self, status: StatusCode, fields: &Fields) -> Result<(), Error> {
    self.inner.inform(status, fields).await
  }

  /// Resolves when the client has given up on this exchange, or the connection is gone.
  ///
  /// Intended for `select!` around slow handler work. Once ready, subsequent calls are ready
  /// immediately.
  pub async fn peer_closed(&mut self) {
    self.inner.peer_closed().await;
  }

  /// Resets this stream with `reason` without sending a response.
  pub fn reset(self, reason: Reason) {
    self.inner.reset(reason);
  }
}

impl fmt::Debug for Responder {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}

/// Boxed interior of [`UpgradeError`] so `Result<_, UpgradeError>` stays pointer-sized.
struct UpgradeErrorInner {
  error: Error,
  responder: Option<Responder>,
  #[cfg(feature = "websocket")]
  unsupported_version: bool,
}

/// Error returned by [`Responder::upgrade`] and, with the `websocket` feature,
/// `Responder::into_websocket`.
///
/// When [`into_responder`](Self::into_responder) yields `Some`, the stream is still open and the
/// handler may answer it with an ordinary HTTP response (such as `400 Bad Request`). When it
/// yields `None`, the stream or connection has already failed.
pub struct UpgradeError(Box<UpgradeErrorInner>);

impl UpgradeError {
  pub(crate) fn from_parts(
    error: Error,
    responder: Option<Responder>,
    unsupported_version: bool,
  ) -> Self {
    #[cfg(not(feature = "websocket"))]
    let _ = unsupported_version;
    Self(Box::new(UpgradeErrorInner {
      error,
      responder,
      #[cfg(feature = "websocket")]
      unsupported_version,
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

  /// Builds a `400 Bad Request` refusal response, adding `sec-websocket-version: 13` when an
  /// unsupported or missing WebSocket version caused the error.
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub fn suggested_response(&self) -> Response {
    let mut response = Response::new(StatusCode::BAD_REQUEST);
    if self.0.unsupported_version {
      let _ = response
        .head_mut()
        .fields_mut()
        .append("sec-websocket-version", "13");
    }
    response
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

/// Streaming response body writer returned by [`Responder::start`].
///
/// Dropped without calling [`finish`](Self::finish), the stream is reset with
/// [`Reason::InternalError`] unless the response carries no body (`HEAD`, `204`, or `304`), so
/// the client never takes a truncated body for a complete one.
pub struct BodyWriter {
  inner: ServerBodyWriter<Threads>,
}

impl BodyWriter {
  /// Waits until the client has given up this response, or its connection has ended.
  ///
  /// Once ready, subsequent calls are ready immediately. Safe to cancel.
  /// Over HTTP/1.1, a client that closes its sending side counts as gone, as for
  /// [`Responder::peer_closed`].
  pub async fn closed(&mut self) {
    self.inner.closed().await;
  }

  /// Queues `data`, waiting while buffered output is at or above `send_high_water`.
  ///
  /// The whole chunk is queued, or nothing is queued if cancelled while waiting.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] if `data` would exceed an exact [`BodyLength`] (before
  /// queueing `data` and resetting the stream with [`Reason::InternalError`]), or
  /// [`ErrorKind::Closed`] when the exchange or connection is over.
  pub async fn send(&mut self, data: impl Into<Bytes>) -> Result<(), Error> {
    self.inner.send(data).await
  }

  /// Ends the response body cleanly, optionally followed by `trailers`.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::InvalidMessage`] if fewer octets than an exact [`BodyLength`] were sent
  /// (resetting the stream with [`Reason::InternalError`]), or [`ErrorKind::Closed`] when the
  /// exchange or connection is over.
  pub async fn finish(self, trailers: Option<&Fields>) -> Result<(), Error> {
    self.inner.finish(trailers).await
  }
}

impl fmt::Debug for BodyWriter {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BodyWriter").finish_non_exhaustive()
  }
}

#[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
mod tests;
