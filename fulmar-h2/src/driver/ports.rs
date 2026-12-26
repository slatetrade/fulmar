//! Per-stream port table for the HTTP/2 client owner driver.
//!
//! Each live stream occupies the slot at its [`StreamKey::index`]. Inbound `DATA` slices are
//! copied once into either the port's arrived queue (joining small pieces up to 4 KiB) or
//! straight into a collector's vector, then pushed into an [`InboundCell`] or carried inline
//! with the head when the whole body arrived and is at most 16 KiB.

use crate::{
  Reason,
  driver::{
    body::{Collect, CollectAnswer, Received, ReleaseKind, refused_collect},
    credit::{self, EngineCredit},
    owner::Hub,
    tunnel::{OutboundCell, TunnelInner},
  },
  engine::{Client, Engine, Inbound, SendRefused, Stage, StreamKey},
};
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodyReceiver, Bytes, ConnectInfo, Error, ErrorKind, Fields, Phase,
  Request, RequestHead, RequestOptions, Response, ResponseHead, RetryClass, SendError, Wait,
  mux::{InboundCell, Reply, Sharing},
};
use std::{
  collections::VecDeque,
  mem,
  sync::Arc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

/// Upper bound on an inline response body that travels with its head without an [`InboundCell`].
const INLINE_BODY_LIMIT: usize = 16 * 1024;

/// Pieces below this size are joined into one chunk in the port before being pushed to a cell.
const JOINED_CHUNK_SIZE: usize = 4 * 1024;

/// Extra capacity reserved on joined buffers so `Bytes::from(Vec<u8>)` needs no second allocation.
const PACKVEC_HEADER_ROOM: usize = 64;

/// Opening mode for a client port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenMode {
  /// Ordinary HTTP request/response exchange.
  Request,
  /// RFC 8441 extended `CONNECT` opened via `open_tunnel`.
  ExtendedTunnel,
  /// Plain `CONNECT` opened via `connect_to`.
  PlainConnect,
}

/// Successful response delivered from the owner to a waiting client future.
pub(crate) enum ResponseAnswer<S: Sharing> {
  /// Whole response carried inline (head + end + at most 16 KiB body).
  Inline { response: Response, key: StreamKey },
  /// Streamed response backed by an [`InboundCell`] and [`Received`].
  Streamed {
    head: ResponseHead,
    info: Arc<ConnectInfo>,
    received: Box<Received<Client, S>>,
  },
  /// Accepted tunnel (`2xx` to an extended or plain `CONNECT`).
  Tunnel {
    head: ResponseHead,
    tunnel: TunnelInner<S>,
  },
}

/// Answer delivered through a caller's [`Reply`].
pub(crate) type Answer<S> = Result<ResponseAnswer<S>, SendError>;

/// Reassembles a known [`Body`] from its bytes and optional trailers without copying.
pub(crate) fn known_body(data: Bytes, trailers: Option<Fields>) -> Body {
  match trailers {
    Some(fields) => Body::full_with_trailers(data, fields),
    None if data.is_empty() => Body::empty(),
    None => Body::full(data),
  }
}

/// Parses a `content-length` field value as a base-10 unsigned 64-bit integer.
pub(crate) fn parse_content_length(value: Option<&[u8]>) -> Option<u64> {
  let text = std::str::from_utf8(value?).ok()?;
  text.parse::<u64>().ok()
}

/// Active owner-side collector gathering a response body into a single vector.
pub(crate) struct Collecting<S: Sharing> {
  pub(crate) buf: Vec<u8>,
  limit: usize,
  reply: S::Ref<Reply<CollectAnswer, S>>,
  started: Instant,
}

/// Outbound request body or tunnel write state owned by one live port.
pub(crate) enum Outgoing<S: Sharing> {
  None,
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Channel {
    receiver: BodyReceiver,
    waker: Waker,
    wants: bool,
    chunk_taken: bool,
  },
  Pumped {
    receiver: BodyReceiver,
    waker: Waker,
    wants: bool,
  },
  Tunnel {
    cell: S::Ref<OutboundCell<S>>,
    wants: bool,
  },
}

impl<S: Sharing> Outgoing<S> {
  #[inline]
  const fn has_receiver(&self) -> bool {
    matches!(self, Self::Channel { .. } | Self::Pumped { .. })
  }

  fn receiver_mut(&mut self) -> Option<(&mut BodyReceiver, &Waker, &mut bool)> {
    match self {
      Self::Channel {
        receiver,
        waker,
        wants,
        ..
      }
      | Self::Pumped {
        receiver,
        waker,
        wants,
      } => Some((receiver, waker, wants)),
      Self::None | Self::Known { .. } | Self::Tunnel { .. } => None,
    }
  }

  fn mark_chunk_taken(&mut self) {
    if let Self::Channel { chunk_taken, .. } = self {
      *chunk_taken = true;
    }
  }

  fn set_wants(&mut self, value: bool) {
    if let Self::Channel { wants, .. } | Self::Pumped { wants, .. } | Self::Tunnel { wants, .. } =
      self
    {
      *wants = value;
    }
  }
}

/// State held by the owner for one live client exchange or tunnel.
pub(crate) struct Port<S: Sharing> {
  key: StreamKey,
  reply: Option<S::Ref<Reply<Answer<S>, S>>>,
  options: RequestOptions,
  open_mode: OpenMode,
  orig_head: Option<RequestHead>,
  is_head: bool,
  is_tunnel: bool,
  fail_outbound: bool,
  head: Option<ResponseHead>,
  announced_len: Option<u64>,
  arrived: VecDeque<Bytes>,
  arrived_small: Vec<u8>,
  arrived_bytes: usize,
  cell: Option<S::Ref<InboundCell<S>>>,
  in_cell: usize,
  cell_ended: bool,
  end: Option<Result<Option<Fields>, Error>>,
  recv_ended: bool,
  collecting: Option<Collecting<S>>,
  body_limit: Option<Duration>,
  outgoing: Outgoing<S>,
  reads: bool,
  writes: bool,
  ready_err: Option<SendError>,
  received_in_call: usize,
  in_news: bool,
  in_consumed: bool,
  in_late: bool,
  in_flushing_retire: bool,
  needs_reset: bool,
}

impl<S: Sharing> Port<S> {
  /// Creates a port for a newly accepted request.
  pub(crate) fn new(
    key: StreamKey,
    reply: S::Ref<Reply<Answer<S>, S>>,
    outgoing: Outgoing<S>,
    options: RequestOptions,
    is_head: bool,
    default_body_limit: Option<Duration>,
  ) -> Self {
    let body_limit = options.limit_for(Wait::Body).unwrap_or(default_body_limit);
    let writes = outgoing.has_receiver();
    Self {
      key,
      reply: Some(reply),
      options,
      open_mode: OpenMode::Request,
      orig_head: None,
      is_head,
      is_tunnel: false,
      fail_outbound: false,
      head: None,
      announced_len: None,
      arrived: VecDeque::new(),
      arrived_small: Vec::new(),
      arrived_bytes: 0,
      cell: None,
      in_cell: 0,
      cell_ended: false,
      end: None,
      recv_ended: false,
      collecting: None,
      body_limit,
      outgoing,
      reads: false,
      writes,
      ready_err: None,
      received_in_call: 0,
      in_news: false,
      in_consumed: false,
      in_late: false,
      in_flushing_retire: false,
      needs_reset: false,
    }
  }

  /// Creates a port for an extended or plain `CONNECT` waiting on its final response head.
  pub(crate) fn new_tunnel_open(
    key: StreamKey,
    reply: S::Ref<Reply<Answer<S>, S>>,
    options: RequestOptions,
    default_body_limit: Option<Duration>,
    open_mode: OpenMode,
    orig_head: Option<RequestHead>,
  ) -> Self {
    let body_limit = options.limit_for(Wait::Body).unwrap_or(default_body_limit);
    Self {
      key,
      reply: Some(reply),
      options,
      open_mode,
      orig_head,
      is_head: false,
      is_tunnel: false,
      fail_outbound: false,
      head: None,
      announced_len: None,
      arrived: VecDeque::new(),
      arrived_small: Vec::new(),
      arrived_bytes: 0,
      cell: None,
      in_cell: 0,
      cell_ended: false,
      end: None,
      recv_ended: false,
      collecting: None,
      body_limit,
      outgoing: Outgoing::None,
      reads: false,
      writes: false,
      ready_err: None,
      received_in_call: 0,
      in_news: false,
      in_consumed: false,
      in_late: false,
      in_flushing_retire: false,
      needs_reset: false,
    }
  }

  /// Stream key associated with this port.
  #[inline]
  pub(crate) const fn key(&self) -> StreamKey {
    self.key
  }

  /// Resolves this port's reply immediately with `err` (consuming the port) and pushes any waker.
  pub(crate) fn fail_immediately(mut self, err: Error, wake: &mut Vec<Waker>) {
    if let Some(reply) = self.reply.take() {
      let answer = Err(
        self
          .ready_err
          .take()
          .unwrap_or_else(|| SendError::new(err, None)),
      );
      if let Some(waker) = reply.put(answer) {
        wake.push(waker);
      }
    }
  }

  /// Active collector capacity, for internal reservation tests.
  #[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
  pub(crate) fn collecting_capacity(&self) -> Option<usize> {
    self.collecting.as_ref().map(|c| c.buf.capacity())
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

  /// Consumes all arrived bytes into one [`Bytes`] handle for inline response delivery.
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

  fn can_retire(&self) -> bool {
    self.reply.is_none() && !self.reads && !self.writes
  }
}

/// Maximum port-table capacity kept warm across idle gaps; larger tables shrink at zero live.
const RETAIN_PORTS: usize = 8;

/// Slot-indexed collection of live client ports beside the engine.
pub(crate) struct Ports<S: Sharing> {
  slots: Vec<Option<Port<S>>>,
  live: usize,
  open_receivers: usize,
  stream_window: usize,
  tell_at: usize,
  default_body_limit: Option<Duration>,
  news_keys: Vec<StreamKey>,
  consumed_keys: Vec<StreamKey>,
  late_keys: Vec<StreamKey>,
  reset_keys: Vec<StreamKey>,
  flushing_retires: Vec<StreamKey>,
}

impl<S: Sharing> Ports<S> {
  /// Creates an empty port table parameterized by initial stream window and body timeout.
  pub(crate) fn new(stream_window: u32, default_body_limit: Option<Duration>) -> Self {
    let win = stream_window as usize;
    let tell_at = win.checked_div(4).unwrap_or(1).max(1);
    Self {
      slots: Vec::new(),
      live: 0,
      open_receivers: 0,
      stream_window: win,
      tell_at,
      default_body_limit,
      news_keys: Vec::new(),
      consumed_keys: Vec::new(),
      late_keys: Vec::new(),
      reset_keys: Vec::new(),
      flushing_retires: Vec::new(),
    }
  }

  /// Default `Wait::Body` timeout from connection [`Options`](crate::Options).
  #[inline]
  pub(crate) const fn default_body_limit(&self) -> Option<Duration> {
    self.default_body_limit
  }

  /// Number of live ports currently held.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.live
  }

  /// Returns `true` when no port is live.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.live == 0
  }

  /// Returns `true` while at least one port holds an open outbound [`BodyReceiver`].
  #[inline]
  pub(crate) const fn has_open_receivers(&self) -> bool {
    self.open_receivers > 0
  }

  /// Returns active collector capacities across all live ports (for reservation tests).
  #[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
  pub(crate) fn collecting_capacities(&self) -> Vec<usize> {
    self
      .slots
      .iter()
      .flatten()
      .filter_map(Port::collecting_capacity)
      .collect()
  }

  /// Returns `true` if any live port still has an unfinished request upload or response body.
  pub(crate) fn has_unfinished(&self) -> bool {
    self
      .slots
      .iter()
      .flatten()
      .any(|port| !port.recv_ended || port.writes)
  }

  /// Inserts `port` at `key.index()`.
  pub(crate) fn insert(&mut self, key: StreamKey, port: Port<S>) {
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

  /// Removes and returns the port matching `key`, shrinking backing storage when the last port goes.
  pub(crate) fn remove(&mut self, key: StreamKey) -> Option<Port<S>> {
    let idx = usize::try_from(key.index()).ok()?;
    let slot = self.slots.get_mut(idx)?;
    if slot.as_ref().is_some_and(|port| port.key == key) {
      let port = slot.take();
      if port.as_ref().is_some_and(|p| p.outgoing.has_receiver()) {
        self.open_receivers = self.open_receivers.saturating_sub(1);
      }
      self.live = self.live.saturating_sub(1);
      if self.live == 0 {
        self.maybe_shrink();
      }
      port
    } else {
      None
    }
  }

  /// Returns the stream key of the live port whose pending head reply matches `reply` by pointer
  /// identity.
  pub(crate) fn key_by_reply(&self, reply: &S::Ref<Reply<Answer<S>, S>>) -> Option<StreamKey> {
    let target: *const Reply<Answer<S>, S> = &**reply;
    self
      .slots
      .iter()
      .flatten()
      .find(|port| {
        port
          .reply
          .as_ref()
          .is_some_and(|r| std::ptr::eq(&**r, target))
      })
      .map(Port::key)
  }

  /// Removes and returns the port whose pending head reply matches `reply` by pointer identity.
  pub(crate) fn remove_by_reply(&mut self, reply: &S::Ref<Reply<Answer<S>, S>>) -> Option<Port<S>> {
    let target: *const Reply<Answer<S>, S> = &**reply;
    let mut found = None;
    for slot in &mut self.slots {
      if slot.as_ref().is_some_and(|port| {
        port
          .reply
          .as_ref()
          .is_some_and(|r| std::ptr::eq(&**r, target))
      }) {
        found = slot.take();
        break;
      }
    }
    if let Some(port) = &found {
      if port.outgoing.has_receiver() {
        self.open_receivers = self.open_receivers.saturating_sub(1);
      }
      self.live = self.live.saturating_sub(1);
      if self.live == 0 {
        self.maybe_shrink();
      }
    }
    found
  }

  fn drop_outgoing_on(port: &mut Port<S>, open_receivers: &mut usize) {
    if port.outgoing.has_receiver() {
      *open_receivers = open_receivers.saturating_sub(1);
    }
    port.outgoing = Outgoing::None;
    port.writes = false;
  }

  fn drop_port_outgoing(&mut self, key: StreamKey) {
    if let Some(port) = Self::slot_mut(&mut self.slots, key) {
      Self::drop_outgoing_on(port, &mut self.open_receivers);
    }
  }

  fn take_port_outgoing(&mut self, key: StreamKey) -> Outgoing<S> {
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      return Outgoing::None;
    };
    if port.outgoing.has_receiver() {
      self.open_receivers = self.open_receivers.saturating_sub(1);
    }
    port.writes = false;
    mem::replace(&mut port.outgoing, Outgoing::None)
  }

  fn fail_tunnel_outgoing(&mut self, key: StreamKey, wake: &mut Vec<Waker>) {
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      return;
    };
    port.fail_outbound = false;
    if let Outgoing::Tunnel { cell, .. } = mem::replace(&mut port.outgoing, Outgoing::None) {
      port.writes = false;
      if let Some(waker) = cell.fail() {
        wake.push(waker);
      }
    }
  }

  fn take_outgoing_trailers_and_drop(&mut self, key: StreamKey) -> Option<Fields> {
    let mut outgoing = self.take_port_outgoing(key);
    match &mut outgoing {
      Outgoing::Channel { receiver, .. } | Outgoing::Pumped { receiver, .. } => receiver.trailers(),
      Outgoing::None | Outgoing::Known { .. } | Outgoing::Tunnel { .. } => None,
    }
  }

  fn mark_port_news(port: &mut Port<S>, news_keys: &mut Vec<StreamKey>) {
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

  /// Feeds outbound chunks from `key`'s channel receiver or tunnel cell into `engine`.
  pub(crate) fn feed(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool {
    let is_tunnel = self
      .get_mut(key)
      .is_some_and(|port| matches!(port.outgoing, Outgoing::Tunnel { .. }));
    if is_tunnel {
      let Some(taken) = ({
        let Some(port) = self.get_mut(key) else {
          return false;
        };
        let Outgoing::Tunnel { cell, wants } = &port.outgoing else {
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
            if let Some(port) = self.get_mut(key) {
              port.outgoing.set_wants(more);
            }
          }
          Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
            self.fail_tunnel_outgoing(key, wake);
            self.mark_news(key);
            return true;
          }
        }
      }
      if taken.ended {
        did_work = true;
        if let Some(port) = self.get_mut(key) {
          port.outgoing = Outgoing::None;
          port.writes = false;
        }
        let _ = engine.finish(now, key, None);
        self.mark_news(key);
      }
      return did_work;
    }

    let mut did_work = false;
    loop {
      let poll = {
        let Some(port) = self.get_mut(key) else {
          break;
        };
        let Some((receiver, waker, wants)) = port.outgoing.receiver_mut() else {
          break;
        };
        let mut cx = Context::from_waker(waker);
        if !*wants {
          match receiver.poll_failed(&mut cx) {
            Poll::Ready(err) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Pending,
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
          if let Some(port) = self.get_mut(key) {
            port.outgoing.mark_chunk_taken();
          }
          match engine.send(now, key, chunk) {
            Ok(more) => {
              if let Some(port) = self.get_mut(key) {
                port.outgoing.set_wants(more);
              }
            }
            Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
              self.drop_port_outgoing(key);
              self.mark_news(key);
              break;
            }
          }
        }
        Poll::Ready(Some(Err(err))) => {
          did_work = true;
          self.drop_port_outgoing(key);
          engine.reset(now, key, Reason::Cancel);
          let failure = Error::new(ErrorKind::BodySource, RetryClass::Unknown).with_source(err);
          self.fail_from_body_source(key, failure);
          break;
        }
        Poll::Ready(None) => {
          did_work = true;
          let trailers = self.take_outgoing_trailers_and_drop(key);
          let _ = engine.finish(now, key, trailers);
          self.mark_news(key);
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
    engine: &mut Engine<Client, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool {
    if let Some(port) = self.get_mut(key) {
      port.outgoing.set_wants(true);
    }
    self.feed(key, now, engine, wake)
  }

  fn fail_from_body_source(&mut self, key: StreamKey, mut failure: Error) {
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      return;
    };
    if port.reply.is_some() {
      let already_complete = port.head.is_some() && matches!(port.end, Some(Ok(_)));
      if !already_complete && port.ready_err.is_none() {
        if let Some(head) = port.head.take() {
          failure = failure.with_head(head);
        }
        port.clear_arrived();
        port.recv_ended = true;
        port.needs_reset = false;
        port.ready_err = Some(SendError::new(failure, None));
      }
    } else if !port.recv_ended {
      port.end = Some(Err(failure));
      port.recv_ended = true;
      port.needs_reset = false;
    }
    Self::mark_port_news(port, &mut self.news_keys);
  }

  /// Handles one `Credit(key)` command from a body reader.
  pub(crate) fn handle_credit(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
  ) {
    let Some(port) = self.get_mut(key) else {
      return;
    };
    let arrived_empty = port.arrived_is_empty();
    if let Some(cell) = port.cell.as_ref() {
      let mut sink = EngineCredit { engine, now };
      let _ = credit::collect_on_credit(&mut sink, key, cell, &mut port.in_cell, arrived_empty);
    }
  }

  /// Handles one `Collect` command from a body reader.
  pub(crate) fn handle_collect(
    &mut self,
    collect: Collect<S>,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    let Collect {
      key,
      limit,
      have,
      reply,
    } = collect;

    let stream_window = self.stream_window;
    let Some(port) = Self::slot_mut(&mut self.slots, key) else {
      let err = Error::new(ErrorKind::Closed, RetryClass::Unknown);
      if let Some(waker) = reply.put(Err(err)) {
        wake.push(waker);
      }
      return;
    };

    // Collect previously taken bytes first while waiting for the cell's lock.
    if let Some(cell) = port.cell.as_ref() {
      let arrived_empty = port.arrived_is_empty();
      let mut sink = EngineCredit { engine, now };
      let _ = credit::collect_credit(&mut sink, key, cell, &mut port.in_cell, arrived_empty);
    }

    // Drain any unread chunks still sitting in the cell, then collect once more.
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
      Self::drop_outgoing_on(port, &mut self.open_receivers);
      engine.reset(now, key, Reason::Cancel);
      if let Some(waker) = reply.put(Err(refused_collect())) {
        wake.push(waker);
      }
      return;
    };

    let end = cell_end.or_else(|| port.end.take());
    if let Some(Err(err)) = end {
      if let Some(waker) = reply.put(Err(err)) {
        wake.push(waker);
      }
      return;
    }

    let announced_len = port.announced_len;
    let hint = announced_len
      .and_then(|n| usize::try_from(n).ok())
      .map_or(0, |n| n.min(stream_window));
    let reserve = hint.max(total_so_far).min(limit);
    let mut buf = Vec::new();
    if buf.try_reserve_exact(reserve).is_err() {
      port.recv_ended = true;
      port.end = None;
      Self::drop_outgoing_on(port, &mut self.open_receivers);
      engine.reset(now, key, Reason::Cancel);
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

  /// Handles `Reset(key, reason)` from `Tunnel::reset`.
  pub(crate) fn handle_reset(
    &mut self,
    key: StreamKey,
    reason: Reason,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    self.fail_tunnel_outgoing(key, wake);
    if let Some(mut port) = self.remove(key)
      && let Some(cell) = port.cell.take()
      && !port.cell_ended
      && let Some(waker) = cell.end(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)))
    {
      wake.push(waker);
    }
    engine.reset(now, key, reason);
    engine.release(now, key);
  }

  /// Handles `Released(key, kind)` when a body reader or tunnel completes or abandons its stream.
  pub(crate) fn handle_released(
    &mut self,
    key: StreamKey,
    kind: ReleaseKind,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
    wake: &mut Vec<Waker>,
  ) {
    enum ReleaseAction {
      None,
      Immediate,
      WhenOver,
      TunnelClosed,
      TunnelCut,
    }
    let action = {
      let Some(port) = self.get_mut(key) else {
        return;
      };
      let arrived_empty = port.arrived_is_empty();
      if let Some(cell) = port.cell.as_ref() {
        let mut sink = EngineCredit { engine, now };
        let _ = credit::collect_credit(&mut sink, key, cell, &mut port.in_cell, arrived_empty);
      }
      port.cell = None;
      port.reads = false;
      if port.is_tunnel {
        match kind {
          ReleaseKind::Closed | ReleaseKind::Whole => ReleaseAction::TunnelClosed,
          ReleaseKind::Cut => ReleaseAction::TunnelCut,
        }
      } else {
        match kind {
          ReleaseKind::Whole | ReleaseKind::Closed if port.can_retire() => ReleaseAction::WhenOver,
          ReleaseKind::Whole | ReleaseKind::Closed => ReleaseAction::None,
          ReleaseKind::Cut => {
            port.collecting = None;
            ReleaseAction::Immediate
          }
        }
      }
    };

    match action {
      ReleaseAction::None => {}
      ReleaseAction::Immediate => {
        let _ = self.remove(key);
        engine.release(now, key);
      }
      ReleaseAction::WhenOver => {
        let _ = self.retire_or_defer(key, now, engine);
      }
      ReleaseAction::TunnelClosed => {
        if let Some(mut port) = self.remove(key)
          && let Outgoing::Tunnel { cell, .. } = mem::replace(&mut port.outgoing, Outgoing::None)
        {
          let taken = cell.drain_for_close();
          if let Some(waker) = taken.waker {
            wake.push(waker);
          }
          if !taken.data.is_empty() {
            let _ = engine.send(now, key, Bytes::from(taken.data));
          }
          let _ = engine.finish(now, key, None);
        }
        engine.release(now, key);
      }
      ReleaseAction::TunnelCut => {
        self.fail_tunnel_outgoing(key, wake);
        let _ = self.remove(key);
        engine.reset(now, key, Reason::Cancel);
        engine.release(now, key);
      }
    }
  }

  fn engine_slot_over(engine: &Engine<Client, Bytes>, key: StreamKey) -> bool {
    match engine.streams.get(key) {
      Some(slot) => slot.is_over(),
      None => true,
    }
  }

  fn retire_or_defer(
    &mut self,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
  ) -> bool {
    if Self::engine_slot_over(engine, key) {
      let _ = self.remove(key);
      engine.release(now, key);
      true
    } else {
      if let Some(port) = Self::slot_mut(&mut self.slots, key)
        && !port.in_flushing_retire
      {
        port.in_flushing_retire = true;
        self.flushing_retires.push(key);
      }
      false
    }
  }

  /// Retires any completed ports whose outbound upload was still flushing in the engine.
  pub(crate) fn retire_flushed(
    &mut self,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
  ) -> bool {
    if self.flushing_retires.is_empty() {
      return false;
    }
    let mut keys = mem::take(&mut self.flushing_retires);
    let mut keep = Vec::new();
    let mut retired = false;
    for key in keys.drain(..) {
      if self.get_mut(key).is_none() {
        continue;
      }
      if Self::engine_slot_over(engine, key) {
        let _ = self.remove(key);
        engine.release(now, key);
        retired = true;
      } else {
        keep.push(key);
      }
    }
    if self.live > 0 {
      keys.extend(keep);
      self.flushing_retires = keys;
    }
    retired
  }

  /// Handles one inbound item emitted by the engine for a client stream.
  pub(crate) fn on_item(&mut self, item: Inbound<'_>, _info: &Arc<ConnectInfo>) {
    match item {
      Inbound::Request(_) | Inbound::BodyTooLong(_) => {}
      Inbound::Interim(mut resp) => {
        let status = resp.head().map(|head| head.status().code());
        fulmar_trace::trace!(
          slot = resp.key().index(),
          status = ?status,
          "received interim response"
        );
      }
      Inbound::Response(mut resp) => {
        let key = resp.key();
        let is_end = resp.is_end();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.head.is_some()
          || port.reply.is_none()
          || port.ready_err.is_some()
          || port.needs_reset
        {
          return;
        }
        let Some(head) = resp.take_head() else {
          let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
          port.recv_ended = true;
          port.ready_err = Some(SendError::new(err, None));
          Self::mark_port_news(port, &mut self.news_keys);
          return;
        };

        // Once a final response head arrives, the engine has dropped the request head too.
        if matches!(port.outgoing, Outgoing::Known { .. }) {
          port.outgoing = Outgoing::None;
        }
        port.orig_head = None;
        port.announced_len = if port.is_head || port.open_mode != OpenMode::Request {
          None
        } else {
          parse_content_length(head.fields().get("content-length"))
        };
        port.head = Some(head);
        if is_end {
          port.end = Some(Ok(None));
          port.recv_ended = true;
        }
        Self::mark_port_news(port, &mut self.news_keys);
      }
      Inbound::Data(data) => {
        let key = data.key();
        let is_end = data.is_end();
        let payload = data.payload();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.recv_ended || port.ready_err.is_some() || port.needs_reset {
          return;
        }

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
              port.needs_reset = true;
              self.reset_keys.push(key);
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
          Self::mark_port_news(port, &mut self.news_keys);
        }
        if is_end {
          port.end = Some(Ok(None));
          port.recv_ended = true;
          Self::mark_port_news(port, &mut self.news_keys);
        }
      }
      Inbound::Trailers(mut trailers) => {
        let key = trailers.key();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.recv_ended || port.ready_err.is_some() || port.needs_reset {
          return;
        }
        let fields = trailers.take_fields();
        port.end = Some(Ok(fields));
        port.recv_ended = true;
        Self::mark_port_news(port, &mut self.news_keys);
      }
      Inbound::BodyLate(key) => {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.recv_ended || port.ready_err.is_some() || port.needs_reset {
          return;
        }
        if !port.in_late {
          port.in_late = true;
          self.late_keys.push(key);
        }
      }
      Inbound::Stopped(key) => {
        fulmar_trace::trace!(slot = key.index(), "peer stopped request upload");
        if let Some(port) = Self::slot_mut(&mut self.slots, key)
          && matches!(port.outgoing, Outgoing::Tunnel { .. })
        {
          port.fail_outbound = true;
          Self::mark_port_news(port, &mut self.news_keys);
          return;
        }
        self.drop_port_outgoing(key);
        self.mark_news(key);
      }
      Inbound::Failed(mut failure) => {
        let key = failure.key();
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          return;
        };
        if port.reply.is_some() {
          // A complete response (or an earlier failure already recorded) takes precedence.
          let already_complete = port.head.is_some() && matches!(port.end, Some(Ok(_)));
          if already_complete || port.ready_err.is_some() {
            port.needs_reset = false;
            self.drop_port_outgoing(key);
            return;
          }
          let outgoing = self.take_port_outgoing(key);
          let can_retry_channel = matches!(
            failure.fault().retry_class(),
            RetryClass::Unprocessed | RetryClass::IdleClosed
          );
          let returned = failure.take_head().and_then(|head| {
            let port_ref = Self::slot_mut(&mut self.slots, key)?;
            match port_ref.open_mode {
              OpenMode::PlainConnect => None,
              OpenMode::ExtendedTunnel => {
                let ret_head = port_ref.orig_head.take().unwrap_or(head);
                let options = mem::take(&mut port_ref.options);
                Some(Box::new(Request::from_parts(
                  ret_head,
                  Body::empty(),
                  options,
                )))
              }
              OpenMode::Request => {
                let body = match outgoing {
                  Outgoing::Known { data, trailers } => known_body(data, trailers),
                  Outgoing::Channel {
                    receiver,
                    chunk_taken: false,
                    ..
                  } if can_retry_channel => Body::from(BodyParts::Channel(receiver)),
                  Outgoing::Channel { .. }
                  | Outgoing::Pumped { .. }
                  | Outgoing::Tunnel { .. }
                  | Outgoing::None => return None,
                };
                let options = mem::take(&mut port_ref.options);
                Some(Box::new(Request::from_parts(head, body, options)))
              }
            }
          });
          let mut error = Error::from(failure);
          if let Some(port) = Self::slot_mut(&mut self.slots, key) {
            if let Some(head) = port.head.take() {
              error = error.with_head(head);
            }
            port.clear_arrived();
            port.orig_head = None;
            port.received_in_call = 0;
            port.needs_reset = false;
            port.recv_ended = true;
            port.ready_err = Some(SendError::new(error, returned));
          }
          self.mark_news(key);
        } else {
          let is_tunnel_out = Self::slot_mut(&mut self.slots, key)
            .is_some_and(|p| matches!(p.outgoing, Outgoing::Tunnel { .. }));
          if is_tunnel_out {
            if let Some(port) = Self::slot_mut(&mut self.slots, key) {
              port.fail_outbound = true;
            }
          } else {
            self.drop_port_outgoing(key);
          }
          if let Some(port) = Self::slot_mut(&mut self.slots, key) {
            if !port.recv_ended {
              port.end = Some(Err(Error::from(failure)));
              port.recv_ended = true;
              port.needs_reset = false;
            }
            Self::mark_port_news(port, &mut self.news_keys);
          }
        }
      }
    }
  }

  /// Applies credit (`consumed`), `BodyLate` checks, and local `CANCEL` resets noted during the
  /// last engine call.
  pub(crate) fn apply_notes(&mut self, now: Instant, engine: &mut Engine<Client, Bytes>) {
    let mut consumed = mem::take(&mut self.consumed_keys);
    for key in consumed.drain(..) {
      let amount = match self.get_mut(key) {
        Some(port) => {
          port.in_consumed = false;
          if port.needs_reset {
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
      let action = match self.get_mut(key) {
        Some(port) => {
          port.in_late = false;
          if port.recv_ended || port.ready_err.is_some() || port.needs_reset {
            LateAction::Skip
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
          self.drop_port_outgoing(key);
          if let Some(port) = self.get_mut(key) {
            port.end = Some(Err(Error::new(
              ErrorKind::Timeout(Phase::Body),
              RetryClass::Unknown,
            )));
            port.recv_ended = true;
          }
          self.mark_news(key);
          engine.reset(now, key, Reason::Cancel);
        }
      }
    }
    self.late_keys = lates;

    let mut resets = mem::take(&mut self.reset_keys);
    for key in resets.drain(..) {
      let should_reset = match self.get_mut(key) {
        Some(port) => mem::take(&mut port.needs_reset),
        None => false,
      };
      if should_reset {
        self.drop_port_outgoing(key);
        if engine.stage() == Stage::Closed {
          break;
        }
        engine.reset(now, key, Reason::Cancel);
      }
    }
    self.reset_keys = resets;
  }

  /// Delivers ready responses, pushes arrived chunks into cells, finishes
  /// collectors, retires completed ports, and updates the low-window flag behind the pushes.
  pub(crate) fn hand_over(
    &mut self,
    now: Instant,
    engine: &mut Engine<Client, Bytes>,
    hub: &S::Ref<Hub<Client, S>>,
    was_low: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool {
    let mut did_work = false;
    let tell_at = self.tell_at;
    let mut keys = mem::take(&mut self.news_keys);
    let mut retry_keys = Vec::new();

    for key in keys.drain(..) {
      enum StepAction {
        None,
        RetireImmediate,
        RetireWhenOver,
        Retry,
      }

      let action = {
        let Some(port) = Self::slot_mut(&mut self.slots, key) else {
          continue;
        };
        port.in_news = false;

        if port.fail_outbound {
          port.fail_outbound = false;
          if let Outgoing::Tunnel { cell, .. } = mem::replace(&mut port.outgoing, Outgoing::None) {
            port.writes = false;
            if let Some(waker) = cell.fail() {
              wake.push(waker);
            }
            did_work = true;
          }
        }

        if let Some(err) = port.ready_err.take() {
          if let Some(reply) = port.reply.take()
            && let Some(waker) = reply.put(Err(err))
          {
            wake.push(waker);
          }
          did_work = true;
          StepAction::RetireImmediate
        } else if port.head.is_some() && port.open_mode != OpenMode::Request {
          let is_success = port.head.as_ref().is_some_and(|h| h.status().is_success());
          if is_success {
            if let Some(head) = port.head.take() {
              engine.set_limit_for(now, key, Wait::ResponseHead, None);
              engine.set_limit_for(now, key, Wait::Body, None);
              engine.set_limit_for(now, key, Wait::Write, None);
              port.body_limit = None;
              port.open_mode = OpenMode::Request;

              let inbound = InboundCell::<S>::new(usize::MAX, hub.clock);
              let outbound = OutboundCell::<S>::new();
              port.flush_small();
              let added = port.arrived_bytes;
              if !port.arrived.is_empty() {
                let _ = inbound.push(&mut port.arrived, 0);
                port.arrived_bytes = 0;
                port.in_cell = added;
              }
              if port.arrived.is_empty()
                && let Some(end) = port.end.take()
              {
                port.cell_ended = true;
                let _ = inbound.end(end);
              }

              let tunnel = TunnelInner::new_client(
                hub.clone(),
                key,
                inbound.clone(),
                outbound.clone(),
                tell_at,
              );
              port.cell = Some(inbound);
              port.reads = true;
              port.outgoing = Outgoing::Tunnel {
                cell: outbound,
                wants: true,
              };
              port.writes = true;
              port.is_tunnel = true;
              if let Some(reply) = port.reply.take()
                && let Some(waker) = reply.put(Ok(ResponseAnswer::Tunnel { head, tunnel }))
              {
                wake.push(waker);
              }
              did_work = true;
            }
            StepAction::None
          } else {
            let mode = port.open_mode;
            port.open_mode = OpenMode::Request;
            let _ = engine.finish(now, key, None);
            if mode == OpenMode::PlainConnect {
              if let Some(head) = port.head.take() {
                port.clear_arrived();
                let err = Error::new(ErrorKind::ProxyRefused, RetryClass::Unknown).with_head(head);
                if let Some(reply) = port.reply.take()
                  && let Some(waker) = reply.put(Err(SendError::new(err, None)))
                {
                  wake.push(waker);
                }
                did_work = true;
              }
              if port.recv_ended {
                StepAction::RetireWhenOver
              } else {
                StepAction::RetireImmediate
              }
            } else {
              // Extended CONNECT refusal: deliver the full response with its body (`Switch::Refused`).
              if let Some(head) = port.head.as_ref() {
                port.announced_len = parse_content_length(head.fields().get("content-length"));
              }
              let is_inline =
                matches!(port.end, Some(Ok(_))) && port.arrived_bytes <= INLINE_BODY_LIMIT;
              if is_inline {
                if let Some(head) = port.head.take() {
                  let trailers = match port.end.take() {
                    Some(Ok(tr)) => tr,
                    _ => None,
                  };
                  let total = port.arrived_bytes;
                  let data = port.take_arrived_single();
                  let body = known_body(data, trailers);
                  let response = Response::from_parts(head, body, Some(Arc::clone(&hub.info)));
                  if let Some(reply) = port.reply.take()
                    && let Some(waker) = reply.put(Ok(ResponseAnswer::Inline { response, key }))
                  {
                    wake.push(waker);
                  }
                  if total > 0 {
                    engine.consumed(now, key, total, true);
                  }
                  did_work = true;
                }
                if port.can_retire() {
                  StepAction::RetireWhenOver
                } else {
                  StepAction::None
                }
              } else if let Some(head) = port.head.take() {
                let cell = InboundCell::<S>::new(usize::MAX, hub.clock);
                port.flush_small();
                let added = port.arrived_bytes;
                if !port.arrived.is_empty() {
                  let _ = cell.push(&mut port.arrived, 0);
                  port.arrived_bytes = 0;
                  port.in_cell = added;
                }
                if port.arrived.is_empty()
                  && let Some(end) = port.end.take()
                {
                  port.cell_ended = true;
                  let _ = cell.end(end);
                }
                let length = port
                  .announced_len
                  .map_or(BodyLength::Unknown, BodyLength::Exact);
                let received = Box::new(Received::new(
                  hub.clone(),
                  key,
                  cell.clone(),
                  tell_at,
                  length,
                ));
                port.cell = Some(cell);
                port.reads = true;
                if let Some(reply) = port.reply.take()
                  && let Some(waker) = reply.put(Ok(ResponseAnswer::Streamed {
                    head,
                    info: Arc::clone(&hub.info),
                    received,
                  }))
                {
                  wake.push(waker);
                }
                did_work = true;
                StepAction::None
              } else {
                StepAction::None
              }
            }
          }
        } else if port.head.is_some() {
          let is_inline =
            matches!(port.end, Some(Ok(_))) && port.arrived_bytes <= INLINE_BODY_LIMIT;
          if is_inline {
            if let Some(head) = port.head.take() {
              let trailers = match port.end.take() {
                Some(Ok(tr)) => tr,
                _ => None,
              };
              let total = port.arrived_bytes;
              let data = port.take_arrived_single();
              let body = known_body(data, trailers);
              let response = Response::from_parts(head, body, Some(Arc::clone(&hub.info)));
              if let Some(reply) = port.reply.take()
                && let Some(waker) = reply.put(Ok(ResponseAnswer::Inline { response, key }))
              {
                wake.push(waker);
              }
              if total > 0 {
                engine.consumed(now, key, total, true);
              }
              did_work = true;
            }
            if port.can_retire() {
              StepAction::RetireWhenOver
            } else {
              StepAction::None
            }
          } else if let Some(head) = port.head.take() {
            let cell = InboundCell::<S>::new(usize::MAX, hub.clock);
            port.flush_small();
            let added = port.arrived_bytes;
            if !port.arrived.is_empty() {
              let _ = cell.push(&mut port.arrived, 0);
              port.arrived_bytes = 0;
              port.in_cell = added;
            }
            if port.arrived.is_empty()
              && let Some(end) = port.end.take()
            {
              port.cell_ended = true;
              let _ = cell.end(end);
            }
            let length = port
              .announced_len
              .map_or(BodyLength::Unknown, BodyLength::Exact);
            let received = Box::new(Received::new(
              hub.clone(),
              key,
              cell.clone(),
              tell_at,
              length,
            ));
            port.cell = Some(cell);
            port.reads = true;
            if let Some(reply) = port.reply.take()
              && let Some(waker) = reply.put(Ok(ResponseAnswer::Streamed {
                head,
                info: Arc::clone(&hub.info),
                received,
              }))
            {
              wake.push(waker);
            }
            did_work = true;
            StepAction::None
          } else {
            StepAction::None
          }
        } else if port.collecting.is_some() {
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
            StepAction::RetireWhenOver
          } else {
            StepAction::None
          }
        } else if port.cell.is_some() {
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
                  // A reader holds the cell's lock: keep the news and count this round as work.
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
              StepAction::RetireWhenOver
            } else {
              StepAction::None
            }
          }
        } else if port.can_retire() {
          StepAction::RetireWhenOver
        } else {
          StepAction::None
        }
      };

      match action {
        StepAction::None => {}
        StepAction::Retry => {
          retry_keys.push(key);
        }
        StepAction::RetireImmediate => {
          let _ = self.remove(key);
          engine.release(now, key);
          did_work = true;
        }
        StepAction::RetireWhenOver => {
          if self.retire_or_defer(key, now, engine) {
            did_work = true;
          }
        }
      }
    }

    keys.extend(retry_keys);
    if self.live == 0 && keys.capacity() > RETAIN_PORTS {
      keys.shrink_to_fit();
    }
    self.news_keys = keys;

    if self.retire_flushed(now, engine) {
      did_work = true;
    }

    // Update the low-window flag and sweep open cells behind all pushes.
    if engine.stage() != Stage::Closed {
      let mut sink = EngineCredit { engine, now };
      let swept = credit::update_low_window::<S, _>(&mut sink, &hub.low, was_low, |sink| {
        let mut total = 0usize;
        for slot in &mut self.slots {
          let Some(port) = slot.as_mut() else {
            continue;
          };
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

  /// Carries out one pending `Collect` command during owner shutdown (`finish`).
  pub(crate) fn finish_collect(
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

    let Some(port) = self.get_mut(key) else {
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

  /// Answers every remaining port, cell, and collector during owner shutdown (`finish`) and
  /// frees all table memory.
  pub(crate) fn finish_all(
    &mut self,
    hub: &S::Ref<Hub<Client, S>>,
    conn_error: Option<&Error>,
    panicking: bool,
    wake: &mut Vec<Waker>,
  ) {
    let fallback_err = || {
      if panicking {
        Error::new(ErrorKind::Internal, RetryClass::Unknown)
      } else {
        conn_error
          .cloned()
          .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown))
      }
    };

    for slot in &mut self.slots {
      let Some(mut port) = slot.take() else {
        continue;
      };
      // Drop any open outbound channel receiver or fail any live tunnel outbound cell.
      if let Outgoing::Tunnel { cell, .. } = mem::replace(&mut port.outgoing, Outgoing::None)
        && let Some(waker) = cell.fail()
      {
        wake.push(waker);
      }
      port.writes = false;

      if let Some(reply) = port.reply.take() {
        let answer = if panicking {
          Err(SendError::new(
            Error::new(ErrorKind::Internal, RetryClass::Unknown),
            None,
          ))
        } else if port.open_mode != OpenMode::Request {
          if let Some(head) = port.head.take() {
            if head.status().is_success() {
              // The connection has already ended, so no live tunnel can be returned.
              Err(SendError::new(fallback_err(), None))
            } else if port.open_mode == OpenMode::PlainConnect {
              Err(SendError::new(
                Error::new(ErrorKind::ProxyRefused, RetryClass::Unknown).with_head(head),
                None,
              ))
            } else if let Some(Ok(trailers)) = port.end.take() {
              if port.arrived_bytes <= INLINE_BODY_LIMIT {
                let data = port.take_arrived_single();
                let body = known_body(data, trailers);
                let response = Response::from_parts(head, body, Some(Arc::clone(&hub.info)));
                Ok(ResponseAnswer::Inline {
                  response,
                  key: port.key,
                })
              } else {
                let cell = InboundCell::<S>::new(usize::MAX, hub.clock);
                port.flush_small();
                if !port.arrived.is_empty() {
                  let _ = cell.push(&mut port.arrived, 0);
                }
                let _ = cell.end(Ok(trailers));
                let length = port
                  .announced_len
                  .map_or(BodyLength::Unknown, BodyLength::Exact);
                let received = Box::new(Received::new(
                  hub.clone(),
                  port.key,
                  cell,
                  self.tell_at,
                  length,
                ));
                Ok(ResponseAnswer::Streamed {
                  head,
                  info: Arc::clone(&hub.info),
                  received,
                })
              }
            } else {
              Err(SendError::new(fallback_err(), None))
            }
          } else if let Some(err) = port.ready_err.take() {
            Err(err)
          } else {
            Err(SendError::new(fallback_err(), None))
          }
        } else if let Some(head) = port.head.take()
          && let Some(Ok(trailers)) = port.end.take()
        {
          if port.arrived_bytes <= INLINE_BODY_LIMIT {
            let data = port.take_arrived_single();
            let body = known_body(data, trailers);
            let response = Response::from_parts(head, body, Some(Arc::clone(&hub.info)));
            Ok(ResponseAnswer::Inline {
              response,
              key: port.key,
            })
          } else {
            let cell = InboundCell::<S>::new(usize::MAX, hub.clock);
            port.flush_small();
            if !port.arrived.is_empty() {
              let _ = cell.push(&mut port.arrived, 0);
            }
            let _ = cell.end(Ok(trailers));
            let length = port
              .announced_len
              .map_or(BodyLength::Unknown, BodyLength::Exact);
            let received = Box::new(Received::new(
              hub.clone(),
              port.key,
              cell,
              self.tell_at,
              length,
            ));
            Ok(ResponseAnswer::Streamed {
              head,
              info: Arc::clone(&hub.info),
              received,
            })
          }
        } else if let Some(err) = port.ready_err.take() {
          Err(err)
        } else {
          Err(SendError::new(fallback_err(), None))
        };
        if let Some(waker) = reply.put(answer) {
          wake.push(waker);
        }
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
        if !panicking {
          port.flush_small();
          // Nobody comes back later: retry any refused push until the reader releases the lock.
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
        } else {
          port.end.take().unwrap_or_else(|| Err(fallback_err()))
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
    self.shrink();
  }

  fn slot_mut(slots: &mut [Option<Port<S>>], key: StreamKey) -> Option<&mut Port<S>> {
    let idx = usize::try_from(key.index()).ok()?;
    slots.get_mut(idx)?.as_mut().filter(|port| port.key == key)
  }

  fn get_mut(&mut self, key: StreamKey) -> Option<&mut Port<S>> {
    Self::slot_mut(&mut self.slots, key)
  }

  fn maybe_shrink(&mut self) {
    self.slots.clear();
    if self.slots.capacity() > RETAIN_PORTS {
      self.slots.shrink_to_fit();
    }
    self.news_keys.clear();
    if self.news_keys.capacity() > RETAIN_PORTS {
      self.news_keys.shrink_to_fit();
    }
    self.consumed_keys.clear();
    if self.consumed_keys.capacity() > RETAIN_PORTS {
      self.consumed_keys.shrink_to_fit();
    }
    self.late_keys.clear();
    if self.late_keys.capacity() > RETAIN_PORTS {
      self.late_keys.shrink_to_fit();
    }
    self.reset_keys.clear();
    if self.reset_keys.capacity() > RETAIN_PORTS {
      self.reset_keys.shrink_to_fit();
    }
    self.flushing_retires.clear();
    if self.flushing_retires.capacity() > RETAIN_PORTS {
      self.flushing_retires.shrink_to_fit();
    }
  }

  fn shrink(&mut self) {
    self.slots.clear();
    self.slots.shrink_to_fit();
    self.news_keys.clear();
    self.news_keys.shrink_to_fit();
    self.consumed_keys.clear();
    self.consumed_keys.shrink_to_fit();
    self.late_keys.clear();
    self.late_keys.shrink_to_fit();
    self.reset_keys.clear();
    self.reset_keys.shrink_to_fit();
    self.flushing_retires.clear();
    self.flushing_retires.shrink_to_fit();
  }
}
