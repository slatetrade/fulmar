//! Per-stream owner port table, inbound cell filling, collecting, settling, and shutdown drain.

#[cfg(fulmar_loom)]
use crate::driver::body::{LoomFault, loom_fault};
use crate::{
  driver::{
    body::{
      BodyReader, COLLECT_READ_CHUNK, Collect, CollectAnswer, Received, known_body,
      refused_collect, yield_now,
    },
    datagrams::TunnelDatagrams,
    tunnel::{OutboundCell, TunnelInner},
  },
  engine::{BodyRead, Client, ConnId, StreamKey},
};
use core::{
  mem,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodyReceiver, Bytes, Error, ErrorKind, Fields, Request, RequestHead,
  RequestOptions, ResponseHead, RetryClass, SendError,
  mux::{InboundCell, Inbox, Reply, Sharing, Threads},
};
use std::{
  collections::{BTreeMap, VecDeque},
  sync::Arc,
  time::Instant,
};

/// Minimum retained capacity for internal owner tables when shrinking after bursts.
const MIN_TABLE_CAP: usize = 8;

/// Request body carried inside an [`Open`] command.
pub(crate) enum OpenBody {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Channel(BodyReceiver),
  /// Channel backed by a caller-polled pump; cannot be reconstructed into a [`Request`] once the
  /// `Open` push has been accepted.
  Pumped(BodyReceiver),
  /// Extended or plain `CONNECT` tunnel; cells are created once the server answers `2xx`.
  Tunnel {
    extended: bool,
    takes_datagrams: bool,
    orig_head: Option<Box<RequestHead>>,
  },
}

/// Request queued from a client handle to the owner through `Hub::inbox`.
pub(crate) struct Open<S: Sharing> {
  pub(crate) head: RequestHead,
  pub(crate) length: BodyLength,
  pub(crate) body: OpenBody,
  pub(crate) options: RequestOptions,
  pub(crate) total: Option<Instant>,
  pub(crate) reply: S::Ref<Reply<OwnerAnswer<S>, S>>,
}

impl<S: Sharing> Open<S> {
  /// Reconstructs the original [`Request`] if its body can be returned (`Known` or `Channel`).
  pub(crate) fn into_request(self) -> Option<Request> {
    let body = match self.body {
      OpenBody::Known { data, trailers } => known_body(data, trailers),
      OpenBody::Channel(rx) => Body::from_source(BodyParts::Channel(rx).into_source()),
      OpenBody::Pumped(_) => return None,
      OpenBody::Tunnel {
        extended,
        orig_head,
        ..
      } => {
        return if extended {
          let head = orig_head.map_or(self.head, |h| *h);
          Some(Request::from_parts(head, Body::empty(), self.options))
        } else {
          None
        };
      }
    };
    Some(Request::from_parts(self.head, body, self.options))
  }
}

/// Answer delivered from the owner to a waiting `SendRequest`, `OpenTunnel`, or `ConnectTo` future
/// via its [`Reply`].
pub(crate) enum OwnerAnswer<S: Sharing> {
  /// Complete response body of at most 16 KiB returned inline without an [`InboundCell`].
  Full(ResponseHead, Bytes, Option<Box<Fields>>),
  /// Streamed response backed by an [`InboundCell`] and [`Received`] body source.
  Streamed(ResponseHead, Box<Received<Client, S>>),
  /// Accepted `CONNECT` tunnel backed by inbound and outbound cells.
  Tunnel(ResponseHead, Box<TunnelInner<S>>),
  /// Request failed before a final response head arrived.
  Err(SendError),
}

/// Retained body metadata on a live [`Port`] so an unprocessed request can be reconstructed.
pub(crate) enum PortBody {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Channel,
  Pumped,
  Tunnel {
    extended: bool,
    takes_datagrams: bool,
    orig_head: Option<Box<RequestHead>>,
  },
}

/// Active owner-side body collection state started by `Command::Collect`.
pub(crate) struct Collecting<S: Sharing> {
  pub(crate) buf: Vec<u8>,
  pub(crate) limit: usize,
  pub(crate) reply: S::Ref<Reply<CollectAnswer, S>>,
  pub(crate) since: Instant,
}

/// Outcome of one [`fill_port`] step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FillOutcome {
  /// Nothing further to do until another event or `Room` arrives.
  Done,
  /// Cell lock was contended by a reader; keep port marked with `news` and count round as work.
  Retry,
  /// Collected body exceeded caller's limit; caller already received `Refused(Collect)`, cut port.
  Cut,
}

/// Generational table keyed by [`ConnId`] index + generation, moving superseded entries to
/// `leaving` while application handles still reference them.
pub(crate) struct Table<T> {
  now: Vec<Option<(u64, T)>>,
  leaving: BTreeMap<ConnId, T>,
  len: usize,
}

impl<T> Table<T> {
  pub(crate) const fn new() -> Self {
    Self {
      now: Vec::new(),
      leaving: BTreeMap::new(),
      len: 0,
    }
  }

  pub(crate) fn insert(&mut self, id: ConnId, value: T) {
    if id.index >= self.now.len() {
      self.now.resize_with(id.index.saturating_add(1), || None);
    }
    if let Some(slot) = self.now.get_mut(id.index) {
      match slot.take() {
        None => self.len = self.len.saturating_add(1),
        Some((g, _)) if g == id.generation => {}
        Some((old_gen, old_val)) => {
          let old_id = ConnId {
            index: id.index,
            generation: old_gen,
          };
          if self.leaving.insert(old_id, old_val).is_none() {
            self.len = self.len.saturating_add(1);
          }
        }
      }
      *slot = Some((id.generation, value));
    }
  }

  pub(crate) fn get(&self, id: ConnId) -> Option<&T> {
    if let Some(Some((g, val))) = self.now.get(id.index)
      && *g == id.generation
    {
      return Some(val);
    }
    self.leaving.get(&id)
  }

  pub(crate) fn get_mut(&mut self, id: ConnId) -> Option<&mut T> {
    if let Some(Some((g, val))) = self.now.get_mut(id.index)
      && *g == id.generation
    {
      return Some(val);
    }
    self.leaving.get_mut(&id)
  }

  pub(crate) fn remove(&mut self, id: ConnId) -> Option<T> {
    let val = if let Some(slot) = self.now.get_mut(id.index)
      && slot.as_ref().is_some_and(|(g, _)| *g == id.generation)
    {
      slot.take().map(|(_, v)| v)
    } else {
      self.leaving.remove(&id)
    };
    if val.is_some() {
      self.len = self.len.saturating_sub(1);
      if self.len == 0 && self.now.capacity() > MIN_TABLE_CAP {
        self.now.clear();
        self.now.shrink_to(MIN_TABLE_CAP);
      }
    }
    val
  }

  pub(crate) fn drain_all(&mut self) -> Vec<(ConnId, T)> {
    self.len = 0;
    let mut out = Vec::new();
    for (index, slot) in self.now.iter_mut().enumerate() {
      if let Some((generation, val)) = slot.take() {
        out.push((ConnId { index, generation }, val));
      }
    }
    out.extend(mem::take(&mut self.leaving));
    if self.now.capacity() > MIN_TABLE_CAP {
      self.now.clear();
      self.now.shrink_to(MIN_TABLE_CAP);
    }
    out
  }
}

/// Client-only fields stored in [`Port::role`] on [`Client`] and omitted (`()`) on [`Server`](crate::engine::Server).
pub(crate) struct ClientPort<S: Sharing> {
  pub(crate) reply: Option<S::Ref<Reply<OwnerAnswer<S>, S>>>,
  pub(crate) body: PortBody,
  pub(crate) options: RequestOptions,
  pub(crate) chunk_taken: bool,
}

/// Server-only fields stored in [`Port::role`] on [`Server`](crate::engine::Server) and omitted (`()`) on [`Client`].
pub(crate) struct ServerPort<S: Sharing> {
  pub(crate) ours: bool,
  pub(crate) omit: bool,
  pub(crate) send_ended: bool,
  pub(crate) begun: bool,
  pub(crate) connect: bool,
  pub(crate) max_body: Option<u64>,
  pub(crate) expects: bool,
  pub(crate) broken: Option<fulmar_proto::StatusCode>,
  pub(crate) failed: bool,
  pub(crate) watch: Option<S::Ref<Reply<(), S>>>,
}

impl<S: Sharing> ServerPort<S> {
  pub(crate) const fn new(max_body: Option<u64>, expects: bool, connect: bool) -> Self {
    Self {
      ours: true,
      omit: false,
      send_ended: false,
      begun: false,
      connect,
      max_body,
      expects,
      broken: None,
      failed: false,
      watch: None,
    }
  }
}

/// Owner-side state for one active HTTP/3 exchange (generic over role-specific `P`).
// A tunnel is an exchange whose body never ends. It goes through the same ports, `fill_port`,
// `settle` and commands, holds one of the `max_request_streams` places, keeps the connection from
// being idle, and is cut when `drain`, or the time of a stop, is over.
pub(crate) struct Port<S: Sharing, P = ClientPort<S>> {
  pub(crate) role: P,
  pub(crate) receiver: Option<BodyReceiver>,
  pub(crate) out: Option<S::Ref<OutboundCell<S>>>,
  pub(crate) datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
  pub(crate) waker: Option<Waker>,
  pub(crate) wants: bool,
  pub(crate) tunnel: bool,
  pub(crate) cell: Option<S::Ref<InboundCell<S>>>,
  pub(crate) arrived: VecDeque<Bytes>,
  pub(crate) end: Option<Result<Option<Fields>, Error>>,
  pub(crate) cell_ended: bool,
  pub(crate) is_stopped: bool,
  pub(crate) news: bool,
  pub(crate) reads: bool,
  pub(crate) collecting: Option<Collecting<S>>,
  pub(crate) content_length: Option<u64>,
  pub(crate) body_limit: Option<Duration>,
}

impl<S: Sharing> Port<S, ClientPort<S>> {
  pub(crate) fn new(
    reply: S::Ref<Reply<OwnerAnswer<S>, S>>,
    body: PortBody,
    receiver: Option<BodyReceiver>,
    options: RequestOptions,
    body_limit: Option<Duration>,
  ) -> Self {
    Self {
      role: ClientPort {
        reply: Some(reply),
        body,
        options,
        chunk_taken: false,
      },
      receiver,
      out: None,
      datagrams: None,
      waker: None,
      wants: true,
      tunnel: false,
      cell: None,
      arrived: VecDeque::new(),
      end: None,
      cell_ended: false,
      is_stopped: false,
      news: false,
      reads: false,
      collecting: None,
      content_length: None,
      body_limit,
    }
  }

  /// Reconstructs the request when `head` was returned by the engine and no body chunk was used.
  pub(crate) fn into_request(self, head: RequestHead) -> Option<Request> {
    if self.role.chunk_taken {
      return None;
    }
    let body = match self.role.body {
      PortBody::Known { data, trailers } => known_body(data, trailers),
      PortBody::Channel => {
        let rx = self.receiver?;
        Body::from_source(BodyParts::Channel(rx).into_source())
      }
      PortBody::Pumped => return None,
      PortBody::Tunnel {
        extended,
        orig_head,
        ..
      } => {
        return if extended {
          let ret_head = orig_head.map_or(head, |h| *h);
          Some(Request::from_parts(
            ret_head,
            Body::empty(),
            self.role.options,
          ))
        } else {
          None
        };
      }
    };
    Some(Request::from_parts(head, body, self.role.options))
  }
}

impl<S: Sharing> Port<S, ServerPort<S>> {
  pub(crate) fn new_server(
    max_body: Option<u64>,
    expects: bool,
    connect: bool,
    content_length: Option<u64>,
    body_limit: Option<Duration>,
  ) -> Self {
    Self {
      role: ServerPort::new(max_body, expects, connect),
      receiver: None,
      out: None,
      datagrams: None,
      waker: None,
      wants: true,
      tunnel: false,
      cell: None,
      arrived: VecDeque::new(),
      end: None,
      cell_ended: false,
      is_stopped: false,
      news: false,
      reads: false,
      collecting: None,
      content_length,
      body_limit,
    }
  }
}

/// Per-connection slot vector of live ports indexed by `StreamKey::index` and `generation`.
struct ConnPorts<S: Sharing, P> {
  slots: Vec<Option<(u32, Port<S, P>)>>,
  live: usize,
}

impl<S: Sharing, P> ConnPorts<S, P> {
  const fn new() -> Self {
    Self {
      slots: Vec::new(),
      live: 0,
    }
  }
}

/// Owner-side table of active ports, `news` worklist, and outbound channel `pulls` inbox.
pub(crate) struct Ports<S: Sharing, P = ClientPort<S>> {
  map: Table<ConnPorts<S, P>>,
  live: usize,
  news: Vec<StreamKey>,
  pulls: Option<Arc<Inbox<StreamKey, Threads>>>,
  pulls_buf: Vec<StreamKey>,
  open_receivers: usize,
}

impl<S: Sharing, P> Ports<S, P> {
  pub(crate) fn new() -> Self {
    Self {
      map: Table::new(),
      live: 0,
      news: Vec::new(),
      pulls: None,
      pulls_buf: Vec::new(),
      open_receivers: 0,
    }
  }

  pub(crate) const fn is_empty(&self) -> bool {
    self.live == 0
  }

  pub(crate) const fn open_receivers(&self) -> usize {
    self.open_receivers
  }

  pub(crate) fn insert(&mut self, key: StreamKey, port: Port<S, P>) {
    if self.map.get(key.conn).is_none() {
      self.map.insert(key.conn, ConnPorts::new());
    }
    let Some(cp) = self.map.get_mut(key.conn) else {
      return;
    };
    let idx = key.index as usize;
    if idx >= cp.slots.len() {
      cp.slots.resize_with(idx.saturating_add(1), || None);
    }
    if let Some(slot) = cp.slots.get_mut(idx) {
      if let Some((_, prev)) = slot.take() {
        if prev.receiver.is_some() {
          self.open_receivers = self.open_receivers.saturating_sub(1);
        }
      } else {
        cp.live = cp.live.saturating_add(1);
        self.live = self.live.saturating_add(1);
      }
      if port.receiver.is_some() {
        self.open_receivers = self.open_receivers.saturating_add(1);
      }
      *slot = Some((key.generation, port));
    }
  }

  pub(crate) fn get(&self, key: StreamKey) -> Option<&Port<S, P>> {
    let cp = self.map.get(key.conn)?;
    match cp.slots.get(key.index as usize)? {
      Some((g, port)) if *g == key.generation => Some(port),
      _ => None,
    }
  }

  pub(crate) fn get_mut(&mut self, key: StreamKey) -> Option<&mut Port<S, P>> {
    let cp = self.map.get_mut(key.conn)?;
    match cp.slots.get_mut(key.index as usize)? {
      Some((g, port)) if *g == key.generation => Some(port),
      _ => None,
    }
  }

  pub(crate) fn remove(&mut self, key: StreamKey) -> Option<Port<S, P>> {
    let (port, conn_empty) = {
      let cp = self.map.get_mut(key.conn)?;
      let slot = cp.slots.get_mut(key.index as usize)?;
      if !slot.as_ref().is_some_and(|(g, _)| *g == key.generation) {
        return None;
      }
      let (_, port) = slot.take()?;
      cp.live = cp.live.saturating_sub(1);
      (port, cp.live == 0)
    };
    if port.receiver.is_some() {
      self.open_receivers = self.open_receivers.saturating_sub(1);
    }
    self.live = self.live.saturating_sub(1);
    if conn_empty {
      let _ = self.map.remove(key.conn);
    }
    Some(port)
  }

  /// Attaches an outbound channel receiver to `key` and updates `open_receivers`.
  pub(crate) fn set_receiver(&mut self, key: StreamKey, rx: BodyReceiver) {
    let added = if let Some(port) = self.get_mut(key) {
      port.wants = true;
      port.receiver.replace(rx).is_none()
    } else {
      false
    };
    if added {
      self.open_receivers = self.open_receivers.saturating_add(1);
    }
  }

  /// Drops `port.receiver` and its stream waker, updating the open-receiver count.
  pub(crate) fn drop_receiver(&mut self, key: StreamKey) {
    let had = self.get_mut(key).is_some_and(|port| {
      if port.receiver.take().is_some() {
        port.waker = None;
        true
      } else {
        false
      }
    });
    if had {
      self.open_receivers = self.open_receivers.saturating_sub(1);
    }
  }

  /// Marks `key` as having inbound fill work, pushing it onto the worklist only once.
  pub(crate) fn mark_news(&mut self, key: StreamKey) {
    if let Some(port) = self.get_mut(key)
      && !port.news
    {
      port.news = true;
      self.news.push(key);
    }
  }

  /// Moves the pending `news` list out for the current round while retaining capacity (>= 8).
  pub(crate) fn take_news(&mut self, into: &mut Vec<StreamKey>) {
    into.clear();
    mem::swap(&mut self.news, into);
    if self.news.capacity() > MIN_TABLE_CAP && into.len() <= MIN_TABLE_CAP {
      self.news.shrink_to(MIN_TABLE_CAP);
    }
  }

  /// Restores the scratch `news` vector capacity when empty.
  pub(crate) fn recycle_news_buf(&mut self, mut buf: Vec<StreamKey>) {
    buf.clear();
    if self.news.is_empty() && self.news.capacity() < buf.capacity() {
      if buf.capacity() > MIN_TABLE_CAP {
        buf.shrink_to(MIN_TABLE_CAP);
      }
      self.news = buf;
    }
  }

  /// Returns (lazily creating) the shared `pulls` inbox used by outbound channel stream wakers.
  pub(crate) fn pulls_or_init(&mut self) -> Arc<Inbox<StreamKey, Threads>> {
    Arc::clone(self.pulls.get_or_insert_with(|| Arc::new(Inbox::new())))
  }

  /// Returns the `pulls` inbox if it has been allocated.
  pub(crate) fn pulls_ref(&self) -> Option<&Arc<Inbox<StreamKey, Threads>>> {
    self.pulls.as_ref()
  }

  /// Takes pending stream keys woken by outbound channels in step 1 of `round`.
  pub(crate) fn poll_take_pulls(&mut self) {
    if let Some(pulls) = self.pulls.as_ref() {
      pulls.take(&mut self.pulls_buf);
    }
  }

  /// Drains the keys taken from `pulls` in this round.
  pub(crate) fn take_pulls_buf(&mut self) -> Vec<StreamKey> {
    let mut out = Vec::new();
    mem::swap(&mut self.pulls_buf, &mut out);
    out
  }

  /// Recycles the `pulls` scratch vector, shrinking to at least 8 when oversized.
  pub(crate) fn recycle_pulls_buf(&mut self, mut buf: Vec<StreamKey>) {
    buf.clear();
    if buf.capacity() > MIN_TABLE_CAP {
      buf.shrink_to(MIN_TABLE_CAP);
    }
    if self.pulls_buf.is_empty() {
      self.pulls_buf = buf;
    }
  }

  /// Returns keys of active ports that have a live datagram tunnel on `conn` (or all connections
  /// when `conn` is `None`).
  pub(crate) fn datagram_keys(&self, conn: Option<ConnId>) -> Vec<StreamKey> {
    if self.live == 0 {
      return Vec::new();
    }
    let mut out = Vec::new();
    let collect = |cid: ConnId, cp: &ConnPorts<S, P>, dst: &mut Vec<StreamKey>| {
      for (idx, slot) in cp.slots.iter().enumerate() {
        if let Some((generation, port)) = slot
          && port.datagrams.is_some()
        {
          dst.push(StreamKey {
            conn: cid,
            index: idx as u32,
            generation: *generation,
          });
        }
      }
    };
    if let Some(cid) = conn {
      if let Some(cp) = self.map.get(cid) {
        collect(cid, cp, &mut out);
      }
      return out;
    }
    for (index, entry) in self.map.now.iter().enumerate() {
      if let Some((generation, cp)) = entry {
        collect(
          ConnId {
            index,
            generation: *generation,
          },
          cp,
          &mut out,
        );
      }
    }
    for (&cid, cp) in &self.map.leaving {
      collect(cid, cp, &mut out);
    }
    out
  }

  /// Removes and returns every remaining port belonging to `conn`.
  pub(crate) fn drain_conn(&mut self, conn: crate::engine::ConnId) -> Vec<(StreamKey, Port<S, P>)> {
    let Some(cp) = self.map.remove(conn) else {
      return Vec::new();
    };
    let mut out = Vec::with_capacity(cp.live);
    for (index, slot) in cp.slots.into_iter().enumerate() {
      if let Some((generation, port)) = slot {
        if port.receiver.is_some() {
          self.open_receivers = self.open_receivers.saturating_sub(1);
        }
        self.live = self.live.saturating_sub(1);
        out.push((
          StreamKey {
            conn,
            index: index as u32,
            generation,
          },
          port,
        ));
      }
    }
    out
  }

  /// Drains all remaining ports across every connection for owner shutdown.
  pub(crate) fn drain_all(&mut self) -> Vec<(StreamKey, Port<S, P>)> {
    self.open_receivers = 0;
    self.live = 0;
    self.news.clear();
    self.pulls_buf.clear();
    let mut out = Vec::new();
    for (conn, cp) in self.map.drain_all() {
      for (index, slot) in cp.slots.into_iter().enumerate() {
        if let Some((generation, port)) = slot {
          out.push((
            StreamKey {
              conn,
              index: index as u32,
              generation,
            },
            port,
          ));
        }
      }
    }
    out
  }
}

impl<S: Sharing> Ports<S, ClientPort<S>> {
  /// Finds the port waiting on `reply` by pointer identity.
  pub(crate) fn find_by_reply(
    &self,
    target: &S::Ref<Reply<OwnerAnswer<S>, S>>,
  ) -> Option<StreamKey> {
    let target_ptr: *const Reply<OwnerAnswer<S>, S> = &**target;
    for (index, entry) in self.map.now.iter().enumerate() {
      if let Some((generation, cp)) = entry {
        let conn = crate::engine::ConnId {
          index,
          generation: *generation,
        };
        for (s_idx, slot) in cp.slots.iter().enumerate() {
          if let Some((s_gen, port)) = slot
            && port
              .role
              .reply
              .as_ref()
              .is_some_and(|r| core::ptr::eq(&**r, target_ptr))
          {
            return Some(StreamKey {
              conn,
              index: s_idx as u32,
              generation: *s_gen,
            });
          }
        }
      }
    }
    for (&conn, cp) in &self.map.leaving {
      for (s_idx, slot) in cp.slots.iter().enumerate() {
        if let Some((s_gen, port)) = slot
          && port
            .role
            .reply
            .as_ref()
            .is_some_and(|r| core::ptr::eq(&**r, target_ptr))
        {
          return Some(StreamKey {
            conn,
            index: s_idx as u32,
            generation: *s_gen,
          });
        }
      }
    }
    None
  }
}

/// Role-specific hooks queried by [`fill_port`] without adding client overhead.
pub(crate) trait PortRoleFill {
  fn can_fill(&self) -> bool;
  fn on_refused_body(&mut self);
}

impl<S: Sharing> PortRoleFill for ClientPort<S> {
  #[inline]
  fn can_fill(&self) -> bool {
    true
  }

  #[inline]
  fn on_refused_body(&mut self) {}
}

impl<S: Sharing> PortRoleFill for ServerPort<S> {
  #[inline]
  fn can_fill(&self) -> bool {
    self.begun
  }

  #[inline]
  fn on_refused_body(&mut self) {
    if self.broken.is_none() {
      self.broken = Some(fulmar_proto::StatusCode::CONTENT_TOO_LARGE);
    }
  }
}

/// Fills one port's [`InboundCell`] or active [`Collecting`] buffer from `reader`.
///
/// Generic over [`BodyReader`] and role state `P` so both client/server drivers and `loom` models
/// exercise the exact same code path.
pub(crate) fn fill_port<S: Sharing, P: PortRoleFill, R: BodyReader>(
  key: StreamKey,
  port: &mut Port<S, P>,
  reader: &mut R,
  wake: &mut Vec<Waker>,
) -> FillOutcome {
  if !port.role.can_fill() {
    return FillOutcome::Done;
  }
  if port.collecting.is_some() {
    loop {
      let room = {
        let Some(col) = port.collecting.as_ref() else {
          return FillOutcome::Done;
        };
        if col.buf.len() > col.limit {
          let Some(col) = port.collecting.take() else {
            return FillOutcome::Done;
          };
          if let Some(w) = col.reply.put(Err(refused_collect())) {
            wake.push(w);
          }
          return FillOutcome::Cut;
        }
        COLLECT_READ_CHUNK.min(col.limit.saturating_sub(col.buf.len()).saturating_add(1))
      };

      let read_res = {
        let Some(col) = port.collecting.as_mut() else {
          return FillOutcome::Done;
        };
        reader.read_body_into(key, room, &mut col.buf)
      };

      match read_res {
        Ok(BodyRead::More) => {
          if let Some(col) = port.collecting.as_ref()
            && col.buf.len() > col.limit
          {
            if let Some(col) = port.collecting.take()
              && let Some(w) = col.reply.put(Err(refused_collect()))
            {
              wake.push(w);
            }
            return FillOutcome::Cut;
          }
        }
        Ok(BodyRead::Wait) => {
          if let Some(col) = port.collecting.as_ref()
            && col.buf.len() > col.limit
          {
            if let Some(col) = port.collecting.take()
              && let Some(w) = col.reply.put(Err(refused_collect()))
            {
              wake.push(w);
            }
            return FillOutcome::Cut;
          }
          return FillOutcome::Done;
        }
        Ok(BodyRead::End) => {
          let trailers = reader.take_trailers(key);
          let Some(col) = port.collecting.take() else {
            return FillOutcome::Done;
          };
          let (res, exceeded) = if col.buf.len() > col.limit {
            (Err(refused_collect()), true)
          } else {
            (Ok((col.buf, trailers)), false)
          };
          if let Some(w) = col.reply.put(res) {
            wake.push(w);
          }
          return if exceeded {
            FillOutcome::Cut
          } else {
            FillOutcome::Done
          };
        }
        Err(err) => {
          if err.kind() == ErrorKind::Refused(fulmar_proto::Limit::Body) {
            port.role.on_refused_body();
            port.arrived.clear();
          }
          if let Some(col) = port.collecting.take()
            && let Some(w) = col.reply.put(Err(err))
          {
            wake.push(w);
          }
          return FillOutcome::Done;
        }
      }
    }
  }

  let Some(cell) = port.cell.as_ref() else {
    return FillOutcome::Done;
  };
  if port.is_stopped || port.cell_ended {
    return FillOutcome::Done;
  }

  loop {
    // Push even when `arrived` is empty: that queries the current room in `cell`.
    let Some(pushed) = cell.push(&mut port.arrived, 0) else {
      #[cfg(fulmar_loom)]
      if loom_fault() == LoomFault::EndFirst
        && let Some(end) = port.end.take()
      {
        if let Some(w) = cell.end(end) {
          wake.push(w);
        }
        port.cell_ended = true;
        return FillOutcome::Done;
      }
      #[cfg(fulmar_loom)]
      if loom_fault() == LoomFault::NoRetry {
        return FillOutcome::Done;
      }
      return FillOutcome::Retry;
    };
    let room = pushed.room();
    if let Some(w) = pushed.into_waker() {
      wake.push(w);
    }
    if let Some(end) = port.end.take() {
      if let Some(w) = cell.end(end) {
        wake.push(w);
      }
      port.cell_ended = true;
      return FillOutcome::Done;
    }
    if room == 0 {
      port.is_stopped = true;
      return FillOutcome::Done;
    }
    match reader.read_body(key, room, &mut port.arrived) {
      Ok(BodyRead::End) => {
        port.end = Some(Ok(reader.take_trailers(key)));
      }
      Err(err) => {
        if err.kind() == ErrorKind::Refused(fulmar_proto::Limit::Body) {
          port.role.on_refused_body();
          port.arrived.clear();
        }
        port.end = Some(Err(err));
      }
      Ok(BodyRead::Wait) if port.arrived.is_empty() => {
        return FillOutcome::Done;
      }
      Ok(BodyRead::More) =>
      {
        #[cfg(fulmar_loom)]
        if loom_fault() == LoomFault::NoMore && !port.arrived.is_empty() {
          if let Some(p2) = cell.push(&mut port.arrived, 0)
            && let Some(w) = p2.into_waker()
          {
            wake.push(w);
          }
          return FillOutcome::Done;
        }
      }
      Ok(BodyRead::Wait) => {}
    }
  }
}

/// Releases `key` and removes its port once its answer/failure was handed over, nobody holds the
/// body or collects it, and no request-body receiver remains open.
///
/// Returns `true` if the port was removed.
pub(crate) fn settle_port<S: Sharing, R: BodyReader>(
  ports: &mut Ports<S, ClientPort<S>>,
  key: StreamKey,
  reader: &mut R,
) -> bool {
  let can_remove = ports.get(key).is_some_and(|port| {
    port.role.reply.is_none()
      && !port.reads
      && port.collecting.is_none()
      && port.receiver.is_none()
      && port.out.is_none()
  });
  if !can_remove {
    return false;
  }
  let _ = ports.remove(key);
  reader.release(key);
  true
}

/// Cancels both halves of `key`, drops its request-body receiver, removes its port, and releases
/// the key from `reader`.
///
/// Returns `true` if a port existed and was removed.
pub(crate) fn cut_port<S: Sharing, P, R: BodyReader>(
  ports: &mut Ports<S, P>,
  key: StreamKey,
  reader: &mut R,
) -> bool {
  let Some(mut port) = ports.remove(key) else {
    return false;
  };
  let _ = port.receiver.take();
  port.waker = None;
  reader.release(key);
  true
}

/// Processes a `Command::Collect` at the owner.
///
/// Returns `Some(key)` if the bytes already present exceed `col.limit` so the caller should call
/// [`cut_port`] (client) or stop reading (server) after waking; returns `None` otherwise.
pub(crate) fn carry_collect<S: Sharing, P>(
  ports: &mut Ports<S, P>,
  col: Collect<S>,
  stream_window: usize,
  now: Instant,
  wake: &mut Vec<Waker>,
) -> Option<StreamKey> {
  let Collect {
    key,
    have,
    limit,
    reply,
  } = col;
  // Without a cell the body has been given up (for example because the answer was whole before
  // this reader began, after it looked into the cell just before the end was put there).
  let Some(port) = ports.get_mut(key).filter(|port| port.cell.is_some()) else {
    #[cfg(fulmar_loom)]
    if loom_fault() == LoomFault::Order {
      return None;
    }
    if let Some(w) = reply.put(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))) {
      wake.push(w);
    }
    return None;
  };
  let mut cell_chunks = VecDeque::new();
  let mut cell_end = None;
  if let Some(cell) = port.cell.as_ref() {
    let mut noop_cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(taken) = cell.poll_take(&mut noop_cx, &mut cell_chunks, usize::MAX) {
      cell_end = taken.into_end();
    }
  }
  let arrived = mem::take(&mut port.arrived);
  let end = cell_end.or_else(|| port.end.take());
  if end.is_none() && port.cell_ended {
    if let Some(w) = reply.put(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))) {
      wake.push(w);
    }
    return None;
  }

  let existing_bytes = have
    .iter()
    .chain(cell_chunks.iter())
    .chain(arrived.iter())
    .try_fold(0usize, |acc, b| acc.checked_add(b.len()));
  let Some(existing_bytes) = existing_bytes.filter(|&n| n <= limit) else {
    if let Some(w) = reply.put(Err(refused_collect())) {
      wake.push(w);
    }
    return Some(key);
  };

  // Reserve for `content-length`, capped by `stream_window` and `limit` so a peer cannot force
  // unbounded upfront allocations by announcing a huge `content-length`.
  let hint = port
    .content_length
    .and_then(|cl| usize::try_from(cl).ok())
    .unwrap_or(0)
    .min(stream_window)
    .min(limit);
  let reserve = existing_bytes.max(hint);
  let mut buf = Vec::new();
  if buf.try_reserve_exact(reserve).is_err() {
    if let Some(w) = reply.put(Err(refused_collect())) {
      wake.push(w);
    }
    return Some(key);
  }
  for chunk in have.into_iter().chain(cell_chunks).chain(arrived) {
    buf.extend_from_slice(&chunk);
  }

  port.is_stopped = false;
  if let Some(end) = end {
    let res = match end {
      Ok(trailers) => Ok((buf, trailers)),
      Err(err) => Err(err),
    };
    if let Some(w) = reply.put(res) {
      wake.push(w);
    }
    return None;
  }

  port.collecting = Some(Collecting {
    buf,
    limit,
    reply,
    since: now,
  });
  ports.mark_news(key);
  None
}

/// Step 4 of client owner `finish`: delivers remaining buffered bytes and final answers/errors to
/// every live port, drops every outbound receiver, and releases every key when not panicking.
pub(crate) fn finish_ports_with<S: Sharing, R: BodyReader>(
  ports: &mut Ports<S, ClientPort<S>>,
  mut reader: Option<&mut R>,
  fallback: &Error,
  wake: &mut Vec<Waker>,
) {
  for (key, mut port) in ports.drain_all() {
    // If an answer body or FIN arrived in QUIC before the connection closed (e.g. in the same
    // datagram batch as CONNECTION_CLOSE), drain it so a slow reader still receives a whole body.
    if port.role.reply.is_none()
      && (port.collecting.is_some()
        || (port.cell.is_some() && port.reads && !port.cell_ended && port.end.is_none()))
      && let Some(r) = reader.as_deref_mut()
    {
      loop {
        match r.read_body(key, COLLECT_READ_CHUNK, &mut port.arrived) {
          Ok(BodyRead::More) => {}
          Ok(BodyRead::End) => {
            port.end = Some(Ok(r.take_trailers(key)));
            break;
          }
          Ok(BodyRead::Wait) | Err(_) => break,
        }
      }
    }

    let needs_err = port.role.reply.is_some()
      || (port.collecting.is_some() && port.end.is_none())
      || (port.cell.is_some() && port.reads && !port.cell_ended && port.end.is_none());
    let failure = if needs_err {
      let from_reader = reader.as_deref_mut().and_then(|r| r.failure(key));
      Some(from_reader.unwrap_or_else(|| (fallback.clone(), None)))
    } else {
      None
    };

    if let Some(reply) = port.role.reply.take() {
      let (err, head) = failure.unwrap_or_else(|| (fallback.clone(), None));
      let returned_req = head.and_then(|h| port.into_request(h));
      let send_err = SendError::new(err, returned_req.map(Box::new));
      if let Some(w) = reply.put(OwnerAnswer::Err(send_err)) {
        wake.push(w);
      }
      if let Some(r) = reader.as_deref_mut() {
        r.release(key);
      }
      continue;
    }

    if let Some(mut col) = port.collecting.take() {
      let mut exceeded = false;
      for chunk in port.arrived.drain(..) {
        if col
          .buf
          .len()
          .checked_add(chunk.len())
          .is_none_or(|n| n > col.limit)
          || col.buf.try_reserve(chunk.len()).is_err()
        {
          exceeded = true;
          break;
        }
        col.buf.extend_from_slice(&chunk);
      }
      let res = if exceeded {
        Err(refused_collect())
      } else if let Some(end) = port.end.take() {
        match end {
          Ok(trailers) => Ok((col.buf, trailers)),
          Err(err) => Err(err),
        }
      } else {
        let err = failure
          .as_ref()
          .map(|(e, _)| e.clone())
          .unwrap_or_else(|| fallback.clone());
        Err(err)
      };
      if let Some(w) = col.reply.put(res) {
        wake.push(w);
      }
    } else if let Some(cell) = port.cell.take()
      && port.reads
      && !port.cell_ended
    {
      // Nobody comes back later: retry contended cell pushes until accepted.
      while !port.arrived.is_empty() {
        match cell.push(&mut port.arrived, 0) {
          Some(pushed) => {
            if let Some(w) = pushed.into_waker() {
              wake.push(w);
            }
          }
          None => yield_now(),
        }
      }
      let final_end = port.end.take().unwrap_or_else(|| {
        let err = failure
          .as_ref()
          .map(|(e, _)| e.clone())
          .unwrap_or_else(|| fallback.clone());
        Err(err)
      });
      if let Some(w) = cell.end(final_end) {
        wake.push(w);
      }
    }

    // Dropping `receiver` wakes any blocked `BodySender::send` or `BodySender::closed`; failing
    // `out` wakes any blocked `Tunnel::poll_write`.
    if let Some(out) = port.out.take()
      && let Some(w) = out.fail()
    {
      wake.push(w);
    }
    if let Some(dg) = port.datagrams.take()
      && let (_, _, Some(w)) = dg.end_both()
    {
      wake.push(w);
    }
    let _ = port.receiver.take();
    port.waker = None;
    if let Some(r) = reader.as_deref_mut() {
      r.release(key);
    }
  }
}
