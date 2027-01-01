//! Owner-side server exchange state machine: request delivery, first-read body limits,
//! response feeding, connection teardown, and stop handling.

use crate::{
  driver::{
    body::{
      BodyReader, HowRead, Received, SMALL_BODY_LIMIT, known_body, make_pull_waker,
      parse_content_length, yield_now,
    },
    datagrams::TunnelDatagrams,
    owner::Hub,
    ports::{Port, Ports, ServerPort, Table},
    server::{Inlined, ServerConn, ServerExchange, ServerResponder},
    tunnel::OutboundCell,
  },
  engine::{
    BodyRead, BodyRule, Code, ConnId, DatagramError, Engine, InboundRequest, MaySend, RecvMeta,
    SendRefused, Server, ShardId, StreamKey, is_datagram_protocol,
  },
};
use core::{
  sync::atomic::AtomicUsize,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_proto::{
  Body, BodyLength, BodyReceiver, Bytes, ConnectInfo, Error, ErrorKind, Fields, Limit, Method,
  Phase, Request, RequestHead, RequestOptions, ResponseHead, RetryClass, StatusCode, Wait,
  mux::{InboundCell, Inbox, Lock, Reply, Sharing},
};
use std::{collections::VecDeque, net::SocketAddr, sync::Arc, time::Instant};

/// One item in a server `accept` or `next_request` queue; the end is an item and the last one.
pub(crate) enum Next<T> {
  One(T),
  End(Option<Error>),
}

/// Response body payload carried inside [`RespondCmd`].
pub(crate) enum RespondBody {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Channel(BodyReceiver),
  Omitted,
}

/// Boxed payload for `Command::Respond`.
pub(crate) struct RespondCmd {
  pub(crate) key: StreamKey,
  pub(crate) head: ResponseHead,
  pub(crate) length: BodyLength,
  pub(crate) body: RespondBody,
  pub(crate) stays: bool,
}

/// Boxed payload for `Command::Upgrade`.
pub(crate) struct UpgradeCmd<S: Sharing> {
  pub(crate) key: StreamKey,
  pub(crate) head: ResponseHead,
  pub(crate) out: S::Ref<OutboundCell<S>>,
  pub(crate) datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
}

pub(crate) type InformCmd = (StreamKey, ResponseHead);
pub(crate) type SetLimitCmd = (StreamKey, Wait, Option<Duration>);
pub(crate) type SetMaxBodyCmd = (StreamKey, Option<u64>);
pub(crate) type StopCmd<S> = (Option<Instant>, Option<<S as Sharing>::Ref<Reply<(), S>>>);

/// What the shards of one server share. Made once, by `ServerEndpoint::build`.
// An exchange touches nothing that two shards share. What they share is asked for a connection
// (`accept`, the configuration, the sessions), at the end, and for a datagram that takes the
// detour.
pub(crate) struct Shards<S: Sharing> {
  pub(crate) hubs: Box<[S::Ref<Hub<Server, S>>]>,
  pub(crate) live: S::Lock<usize>,
}

impl<S: Sharing> Shards<S> {
  pub(crate) fn new(hubs: Vec<S::Ref<Hub<Server, S>>>) -> S::Ref<Self> {
    let count = hubs.len();
    S::Ref::from(Self {
      hubs: hubs.into_boxed_slice(),
      live: Lock::new(count),
    })
  }

  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.hubs.len()
  }

  #[inline]
  pub(crate) fn hub(&self, shard: ShardId) -> Option<&S::Ref<Hub<Server, S>>> {
    self.hubs.get(usize::from(shard.get()))
  }

  /// Records that one shard can bring no more connections; the last shard ends `accepts`.
  // One queue of connections, and the last shard ends it. `accept` says `None` when no shard
  // can bring another one.
  pub(crate) fn leave(&self, accepts: &Inbox<Next<ServerConn<S>>, S>) {
    let last = self.live.with(|live| {
      *live = live.saturating_sub(1);
      *live == 0
    });
    if last {
      let _ = accepts.push(Next::End(None), None);
    }
  }
}

/// Server-only fields stored inside `Hub<Server, S>` (`()` on `Client`).
pub(crate) struct ServerHubExtra<S: Sharing> {
  pub(crate) left: AtomicUsize,
  pub(crate) max_interim: u32,
  pub(crate) send_high_water: usize,
  pub(crate) drain: Option<Duration>,
  pub(crate) shard: ShardId,
  pub(crate) foreign: Inbox<(RecvMeta, Vec<u8>), S>,
}

/// Per-connection server driver record pointing to the application's request queue.
pub(crate) struct Conn<S: Sharing> {
  pub(crate) queue: S::Ref<Inbox<Next<ServerExchange<S>>, S>>,
  pub(crate) info: Arc<ConnectInfo>,
}

/// Server-only owner state stored inside `Owner<Server, U, S>` (`()` on `Client`).
pub(crate) struct ServerState<S: Sharing> {
  pub(crate) accepts: S::Ref<Inbox<Next<ServerConn<S>>, S>>,
  pub(crate) accepts_ended: bool,
  pub(crate) shards: S::Ref<Shards<S>>,
  pub(crate) passed: Vec<(RecvMeta, Vec<u8>)>,
  pub(crate) conns: Table<Conn<S>>,
  pub(crate) local_addr: SocketAddr,
  pub(crate) max_body: Option<u64>,
  pub(crate) body_limit: Option<Duration>,
  pub(crate) body_buffer: usize,
  pub(crate) stream_window: usize,
  pub(crate) datagram_buffer: usize,
  pub(crate) stopping: bool,
  pub(crate) until: Option<Instant>,
  pub(crate) stops: Vec<S::Ref<Reply<(), S>>>,
  pub(crate) deaf: Option<Instant>,
  #[cfg(test)]
  pub(crate) panic_on_begin: bool,
}

impl<S: Sharing> ServerState<S> {
  pub(crate) fn new(
    accepts: S::Ref<Inbox<Next<ServerConn<S>>, S>>,
    shards: S::Ref<Shards<S>>,
    local_addr: SocketAddr,
    max_body: Option<u64>,
    body_limit: Option<Duration>,
    body_buffer: usize,
    stream_window: usize,
  ) -> Self {
    Self {
      accepts,
      accepts_ended: false,
      shards,
      passed: Vec::new(),
      conns: Table::new(),
      local_addr,
      max_body,
      body_limit,
      body_buffer,
      stream_window,
      datagram_buffer: 0,
      stopping: false,
      until: None,
      stops: Vec::new(),
      deaf: None,
      #[cfg(test)]
      panic_on_begin: false,
    }
  }

  pub(crate) const fn with_datagram_buffer(mut self, octets: usize) -> Self {
    self.datagram_buffer = octets;
    self
  }
}

/// Private server engine abstraction on top of [`BodyReader`] so `loom` tests drive the production
/// `head`, `begin`, `respond`, `feed`, `whole`, `settle`, and `part` functions directly.
pub(crate) trait ServerEngine: BodyReader {
  fn take_request(&mut self, key: StreamKey) -> Option<InboundRequest>;
  fn stop_reading(&mut self, key: StreamKey);
  fn set_max_body(&mut self, key: StreamKey, bytes: Option<u64>);
  fn inform(&mut self, key: StreamKey, head: &ResponseHead) -> Result<(), SendRefused>;
  fn respond(
    &mut self,
    key: StreamKey,
    head: &ResponseHead,
    length: BodyLength,
    end: bool,
  ) -> Result<BodyRule, SendRefused>;
  fn send(&mut self, key: StreamKey, chunk: Bytes) -> Result<bool, SendRefused>;
  fn finish(&mut self, key: StreamKey, trailers: Option<Fields>) -> Result<(), SendRefused>;
  fn reset(&mut self, key: StreamKey, code: Code);
  fn wait_longer(&mut self, key: StreamKey, from: Instant);
  fn send_datagram(&mut self, _key: StreamKey, _payload: Bytes) -> Result<(), DatagramError> {
    Err(DatagramError::Unsupported)
  }
  fn take_datagram(&mut self, _key: StreamKey) -> Option<Bytes> {
    None
  }
  fn may_send(&self, _key: StreamKey) -> MaySend {
    MaySend::Never
  }
  fn datagrams_over(&self, _key: StreamKey) -> bool {
    false
  }
  fn note_datagrams_dropped_in(&mut self, _count: u64) {}
  fn note_datagrams_dropped_out(&mut self, _count: u64) {}
}

/// Adapter binding `&mut Engine<Server>` and the round's `now` timestamp to [`ServerEngine`].
pub(crate) struct EngineServerOps<'a> {
  pub(crate) engine: &'a mut Engine<Server>,
  pub(crate) now: Instant,
}

impl BodyReader for EngineServerOps<'_> {
  fn read_body(
    &mut self,
    key: StreamKey,
    room: usize,
    out: &mut VecDeque<Bytes>,
  ) -> Result<BodyRead, Error> {
    self.engine.read_body(self.now, key, room, out)
  }
  fn read_body_into(
    &mut self,
    key: StreamKey,
    room: usize,
    out: &mut Vec<u8>,
  ) -> Result<BodyRead, Error> {
    self.engine.read_body_into(self.now, key, room, out)
  }
  fn take_trailers(&mut self, key: StreamKey) -> Option<Fields> {
    self.engine.take_trailers(key)
  }
  fn failure(&mut self, key: StreamKey) -> Option<(Error, Option<RequestHead>)> {
    let mut f = self.engine.failure(key)?;
    Some((f.error().clone(), f.take_head()))
  }
  fn release(&mut self, key: StreamKey) {
    self.engine.release(self.now, key);
  }
}

impl ServerEngine for EngineServerOps<'_> {
  fn take_request(&mut self, key: StreamKey) -> Option<InboundRequest> {
    self.engine.take_request(key)
  }
  fn stop_reading(&mut self, key: StreamKey) {
    self.engine.stop_reading(self.now, key);
  }
  fn set_max_body(&mut self, key: StreamKey, bytes: Option<u64>) {
    self.engine.set_max_body(self.now, key, bytes);
  }
  fn inform(&mut self, key: StreamKey, head: &ResponseHead) -> Result<(), SendRefused> {
    self.engine.inform(self.now, key, head)
  }
  fn respond(
    &mut self,
    key: StreamKey,
    head: &ResponseHead,
    length: BodyLength,
    end: bool,
  ) -> Result<BodyRule, SendRefused> {
    self.engine.respond(self.now, key, head, length, end)
  }
  fn send(&mut self, key: StreamKey, chunk: Bytes) -> Result<bool, SendRefused> {
    self.engine.send(self.now, key, chunk)
  }
  fn finish(&mut self, key: StreamKey, trailers: Option<Fields>) -> Result<(), SendRefused> {
    self.engine.finish(self.now, key, trailers)
  }
  fn reset(&mut self, key: StreamKey, code: Code) {
    self.engine.reset(self.now, key, code);
  }
  fn wait_longer(&mut self, key: StreamKey, from: Instant) {
    self.engine.wait_longer(key, from);
  }
  fn send_datagram(&mut self, key: StreamKey, payload: Bytes) -> Result<(), DatagramError> {
    self.engine.send_datagram(self.now, key, payload)
  }
  fn take_datagram(&mut self, key: StreamKey) -> Option<Bytes> {
    self.engine.take_datagram(key)
  }
  fn may_send(&self, key: StreamKey) -> MaySend {
    self.engine.may_send(key)
  }
  fn datagrams_over(&self, key: StreamKey) -> bool {
    self.engine.datagrams_over(key)
  }
  fn note_datagrams_dropped_in(&mut self, count: u64) {
    self.engine.note_datagrams_dropped_in(count);
  }
  fn note_datagrams_dropped_out(&mut self, count: u64) {
    self.engine.note_datagrams_dropped_out(count);
  }
}

fn flush_outbound_server_datagrams<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  dg: &TunnelDatagrams<S>,
  engine: &mut E,
) {
  let mut items = VecDeque::new();
  let list_dropped = dg.outbound.take_all(&mut items);
  engine.note_datagrams_dropped_out(list_dropped);
  while let Some(payload) = items.pop_front() {
    if let Err(err) = engine.send_datagram(key, payload) {
      engine.note_datagrams_dropped_out(1);
      match err {
        DatagramError::Closed => {
          let rem = items.len() as u64;
          items.clear();
          let more = dg.end_out();
          engine.note_datagrams_dropped_out(rem.saturating_add(more));
          break;
        }
        DatagramError::Unsupported => {
          dg.set_max(MaySend::Never);
        }
        DatagramError::TooLarge => {}
      }
    }
  }
}

fn drain_datagrams<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  dg: &TunnelDatagrams<S>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let over = engine.datagrams_over(key);
  let mut items = VecDeque::new();
  while let Some(d) = engine.take_datagram(key) {
    items.push_back(d);
  }
  let (dropped, waker) = dg.inbound.push_in(&mut items);
  engine.note_datagrams_dropped_in(dropped);
  dg.set_max(engine.may_send(key));
  if let Some(w) = waker {
    wake.push(w);
  }
  if over && let Some(w) = dg.end_in() {
    wake.push(w);
  }
}

#[inline]
fn closed_err() -> Error {
  Error::new(ErrorKind::Closed, RetryClass::Unknown)
}

/// Hands one incoming exchange over to its connection queue; if the queue is closed the exchange
/// drops right here so its unseen responder pushes `Reset(H3_REQUEST_REJECTED)`.
// The driver waits for nobody, and runs nothing of the application's but its `Admission`.
// Whatever it hands over is a push, a `put` or a `try`.
pub(crate) fn hand<S: Sharing>(conn: &Conn<S>, exchange: ServerExchange<S>) {
  drop(conn.queue.push(Next::One(exchange), None));
}

/// Handles `Event::Head(key)`: reads any already-arrived body octets (without handing them to the
/// cell yet), constructs the `ServerExchange`, registers the port, and pushes it to its connection.
pub(crate) fn head<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  state: &ServerState<S>,
  ports: &mut Ports<S, ServerPort<S>>,
  hub: &S::Ref<Hub<Server, S>>,
  engine: &mut E,
) where
  Received<Server, S>: Send,
{
  let Some(conn) = state.conns.get(key.conn()) else {
    // Client did not allow our three critical streams (RFC 9114 §6.2), so it was never Connected.
    engine.reset(key, Code::REQUEST_REJECTED);
    engine.release(key);
    return;
  };
  let Some(req) = engine.take_request(key) else {
    return;
  };
  let (is_end, expects, req_head) = (req.is_end(), req.expects_continue(), req.into_head());
  let is_connect = req_head.method() == &Method::CONNECT;
  let is_head = req_head.method() == &Method::HEAD;
  let content_length = if is_connect {
    None
  } else {
    parse_content_length(req_head.fields().get("content-length"))
  };

  let mut port = Port::new_server(
    state.max_body,
    expects,
    is_connect,
    content_length,
    state.body_limit,
  );
  let mut inlined = None;
  let (body, responder) = if is_connect {
    let cell = InboundCell::<S>::new(state.body_buffer, hub.clock);
    let datagrams = (state.datagram_buffer != 0 && is_datagram_protocol(req_head.protocol()))
      .then(|| TunnelDatagrams::<S>::new(state.datagram_buffer));
    #[cfg(feature = "websocket")]
    let connect_head = req_head
      .protocol()
      .is_some()
      .then(|| Box::new(req_head.clone()));
    port.cell = Some(cell.clone());
    port.reads = true;
    (
      Body::empty(),
      ServerResponder::new_connect(
        hub.clone(),
        key,
        hub.extra.max_interim,
        cell,
        datagrams,
        #[cfg(feature = "websocket")]
        connect_head,
      ),
    )
  } else {
    let body = if is_end {
      known_body(Bytes::new(), engine.take_trailers(key))
    } else {
      let mut first = Vec::new();
      match engine.read_body_into(key, SMALL_BODY_LIMIT, &mut first) {
        Ok(BodyRead::End)
          if first.len() <= SMALL_BODY_LIMIT
            && state.max_body.is_none_or(|lim| {
              (first.len() as u64) <= lim && content_length.is_none_or(|cl| cl <= lim)
            }) =>
        {
          inlined = Some(Inlined {
            length: first.len() as u64,
            is_declared: content_length.is_some(),
          });
          known_body(Bytes::from(first), engine.take_trailers(key))
        }
        other => {
          let cell = InboundCell::<S>::new(state.body_buffer, hub.clock);
          let length = content_length.map_or(BodyLength::Unknown, BodyLength::Exact);
          if !first.is_empty() {
            port.arrived.push_back(Bytes::from(first));
          }
          port.end = match other {
            Ok(BodyRead::End) => Some(Ok(engine.take_trailers(key))),
            Ok(BodyRead::More | BodyRead::Wait) => None,
            Err(err) => Some(Err(err)),
          };
          port.cell = Some(cell.clone());
          port.reads = true;
          Body::from_source(Box::new(Received::new(hub.clone(), key, cell, length)))
        }
      }
    };
    (
      body,
      ServerResponder::new(hub.clone(), key, hub.extra.max_interim, false, is_head),
    )
  };

  let exchange = ServerExchange {
    responder,
    request: Request::from_parts(req_head, body, RequestOptions::default()),
    info: Arc::clone(&conn.info),
    inlined,
    too_long: None,
  };
  ports.insert(key, port);
  hand(conn, exchange);
}

/// Starts reading `key`'s request body on its first poll or `collect`, judging `max_body` now and
/// emitting `100 Continue` if expected and no body octets have arrived yet.
// The limit of a body is judged when somebody begins to read it, and not before, in the engine
// neither. Until then no octet of it leaves the driver, and neither does its end.
pub(crate) fn begin<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  #[cfg(test)] panic_on_begin: bool,
) {
  #[cfg(test)]
  if panic_on_begin {
    panic!("injected begin panic");
  }
  let Some(port) = ports.get_mut(key) else {
    return;
  };
  if port.role.begun || port.cell_ended {
    return;
  }
  port.role.begun = true;
  let arrived_bytes = port
    .arrived
    .iter()
    .fold(0u64, |acc, b| acc.saturating_add(b.len() as u64));
  let over = port
    .role
    .max_body
    .is_some_and(|lim| arrived_bytes > lim || port.content_length.is_some_and(|cl| cl > lim));
  if over {
    port
      .role
      .broken
      .get_or_insert(StatusCode::CONTENT_TOO_LARGE);
    port.arrived.clear();
    port.end = Some(Err(Error::new(
      ErrorKind::Refused(Limit::Body),
      RetryClass::Unknown,
    )));
    ports.mark_news(key);
    engine.stop_reading(key);
    return;
  }
  let (already_ended, max_body, send_100) = (
    port.end.is_some(),
    port.role.max_body,
    port.role.expects && arrived_bytes == 0,
  );
  ports.mark_news(key);
  if already_ended {
    return;
  }
  engine.set_max_body(key, max_body);
  if send_100 {
    let _ = engine.inform(key, &ResponseHead::new(StatusCode::CONTINUE));
  }
}

/// Processes `Command::Respond`: sends the response head (and inline body if known), attaches any
/// streaming channel receiver, or answers 500 on an invalid response head.
pub(crate) fn respond<S: Sharing, E: ServerEngine>(
  cmd: RespondCmd,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let RespondCmd {
    key,
    head,
    length,
    body,
    stays,
  } = cmd;
  let Some(port) = ports.get_mut(key) else {
    return;
  };
  port.role.ours = stays;
  if !stays {
    port.role.watch = None;
  }
  // Answering a `CONNECT` via `respond` or `start` refuses the tunnel; stop reading the peer's
  // stream immediately so a failed or cancelled streamed refusal can still settle and release it.
  let stop_connect = port.role.connect && !port.role.begun && port.cell.is_some();
  if stop_connect {
    port.arrived.clear();
    port.end = None;
    port.cell = None;
    port.cell_ended = true;
    port.reads = false;
  }
  if stop_connect {
    engine.stop_reading(key);
  }
  let (resp_len, end) = match &body {
    RespondBody::Known { data, trailers } => (
      BodyLength::Exact(data.len() as u64),
      data.is_empty() && trailers.is_none(),
    ),
    RespondBody::Channel(_) => (length, false),
    RespondBody::Omitted => (length, true),
  };

  match engine.respond(key, &head, resp_len, end) {
    Ok(BodyRule::Send) => match body {
      RespondBody::Channel(rx) => {
        ports.set_receiver(key, rx);
        let _ = feed(key, ports, engine, wake);
      }
      RespondBody::Known { data, trailers } => {
        if !end {
          if !data.is_empty() {
            let _ = engine.send(key, data);
          }
          let _ = engine.finish(key, trailers);
        }
        whole(key, ports, engine, wake);
      }
      RespondBody::Omitted => whole(key, ports, engine, wake),
    },
    Ok(BodyRule::Omit) => {
      if let RespondBody::Channel(rx) = body {
        if let Some(port) = ports.get_mut(key) {
          port.role.omit = true;
        }
        ports.set_receiver(key, rx);
      }
      whole(key, ports, engine, wake);
      let _ = feed(key, ports, engine, wake);
    }
    Err(SendRefused::Gone) => {
      drop(body);
      whole(key, ports, engine, wake);
    }
    Err(SendRefused::Invalid | SendRefused::NotNow) => {
      fulmar_trace::warn!(slot = key.index, "invalid HTTP/3 response; answering 500");
      drop(body);
      answer(key, StatusCode::INTERNAL_SERVER_ERROR, ports, engine, wake);
    }
  }
}

/// Processes `Command::Upgrade`: sends the `2xx` head, attaches the tunnel's outbound cell, and
/// starts reading incoming tunnel bytes.
pub(crate) fn upgrade<S: Sharing, E: ServerEngine>(
  cmd: UpgradeCmd<S>,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let UpgradeCmd {
    key,
    head,
    out,
    datagrams,
  } = cmd;
  let Some(port) = ports.get_mut(key) else {
    if let Some(w) = out.fail() {
      wake.push(w);
    }
    if let Some(dg) = datagrams {
      let (dropped_out, dropped_in, w) = dg.end_both();
      engine.note_datagrams_dropped_out(dropped_out);
      engine.note_datagrams_dropped_in(dropped_in);
      if let Some(w) = w {
        wake.push(w);
      }
    }
    return;
  };
  port.role.ours = false;
  port.role.watch = None;

  match engine.respond(key, &head, BodyLength::Unknown, false) {
    Ok(_) => {
      port.role.begun = true;
      port.tunnel = true;
      port.body_limit = None;
      port.out = Some(out);
      port.datagrams = datagrams;
      port.wants = true;
      if let Some(dg) = port.datagrams.as_deref() {
        drain_datagrams(key, dg, engine, wake);
      }
      ports.mark_news(key);
      let _ = feed(key, ports, engine, wake);
    }
    Err(SendRefused::Gone) => {
      port.role.begun = true;
      port.tunnel = true;
      port.body_limit = None;
      port.datagrams = datagrams;
      if let Some(w) = out.fail() {
        wake.push(w);
      }
      if let Some(dg) = port.datagrams.as_deref() {
        drain_datagrams(key, dg, engine, wake);
        dg.set_max(MaySend::Closed);
        engine.note_datagrams_dropped_out(dg.end_out());
      }
      ports.mark_news(key);
    }
    Err(SendRefused::Invalid | SendRefused::NotNow) => {
      fulmar_trace::warn!(
        slot = key.index,
        "invalid HTTP/3 upgrade response; answering 500"
      );
      if let Some(w) = out.fail() {
        wake.push(w);
      }
      if let Some(dg) = datagrams {
        let (dropped_out, dropped_in, w) = dg.end_both();
        engine.note_datagrams_dropped_out(dropped_out);
        engine.note_datagrams_dropped_in(dropped_in);
        if let Some(w) = w {
          wake.push(w);
        }
      }
      answer(key, StatusCode::INTERNAL_SERVER_ERROR, ports, engine, wake);
    }
  }
}

/// Sends an empty response with `status` and marks our answer whole.
pub(crate) fn answer<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  status: StatusCode,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let _ = engine.respond(key, &ResponseHead::new(status), BodyLength::Exact(0), true);
  whole(key, ports, engine, wake);
}

/// Maximum discarded octets per stream in one round for bodyless answers (`HEAD`, `204`, `304`).
const OMIT_ROUND_BYTES: usize = 32 * 1024;
/// Maximum discarded chunks per stream in one round for bodyless answers (`HEAD`, `204`, `304`).
const OMIT_ROUND_PIECES: usize = 64;

/// Feeds outbound chunks from `key`'s tunnel cell or channel receiver into `engine`, or discards
/// them if `omit`.
pub(crate) fn feed<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) -> bool {
  if ports.get(key).is_some_and(|p| p.out.is_some()) {
    let Some(taken) = ports
      .get(key)
      .and_then(|port| port.out.as_ref().and_then(|out| out.take(port.wants)))
    else {
      return false;
    };
    if let Some(w) = taken.waker {
      wake.push(w);
    }
    let mut did = false;
    if !taken.data.is_empty() {
      did = true;
      match engine.send(key, Bytes::from(taken.data)) {
        Ok(more) => {
          if let Some(port) = ports.get_mut(key) {
            port.wants = more;
          }
        }
        Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
          if let Some(port) = ports.get_mut(key) {
            if let Some(out) = port.out.take()
              && let Some(w) = out.fail()
            {
              wake.push(w);
            }
            if let Some(dg) = port.datagrams.as_deref() {
              dg.set_max(MaySend::Closed);
              engine.note_datagrams_dropped_out(dg.end_out());
            }
          }
          return true;
        }
      }
    }
    if taken.ended {
      did = true;
      if let Some(port) = ports.get_mut(key) {
        port.out = None;
        if let Some(dg) = port.datagrams.as_deref() {
          flush_outbound_server_datagrams(key, dg, engine);
          dg.set_max(MaySend::Closed);
          engine.note_datagrams_dropped_out(dg.end_out());
        }
      }
      let _ = engine.finish(key, None);
    }
    return did;
  }

  let omit = ports.get(key).is_some_and(|p| p.role.omit);
  let mut did = false;
  let mut omitted_bytes: usize = 0;
  let mut omitted_pieces: usize = 0;
  loop {
    if omit && (omitted_bytes >= OMIT_ROUND_BYTES || omitted_pieces >= OMIT_ROUND_PIECES) {
      let _ = ports.pulls_or_init().push(key, None);
      break;
    }
    let poll = {
      let pulls = ports.pulls_or_init();
      let Some(port) = ports.get_mut(key) else {
        break;
      };
      let Some(receiver) = port.receiver.as_mut() else {
        break;
      };
      let waker = port
        .waker
        .get_or_insert_with(|| make_pull_waker(key, &pulls));
      let mut cx = Context::from_waker(waker);
      if !omit && !port.wants {
        match receiver.poll_failed(&mut cx) {
          Poll::Ready(err) => Poll::Ready(Some(Err(err))),
          Poll::Pending => Poll::Pending,
        }
      } else {
        receiver.poll_data(&mut cx)
      }
    };

    if omit {
      match poll {
        Poll::Pending => break,
        Poll::Ready(Some(Ok(chunk))) => {
          did = true;
          omitted_bytes = omitted_bytes.saturating_add(chunk.len());
          omitted_pieces = omitted_pieces.saturating_add(1);
        }
        Poll::Ready(Some(Err(_)) | None) => {
          did = true;
          ports.drop_receiver(key);
          settle(key, ports, engine);
          break;
        }
      }
      continue;
    }

    match poll {
      Poll::Pending => break,
      Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => {}
      Poll::Ready(Some(Ok(chunk))) => {
        did = true;
        match engine.send(key, chunk) {
          Ok(more) => {
            if let Some(port) = ports.get_mut(key) {
              port.wants = more;
            }
          }
          Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
            ports.drop_receiver(key);
            whole(key, ports, engine, wake);
            break;
          }
        }
      }
      Poll::Ready(Some(Err(_))) => {
        did = true;
        ports.drop_receiver(key);
        engine.reset(key, Code::INTERNAL_ERROR);
        fail(key, closed_err(), ports, wake);
        whole(key, ports, engine, wake);
        break;
      }
      Poll::Ready(None) => {
        did = true;
        let trailers = ports
          .get_mut(key)
          .and_then(|port| port.receiver.as_mut())
          .and_then(|rx| rx.trailers());
        ports.drop_receiver(key);
        let _ = engine.finish(key, trailers);
        whole(key, ports, engine, wake);
        break;
      }
    }
  }
  did
}

/// Ends any unread request body once our answer is over, then settles the stream if nothing remains.
// When our answer is over, in whatever way, a body that nobody has begun to read is over too: it
// was sent, the client has gone, or we have given it up.
pub(crate) fn whole<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let mut stop_rx = false;
  if let Some(port) = ports.get_mut(key) {
    port.role.send_ended = true;
    if !port.role.begun && port.cell.is_some() {
      port.arrived.clear();
      port.end = None;
      if let Some(cell) = port.cell.take()
        && !port.cell_ended
      {
        if let Some(w) = cell.end(Err(closed_err())) {
          wake.push(w);
        }
        port.cell_ended = true;
      }
      port.reads = false;
      stop_rx = true;
    }
  }
  if stop_rx {
    engine.stop_reading(key);
  }
  settle(key, ports, engine);
}

/// Fails an already-begun request body (or active collector) that has not ended yet.
pub(crate) fn fail<S: Sharing>(
  key: StreamKey,
  error: Error,
  ports: &mut Ports<S, ServerPort<S>>,
  wake: &mut Vec<Waker>,
) {
  let Some(port) = ports.get_mut(key) else {
    return;
  };
  if let Some(col) = port.collecting.take() {
    if let Some(w) = col.reply.put(Err(error)) {
      wake.push(w);
    }
    return;
  }
  if port.role.begun && !port.cell_ended && port.end.is_none() {
    port.end = Some(Err(error));
    port.is_stopped = false;
    ports.mark_news(key);
  }
}

/// Releases `key` back to the engine once no responder, writer, body reader, collector, or outbound
/// channel receiver remains open.
// A request keeps its place as long as somebody works on it: holds its responder, writes its
// answer, or reads its body. `settle` alone calls `engine.release`, and until then the engine
// gives the place to nobody.
pub(crate) fn settle<S: Sharing, E: BodyReader>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
) {
  if ports.get(key).is_some_and(|p| {
    !p.role.ours && !p.reads && p.collecting.is_none() && p.receiver.is_none() && p.out.is_none()
  }) {
    let _ = ports.remove(key);
    engine.release(key);
  }
}

/// Handles `Command::Unanswered(key)`.
pub(crate) fn unanswered<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  if let Some(status) = ports.get_mut(key).map(|p| {
    p.role.ours = false;
    p.role.watch = None;
    p.role.broken.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
  }) {
    answer(key, status, ports, engine, wake);
  }
}

/// Handles `Command::Reset(key, code)`.
pub(crate) fn reset<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  code: Code,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  if ports.get(key).is_some_and(|p| p.tunnel) {
    if let Some(mut port) = ports.remove(key) {
      if let Some(out) = port.out.take()
        && let Some(w) = out.fail()
      {
        wake.push(w);
      }
      if let Some(cell) = port.cell.take()
        && !port.cell_ended
        && let Some(w) = cell.end(Err(closed_err()))
      {
        wake.push(w);
      }
      if let Some(dg) = port.datagrams.take() {
        let (dropped_out, dropped_in, w) = dg.end_both();
        engine.note_datagrams_dropped_out(dropped_out);
        engine.note_datagrams_dropped_in(dropped_in);
        if let Some(w) = w {
          wake.push(w);
        }
      }
      port.reads = false;
    }
    engine.reset(key, code);
    engine.release(key);
    return;
  }
  engine.reset(key, code);
  ports.drop_receiver(key);
  if let Some(port) = ports.get_mut(key) {
    port.role.ours = false;
    port.role.watch = None;
  }
  fail(key, closed_err(), ports, wake);
  whole(key, ports, engine, wake);
}

/// Handles `Command::Released(key, HowRead::Closed)` for a server tunnel dropped behind
/// `poll_close`.
pub(crate) fn released_closed<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  if let Some(mut port) = ports.remove(key) {
    if let Some(dg) = port.datagrams.take() {
      flush_outbound_server_datagrams(key, &dg, engine);
      let (dropped_out, dropped_in, w) = dg.end_both();
      engine.note_datagrams_dropped_out(dropped_out);
      engine.note_datagrams_dropped_in(dropped_in);
      if let Some(w) = w {
        wake.push(w);
      }
    }
    if let Some(out) = port.out.take() {
      let taken = out.drain_for_close();
      if let Some(w) = taken.waker {
        wake.push(w);
      }
      if !taken.data.is_empty() {
        let _ = engine.send(key, Bytes::from(taken.data));
      }
      let _ = engine.finish(key, None);
    }
    port.reads = false;
    engine.release(key);
  }
}

/// Handles `Command::WriterReleased(key, how)`.
pub(crate) fn writer_released<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  how: HowRead,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let Some(port) = ports.get_mut(key) else {
    return;
  };
  port.role.ours = false;
  if let Some(reply) = port.role.watch.take()
    && let Some(w) = reply.put(())
  {
    wake.push(w);
  }
  let (send_ended, failed) = (port.role.send_ended, port.role.failed);
  if send_ended {
    ports.drop_receiver(key);
  } else if how == HowRead::Cut && !failed {
    ports.drop_receiver(key);
    engine.reset(key, Code::INTERNAL_ERROR);
    fail(key, closed_err(), ports, wake);
    whole(key, ports, engine, wake);
  } else {
    let _ = feed(key, ports, engine, wake);
  }
  settle(key, ports, engine);
}

/// Stops reading a server request body without ending the exchange (`Released(Cut)` or over-limit
/// `collect`), then settles if nothing else holds the stream.
pub(crate) fn stop_reading_port<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
) {
  if let Some(port) = ports.get_mut(key) {
    port.reads = false;
    port.arrived.clear();
    port.cell = None;
    port.collecting = None;
  }
  engine.stop_reading(key);
  settle(key, ports, engine);
}

/// Handles `Event::BodyLate(key)` on a server.
pub(crate) fn body_late<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  now: Instant,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let Some(port) = ports.get(key) else { return };
  let wait_from = if !port.role.begun {
    Some(now)
  } else if let Some(limit) = port.body_limit {
    if let Some(col) = port.collecting.as_ref() {
      (now.saturating_duration_since(col.since) < limit).then_some(col.since)
    } else if let Some(cell) = port.cell.as_ref() {
      match cell.waiting_since() {
        None => Some(now),
        Some(since) if now.saturating_duration_since(since) < limit => Some(since),
        Some(_) => None,
      }
    } else {
      Some(now)
    }
  } else {
    Some(now)
  };

  if let Some(from) = wait_from {
    engine.wait_longer(key, from);
  } else {
    if let Some(port) = ports.get_mut(key) {
      port.role.broken.get_or_insert(StatusCode::REQUEST_TIMEOUT);
    }
    engine.stop_reading(key);
    fail(
      key,
      Error::new(ErrorKind::Timeout(Phase::Body), RetryClass::Unknown),
      ports,
      wake,
    );
    settle(key, ports, engine);
  }
}

/// Handles `Event::Failed(key)` on a server: our send half is over, the watch is told, and the
/// outbound receiver is dropped, while any inbound body continues untouched.
pub(crate) fn failed<S: Sharing, E: ServerEngine>(
  key: StreamKey,
  ports: &mut Ports<S, ServerPort<S>>,
  engine: &mut E,
  wake: &mut Vec<Waker>,
) {
  let _ = engine.failure(key);
  if let Some(port) = ports.get_mut(key) {
    port.role.failed = true;
    if let Some(w) = port.role.watch.take().and_then(|r| r.put(())) {
      wake.push(w);
    }
    if let Some(out) = port.out.take()
      && let Some(w) = out.fail()
    {
      wake.push(w);
    }
    if let Some(dg) = port.datagrams.as_deref() {
      drain_datagrams(key, dg, engine, wake);
      dg.set_max(MaySend::Closed);
      engine.note_datagrams_dropped_out(dg.end_out());
    }
  }
  ports.drop_receiver(key);
  settle(key, ports, engine);
}

/// Begins or tightens the driver's stop deadline and stops accepting new connections.
// The time of a stop is the driver's, and it is the only one. One that a connection had before is
// taken away. The driver ends when nothing is left, or when that time is up, whoever still works.
pub(crate) fn stop<S: Sharing>(
  until: Option<Instant>,
  reply: Option<S::Ref<Reply<(), S>>>,
  state: &mut ServerState<S>,
  engine: &mut Engine<Server>,
  now: Instant,
) {
  if reply.is_none() && state.stopping {
    return;
  }
  if let Some(reply) = reply {
    state.stops.push(reply);
  }
  state.until = match (state.until, until) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (a, b) => a.or(b),
  };
  if !state.stopping {
    state.stopping = true;
    engine.stop(now);
    if !state.accepts_ended {
      state.accepts_ended = true;
      state.shards.leave(&state.accepts);
    }
  }
}

/// Ends one connection for the application, answering every port left on it and pushing its final
/// item into its request queue.
pub(crate) fn part_conn<S: Sharing>(
  conn_id: ConnId,
  conn: Conn<S>,
  ports: Option<&mut Ports<S, ServerPort<S>>>,
  error: &Error,
  panicking: bool,
  wake: &mut Vec<Waker>,
) {
  if let Some(ports) = ports {
    for (_key, mut port) in ports.drain_conn(conn_id) {
      finish_one_port(&mut port, error, panicking, wake);
    }
  }
  let clean = !panicking
    && (matches!(
      error.kind(),
      ErrorKind::ShutDown | ErrorKind::Timeout(Phase::Idle)
    ) || (error.kind() == ErrorKind::Closed && error.code() == Some(Code::NO_ERROR.get())));
  let _ = conn
    .queue
    .push(Next::End((!clean).then(|| error.clone())), None);
}

/// Removes `conn_id` from `state.conns` (if present) and ends it for the application.
pub(crate) fn part<S: Sharing>(
  conn_id: ConnId,
  state: &mut ServerState<S>,
  ports: Option<&mut Ports<S, ServerPort<S>>>,
  error: &Error,
  panicking: bool,
  wake: &mut Vec<Waker>,
) {
  if let Some(conn) = state.conns.remove(conn_id) {
    part_conn(conn_id, conn, ports, error, panicking, wake);
  }
}

/// Finishes one remaining server port during `part` or `finish`.
pub(crate) fn finish_one_port<S: Sharing>(
  port: &mut Port<S, ServerPort<S>>,
  error: &Error,
  panicking: bool,
  wake: &mut Vec<Waker>,
) {
  if let Some(w) = port.role.watch.take().and_then(|r| r.put(())) {
    wake.push(w);
  }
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
  port.receiver = None;
  port.waker = None;
  if let Some(col) = port.collecting.take() {
    if let Some(w) = col.reply.put(Err(error.clone())) {
      wake.push(w);
    }
    return;
  }
  if let Some(cell) = port.cell.take()
    && port.reads
    && !port.cell_ended
  {
    let end = if !panicking && port.role.begun {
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
      port.end.take().unwrap_or_else(|| Err(error.clone()))
    } else {
      port.arrived.clear();
      Err(error.clone())
    };
    if let Some(w) = cell.end(end) {
      wake.push(w);
    }
    port.cell_ended = true;
  }
}
