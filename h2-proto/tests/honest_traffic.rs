//! Honest traffic between a client and a server joined in memory, on the heap
//! tier and on the bare `no_std` tier.
//!
//! A seeded generator opens parallel calls, answers them, cancels some from
//! either side, reads late, splits the bytes at random places in both
//! directions, changes `SETTINGS`, and sends `PRIORITY_UPDATE` for idle
//! streams. Only the peer's concurrency limit holds the client back, and a
//! stream the server refuses is opened again, as an honest client does. At the
//! end neither side has seen a `GOAWAY` or a connection error, every call
//! nobody cancelled is complete on both sides, every concurrency place is free,
//! and both connection receive windows are full again.
//!
//! The traffic comes in three shapes ([`Shape`]), each run on both tiers.

use std::collections::BTreeMap;

use h2_proto::{
  BareBuffers, BareConnection, BareHpackBuffers, BareRxBuffers, BareTxBuffers, Client, Connection,
  DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, Error, Event, H2Error, InboundItem, Limits,
  Priority, Role, Server, SettingsUpdate, StreamId, StreamSlot, hpack::EntryMeta,
};

/// A run that has not finished after this many steps has stalled.
const STEP_LIMIT: usize = 100_000;

const HEADER_LIST: u32 = 4_096;

/// What one kind of traffic looks like. Miri runs fewer and smaller seeds.
#[derive(Clone, Copy)]
struct Shape {
  /// Seeds per tier.
  seeds: u64,
  calls: usize,
  /// Largest body the generator picks.
  max_body: usize,
  /// Concurrent streams both sides allow, and the bare tier's stream slots.
  slots: usize,
  /// The limit a `SETTINGS` change may lower the server's to.
  low_limit: u32,
  /// Calls the client may open in one step.
  opens_per_step: usize,
  /// Chance, per unread stream, of reading it in a step that reads.
  read_percent: usize,
  /// Chance of a client cancel in a step.
  cancel_percent: usize,
  /// Chance of a `PRIORITY_UPDATE` for an idle stream in a step.
  priority_percent: usize,
  /// The client's first flight also holds a `PING`, and the server reads all
  /// of it before it writes.
  ping_first: bool,
}

/// A few parallel calls, some with large bodies.
const FEW_CALLS: Shape = Shape {
  seeds: if cfg!(miri) { 2 } else { 1_000 },
  calls: if cfg!(miri) { 6 } else { 16 },
  max_body: if cfg!(miri) { 4_000 } else { 100_000 },
  slots: 16,
  low_limit: 8,
  opens_per_step: 1,
  read_percent: 30,
  cancel_percent: 3,
  priority_percent: 3,
  ping_first: false,
};

/// Many calls opened in bursts, from the first flight on, and read very late.
const BURSTS: Shape = Shape {
  seeds: if cfg!(miri) { 2 } else { 30 },
  calls: if cfg!(miri) { 12 } else { 150 },
  max_body: if cfg!(miri) { 4_000 } else { 20_000 },
  slots: 100,
  low_limit: 20,
  opens_per_step: 30,
  read_percent: 5,
  cancel_percent: 3,
  priority_percent: 3,
  ping_first: true,
};

/// Few places, many cancels and many `PRIORITY_UPDATE`s.
const CHURN: Shape = Shape {
  seeds: if cfg!(miri) { 2 } else { 150 },
  calls: if cfg!(miri) { 8 } else { 60 },
  max_body: 4_000,
  slots: 8,
  low_limit: 3,
  opens_per_step: 4,
  read_percent: 30,
  cancel_percent: 30,
  priority_percent: 50,
  ping_first: false,
};

static PAYLOAD: [u8; 16_384] = [b'q'; 16_384];

struct Rng(u64);

impl Rng {
  fn new(seed: u64) -> Self {
    Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
  }

  fn step(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  /// A value in `0..n` (`0` when `n == 0`).
  fn below(&mut self, n: usize) -> usize {
    if n == 0 {
      0
    } else {
      (self.step() % n as u64) as usize
    }
  }

  fn chance(&mut self, percent: usize) -> bool {
    self.below(100) < percent
  }

  fn body(&mut self, empty_percent: usize, max: usize) -> usize {
    if self.chance(empty_percent) {
      0
    } else if self.chance(8) {
      1 + self.below(max)
    } else {
      1 + self.below(4_000)
    }
  }
}

#[derive(Default)]
struct Call {
  sid: Option<StreamId>,
  req_body: usize,
  resp_body: usize,
  cancelled: bool,
  // Client side.
  req_sent: usize,
  req_done: bool,
  resp_headers: bool,
  resp_received: usize,
  resp_end: bool,
  // Server side.
  srv_headers: bool,
  srv_received: usize,
  srv_end: bool,
  srv_resp_headers: bool,
  srv_resp_sent: usize,
  srv_resp_done: bool,
}

impl Call {
  fn finished(&self) -> bool {
    self.cancelled
      || (self.req_done
        && self.resp_end
        && self.srv_end
        && self.srv_resp_done
        && self.resp_received == self.resp_body
        && self.srv_received == self.req_body)
  }
}

#[derive(Default)]
struct State {
  calls: Vec<Call>,
  next_call: usize,
  by_sid: BTreeMap<u32, usize>,
  client_unread: BTreeMap<u32, u32>,
  server_unread: BTreeMap<u32, u32>,
  to_server: Vec<u8>,
  to_client: Vec<u8>,
}

impl State {
  fn call_mut(&mut self, sid: StreamId) -> Option<&mut Call> {
    let idx = *self.by_sid.get(&sid.get())?;
    self.calls.get_mut(idx)
  }
}

fn client_limits(shape: Shape) -> Limits {
  Limits::for_client()
    .with_max_concurrent_streams(shape.slots as u32)
    .with_max_header_list_size(HEADER_LIST)
}

fn server_limits(shape: Shape) -> Limits {
  Limits::for_server()
    .with_max_concurrent_streams(shape.slots as u32)
    .with_max_header_list_size(HEADER_LIST)
}

fn on_client_item(st: &mut State, item: InboundItem<'_>) {
  match item {
    InboundItem::HeadersComplete(hc) => {
      if let Some(call) = st.call_mut(hc.stream_id()) {
        assert!(!hc.is_trailers(), "no trailers are sent");
        assert_eq!(hc.meta().status_code(), Some(200));
        call.resp_headers = true;
        call.resp_end |= hc.end_stream();
      }
    }
    InboundItem::Data(d) => {
      let len = d.payload().len();
      let sid = d.stream_id();
      if let Some(call) = st.call_mut(sid) {
        call.resp_received += len;
        call.resp_end |= d.end_stream();
      }
      if len > 0 {
        *st.client_unread.entry(sid.get()).or_insert(0) += len as u32;
      }
    }
    InboundItem::HeadersRejected(ev) => panic!("client rejected honest headers: {ev:?}"),
    InboundItem::GoAway(_) => panic!("client received GOAWAY"),
    _ => {}
  }
}

fn on_server_item(st: &mut State, item: InboundItem<'_>) {
  match item {
    InboundItem::HeadersComplete(hc) => {
      let call = st
        .call_mut(hc.stream_id())
        .expect("server heard of a stream the client opened");
      assert!(!hc.is_trailers(), "no trailers are sent");
      call.srv_headers = true;
      call.srv_end |= hc.end_stream();
    }
    InboundItem::Data(d) => {
      let len = d.payload().len();
      let sid = d.stream_id();
      if let Some(call) = st.call_mut(sid) {
        call.srv_received += len;
        call.srv_end |= d.end_stream();
      }
      if len > 0 {
        *st.server_unread.entry(sid.get()).or_insert(0) += len as u32;
      }
    }
    InboundItem::HeadersRejected(ev) => {
      assert_eq!(
        ev.error_code(),
        H2Error::RefusedStream,
        "server rejected honest headers: {ev:?}"
      );
    }
    InboundItem::GoAway(_) => panic!("server received GOAWAY"),
    _ => {}
  }
}

fn client_events(client: &mut Connection<'_, Client>, st: &mut State) {
  while let Some(ev) = client.poll_event() {
    match ev {
      Event::RstStream(r) => {
        let sid = r.stream_id();
        let _ = st.client_unread.remove(&sid.get());
        let code = r.error_code();
        let call = st.call_mut(sid).expect("reset of a known call");
        match code {
          H2Error::Cancel => call.cancelled = true,
          H2Error::RefusedStream if !call.cancelled => {
            // Not processed by the server: open it again on a new stream.
            let (req_body, resp_body) = (call.req_body, call.resp_body);
            *call = Call {
              req_body,
              resp_body,
              ..Call::default()
            };
            let _ = st.by_sid.remove(&sid.get());
          }
          H2Error::RefusedStream => {}
          other => panic!("client: stream {sid:?} reset with {other:?}"),
        }
      }
      Event::StreamError(e) => panic!("client stream error {e:?}"),
      Event::StreamGoAway(e) => panic!("client stream excluded by GOAWAY {e:?}"),
      Event::GoAway(e) => panic!("client GOAWAY {e:?}"),
      Event::ConnError(e) => panic!("client connection error {e:?}"),
      _ => {}
    }
  }
}

fn server_events(server: &mut Connection<'_, Server>, st: &mut State) {
  while let Some(ev) = server.poll_event() {
    match ev {
      Event::RstStream(r) => {
        let sid = r.stream_id();
        assert_eq!(r.error_code(), H2Error::Cancel, "server: reset of {sid:?}");
        let _ = st.server_unread.remove(&sid.get());
        if let Some(call) = st.call_mut(sid) {
          assert!(call.cancelled, "server saw a reset the client did not send");
        }
      }
      Event::StreamError(e) => {
        assert_eq!(
          e.error_code(),
          H2Error::RefusedStream,
          "server stream error {e:?}"
        );
      }
      Event::StreamGoAway(e) => panic!("server stream excluded by GOAWAY {e:?}"),
      Event::GoAway(e) => panic!("server GOAWAY {e:?}"),
      Event::ConnError(e) => panic!("server connection error {e:?}"),
      _ => {}
    }
  }
}

/// Moves up to `budget` octets out of `src`, taking each transmit in a random
/// prefix.
fn take_output<Ro: Role>(
  src: &mut Connection<'_, Ro>,
  inbox: &mut Vec<u8>,
  rng: &mut Rng,
  budget: usize,
) -> usize {
  let mut moved = 0usize;
  while moved < budget {
    let Some(tx) = src.poll_transmit() else {
      break;
    };
    let mut flat = Vec::with_capacity(tx.len());
    for seg in tx.segments() {
      flat.extend_from_slice(seg);
    }
    let take = (1 + rng.below(flat.len())).min(budget - moved);
    inbox.extend_from_slice(&flat[..take]);
    src.consume_transmit(take).expect("consume_transmit");
    moved += take;
  }
  moved
}

/// Feeds the client's inbox in random splits; stops when the client cannot
/// take more until its own output drains.
fn feed_client(client: &mut Connection<'_, Client>, st: &mut State, rng: &mut Rng) -> usize {
  let mut fed = 0usize;
  while !st.to_client.is_empty() {
    let n = 1 + rng.below(st.to_client.len());
    let input = st.to_client[..n].to_vec();
    let used = match client.handle_bytes(&input, |item| on_client_item(st, item)) {
      Ok(used) => used,
      Err(Error::WouldBlock) => 0,
      Err(e) => panic!("client handle_bytes: {e:?}"),
    };
    st.to_client.drain(..used);
    fed += used;
    client_events(client, st);
    if used == 0 {
      break;
    }
  }
  fed
}

fn feed_server(server: &mut Connection<'_, Server>, st: &mut State, rng: &mut Rng) -> usize {
  let mut fed = 0usize;
  while !st.to_server.is_empty() {
    let n = 1 + rng.below(st.to_server.len());
    let input = st.to_server[..n].to_vec();
    let used = match server.handle_bytes(&input, |item| on_server_item(st, item)) {
      Ok(used) => used,
      Err(Error::WouldBlock) => 0,
      Err(e) => panic!("server handle_bytes: {e:?}"),
    };
    st.to_server.drain(..used);
    fed += used;
    server_events(server, st);
    if used == 0 {
      break;
    }
  }
  fed
}

fn open_call(client: &mut Connection<'_, Client>, st: &mut State, idx: usize) {
  let call = &st.calls[idx];
  let label = idx.to_string();
  let method = if call.req_body > 0 { "POST" } else { "GET" };
  let fields = [
    (":method", method),
    (":scheme", "https"),
    (":authority", "honest.example"),
    (":path", "/calls"),
    ("x-call", label.as_str()),
    ("user-agent", "honest-traffic/1"),
  ];
  match client.send_request(&fields, call.req_body == 0) {
    Ok(sid) => {
      let call = &mut st.calls[idx];
      call.sid = Some(sid);
      call.req_done = call.req_body == 0;
      let _ = st.by_sid.insert(sid.get(), idx);
    }
    Err(Error::WouldBlock | Error::MaxConcurrentStreams) => {}
    Err(e) => panic!("send_request: {e:?}"),
  }
}

fn upload(client: &mut Connection<'_, Client>, st: &mut State, idx: usize, rng: &mut Rng) {
  let call = &mut st.calls[idx];
  let Some(sid) = call.sid else {
    return;
  };
  if call.req_done || call.cancelled {
    return;
  }
  let left = call.req_body - call.req_sent;
  let chunk = (1 + rng.below(left)).min(PAYLOAD.len());
  match client.send_data(sid, &PAYLOAD[..chunk], chunk == left) {
    Ok(n) => {
      call.req_sent += n;
      call.req_done = n == left;
    }
    Err(Error::FlowControlBlocked | Error::WouldBlock) => {}
    Err(Error::Closed) => assert!(call.cancelled, "upload on a closed stream"),
    Err(e) => panic!("client send_data: {e:?}"),
  }
}

fn answer(server: &mut Connection<'_, Server>, st: &mut State, idx: usize, rng: &mut Rng) {
  let call = &mut st.calls[idx];
  let Some(sid) = call.sid else {
    return;
  };
  if !call.srv_headers || call.srv_resp_done || call.cancelled {
    return;
  }
  if !call.srv_resp_headers {
    // Answer early now and then; otherwise once the request has ended.
    if !call.srv_end && !rng.chance(10) {
      return;
    }
    let label = idx.to_string();
    let fields = [
      (":status", "200"),
      ("x-call", label.as_str()),
      ("server", "honest-traffic"),
    ];
    match server.send_response(sid, &fields, call.resp_body == 0) {
      Ok(()) => {
        call.srv_resp_headers = true;
        call.srv_resp_done = call.resp_body == 0;
      }
      Err(Error::WouldBlock) => {}
      Err(Error::Closed) => assert!(call.cancelled, "answer on a closed stream"),
      Err(e) => panic!("send_response: {e:?}"),
    }
    return;
  }
  let left = call.resp_body - call.srv_resp_sent;
  let chunk = (1 + rng.below(left)).min(PAYLOAD.len());
  match server.send_data(sid, &PAYLOAD[..chunk], chunk == left) {
    Ok(n) => {
      call.srv_resp_sent += n;
      call.srv_resp_done = n == left;
    }
    Err(Error::FlowControlBlocked | Error::WouldBlock) => {}
    Err(Error::Closed) => assert!(call.cancelled, "server DATA on a closed stream"),
    Err(e) => panic!("server send_data: {e:?}"),
  }
}

fn release_some<Ro: Role>(
  conn: &mut Connection<'_, Ro>,
  unread: &mut BTreeMap<u32, u32>,
  rng: &mut Rng,
  read_percent: usize,
  all: bool,
) {
  let keys: Vec<u32> = unread.keys().copied().collect();
  for key in keys {
    if !all && !rng.chance(read_percent) {
      continue;
    }
    let n = unread.remove(&key).unwrap_or(0);
    let sid = StreamId::new(key).expect("stream id");
    conn
      .release_data(sid, n)
      .unwrap_or_else(|e| panic!("release_data({key}, {n}): {e:?}"));
  }
}

fn change_settings(
  client: &mut Connection<'_, Client>,
  server: &mut Connection<'_, Server>,
  rng: &mut Rng,
  shape: Shape,
) {
  let windows = [16_384u32, 65_535, 200_000];
  let tables = [0u32, 1_024, 4_096];
  let window = windows[rng.below(windows.len())];
  let table = tables[rng.below(tables.len())];
  let mut update = SettingsUpdate::new().with_header_table_size(table);
  update = update.with_initial_window_size(window).expect("window");
  let res = if rng.chance(50) {
    let limit = if rng.chance(50) {
      shape.low_limit
    } else {
      shape.slots as u32
    };
    server.update_settings(update.with_max_concurrent_streams(Some(limit)))
  } else {
    client.update_settings(update)
  };
  match res {
    Ok(()) | Err(Error::WouldBlock) => {}
    Err(e) => panic!("update_settings: {e:?}"),
  }
}

fn prioritize_idle(client: &mut Connection<'_, Client>, rng: &mut Rng) {
  let last = client.last_local_stream_id().get();
  let base = if last == 0 { 1 } else { last + 2 };
  let id = base + 2 * rng.below(2) as u32;
  let prio = Priority::new(rng.below(8) as u8, rng.chance(50)).expect("priority");
  match client.send_priority_update(StreamId::new(id).expect("idle id"), prio) {
    Ok(()) | Err(Error::WouldBlock | Error::MaxConcurrentStreams) => {}
    Err(e) => panic!("send_priority_update: {e:?}"),
  }
}

/// One seeded run; `conn_window` is the connection receive window both sides
/// start with.
fn run(
  client: &mut Connection<'_, Client>,
  server: &mut Connection<'_, Server>,
  shape: Shape,
  seed: u64,
  conn_window: u32,
) {
  let mut rng = Rng::new(seed);
  let mut st = State::default();
  for _ in 0..shape.calls {
    let req_body = rng.body(50, shape.max_body);
    let resp_body = rng.body(20, shape.max_body);
    st.calls.push(Call {
      req_body,
      resp_body,
      ..Call::default()
    });
  }
  client.start().expect("client start");
  server.start().expect("server start");
  if shape.ping_first {
    // Queued before any request: later `DATA` can leave the bare tier no room.
    client.send_ping(*b"honestly").expect("client ping");
  }

  let mut steps = 0usize;
  loop {
    steps += 1;
    assert!(
      steps < STEP_LIMIT,
      "seed {seed}: stalled after {steps} steps"
    );

    // Open the next calls, or ones the server refused.
    for _ in 0..shape.opens_per_step {
      if rng.chance(40)
        && let Some(idx) = (0..st.calls.len())
          .find(|&i| st.calls[i].sid.is_none() && !st.calls[i].cancelled && i <= st.next_call)
      {
        open_call(client, &mut st, idx);
        if idx == st.next_call && st.calls[idx].sid.is_some() {
          st.next_call += 1;
        }
      }
    }
    for idx in 0..st.calls.len() {
      if rng.chance(50) {
        upload(client, &mut st, idx, &mut rng);
      }
      if rng.chance(50) {
        answer(server, &mut st, idx, &mut rng);
      }
    }
    // Cancels from either side.
    if rng.chance(shape.cancel_percent) {
      let idx = rng.below(st.calls.len());
      let call = &mut st.calls[idx];
      if let Some(sid) = call.sid
        && !call.cancelled
        && !(call.req_done && call.resp_end)
      {
        match client.reset_stream(sid, H2Error::Cancel) {
          Ok(()) => {
            call.cancelled = true;
            let _ = st.client_unread.remove(&sid.get());
          }
          Err(Error::WouldBlock | Error::Closed) => {}
          Err(e) => panic!("client reset_stream: {e:?}"),
        }
      }
    }
    if rng.chance(2) {
      let idx = rng.below(st.calls.len());
      let call = &mut st.calls[idx];
      if let Some(sid) = call.sid
        && call.srv_headers
        && !call.cancelled
        && !call.srv_resp_done
      {
        match server.reset_stream(sid, H2Error::Cancel) {
          Ok(()) => {
            call.cancelled = true;
            let _ = st.server_unread.remove(&sid.get());
          }
          Err(Error::WouldBlock | Error::Closed) => {}
          Err(e) => panic!("server reset_stream: {e:?}"),
        }
      }
    }
    // Late reads.
    if rng.chance(30) {
      let unread = &mut st.client_unread;
      release_some(client, unread, &mut rng, shape.read_percent, false);
    }
    if rng.chance(30) {
      let unread = &mut st.server_unread;
      release_some(server, unread, &mut rng, shape.read_percent, false);
    }
    if rng.chance(shape.priority_percent) {
      prioritize_idle(client, &mut rng);
    }
    if rng.chance(1) {
      change_settings(client, server, &mut rng, shape);
    }
    if shape.ping_first && steps == 1 {
      take_output(client, &mut st.to_server, &mut rng, usize::MAX);
    }

    let budget = 1 + rng.below(8_192);
    let to_s = take_output(client, &mut st.to_server, &mut rng, budget);
    let fed_s = feed_server(server, &mut st, &mut rng);
    let budget = 1 + rng.below(8_192);
    let to_c = take_output(server, &mut st.to_client, &mut rng, budget);
    let fed_c = feed_client(client, &mut st, &mut rng);

    let all_done = st.next_call >= st.calls.len() && st.calls.iter().all(Call::finished);
    if all_done {
      let quiet = to_s + fed_s + to_c + fed_c == 0
        && st.to_server.is_empty()
        && st.to_client.is_empty()
        && st.client_unread.is_empty()
        && st.server_unread.is_empty()
        && client.conn_recv_window_pending_update() == 0
        && server.conn_recv_window_pending_update() == 0;
      if quiet {
        break;
      }
      // Read whatever is left so the last WINDOW_UPDATEs go out.
      release_some(client, &mut st.client_unread, &mut rng, 100, true);
      release_some(server, &mut st.server_unread, &mut rng, 100, true);
      client.flush_window_updates().expect("client flush");
      server.flush_window_updates().expect("server flush");
    }
  }

  for (idx, call) in st.calls.iter().enumerate() {
    if !call.cancelled {
      assert!(call.finished(), "seed {seed}: call {idx} incomplete");
    }
  }
  for (name, fatal, closed) in [
    ("client", client.fatal_error(), client.is_closed()),
    ("server", server.fatal_error(), server.is_closed()),
  ] {
    assert_eq!(fatal, None, "seed {seed}: {name} failed");
    assert!(!closed, "seed {seed}: {name} closed");
  }
  assert!(!client.is_going_away() && !server.is_going_away());
  assert_eq!(client.active_local_streams(), 0, "seed {seed}");
  assert_eq!(client.active_peer_streams(), 0, "seed {seed}");
  assert_eq!(server.active_peer_streams(), 0, "seed {seed}");
  assert_eq!(server.active_local_streams(), 0, "seed {seed}");
  let full = i64::from(conn_window);
  assert_eq!(client.conn_recv_window_unconsumed(), 0, "seed {seed}");
  assert_eq!(server.conn_recv_window_unconsumed(), 0, "seed {seed}");
  assert_eq!(client.conn_recv_window_available(), full, "seed {seed}");
  assert_eq!(server.conn_recv_window_available(), full, "seed {seed}");
  assert_eq!(client.conn_send_window(), full, "seed {seed}");
  assert_eq!(server.conn_send_window(), full, "seed {seed}");
}

/// Caller-owned buffers of one bare connection.
struct BareStore {
  rx_frame: Vec<u8>,
  continuation: Vec<u8>,
  hpack_rx: Vec<u8>,
  tx: Vec<u8>,
  tx_hpack: Vec<u8>,
  dec_bytes: Vec<u8>,
  dec_meta: Vec<EntryMeta>,
  enc_bytes: Vec<u8>,
  enc_meta: Vec<EntryMeta>,
  streams: Vec<StreamSlot>,
}

impl BareStore {
  fn new(slots: usize) -> Self {
    Self {
      rx_frame: vec![0; DEFAULT_MAX_FRAME_SIZE as usize],
      continuation: vec![0; HEADER_LIST as usize],
      hpack_rx: vec![0; 4_096],
      tx: vec![0; 8_192],
      tx_hpack: vec![0; 1_024],
      dec_bytes: vec![0; 4_096],
      dec_meta: vec![EntryMeta::default(); 128],
      enc_bytes: vec![0; 4_096],
      enc_meta: vec![EntryMeta::default(); 128],
      streams: vec![StreamSlot::EMPTY; slots],
    }
  }

  fn connect<Ro: Role>(&mut self, limits: Limits) -> BareConnection<'_, Ro> {
    BareConnection::<Ro>::with_buffers(
      limits,
      BareBuffers::new(
        BareRxBuffers::new(
          &mut self.rx_frame,
          &mut self.continuation,
          &mut self.hpack_rx,
        ),
        BareTxBuffers::new(&mut self.tx, &mut self.tx_hpack),
        BareHpackBuffers::new(
          &mut self.dec_bytes,
          &mut self.dec_meta,
          &mut self.enc_bytes,
          &mut self.enc_meta,
        ),
        &mut self.streams,
      ),
    )
    .expect("bare connection")
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn run_heap(shape: Shape) {
  for seed in 0..shape.seeds {
    let mut client = h2_proto::HeapConnection::<Client>::new(client_limits(shape));
    let mut server = h2_proto::HeapConnection::<Server>::new(server_limits(shape));
    run(
      &mut client,
      &mut server,
      shape,
      seed,
      h2_proto::DEFAULT_CONNECTION_WINDOW_SIZE,
    );
  }
}

fn run_bare(shape: Shape) {
  for seed in 0..shape.seeds {
    let mut c_store = BareStore::new(shape.slots);
    let mut s_store = BareStore::new(shape.slots);
    let mut client = c_store.connect::<Client>(client_limits(shape));
    let mut server = s_store.connect::<Server>(server_limits(shape));
    run(
      &mut client,
      &mut server,
      shape,
      seed ^ 0xba4e_0000,
      DEFAULT_INITIAL_WINDOW_SIZE,
    );
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn honest_traffic_heap() {
  run_heap(FEW_CALLS);
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn honest_bursts_heap() {
  run_heap(BURSTS);
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn honest_churn_heap() {
  run_heap(CHURN);
}

#[test]
fn honest_traffic_bare() {
  run_bare(FEW_CALLS);
}

#[test]
fn honest_bursts_bare() {
  run_bare(BURSTS);
}

#[test]
fn honest_churn_bare() {
  run_bare(CHURN);
}
