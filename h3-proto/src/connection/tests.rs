use std::{
  string::{String, ToString},
  vec::Vec,
};

use super::*;
use crate::event::{StreamKind, StreamRole};

mod before_settings;
mod early_priorities;
mod going_away;
mod halves;
mod heads;
mod ways_out;

/// The CONNECT request a WebSocket client sends (RFC 9220 Extended CONNECT).
const CONNECT_REQUEST: [(&str, &str); 5] = [
  (":method", "CONNECT"),
  (":scheme", "https"),
  (":path", "/chat"),
  (":authority", "example.com"),
  (":protocol", "websocket"),
];

/// The server's accepting response.
const RESPONSE: [(&str, &str); 1] = [(":status", "200")];

#[test]
fn a_connection_keeps_its_buffers_elsewhere() {
  // The value holds state and handles, never the octets themselves. The widest part is
  // the transmit ring, with one optional refcounted DATA body for each of its slots.
  let size = core::mem::size_of::<Connection<Client>>();
  assert!(size <= 1312, "a connection takes {size} octets inline");
}

/// Fills the next free transmit slot with `n` zero bytes via `enqueue`, asserting
/// it succeeds.
fn push_tx(ring: &mut super::queue::TxRing, n: usize) {
  ring
    .enqueue(StreamKind::OpenRequest, false, |buf| {
      let take = n.min(buf.len());
      buf.get_mut(..take).map_or(Err(()), |slot| {
        slot.fill(0);
        Ok::<usize, ()>(take)
      })
    })
    .map_err(|_| ())
    .expect("slot is free");
}

#[test]
fn the_ring_holds_tx_n_transmits() {
  let mut ring = super::queue::TxRing::new();
  // Twice, and the second time from the middle of the ring: `head` wraps.
  for _ in 0..2 {
    assert!(ring.has_capacity(super::queue::TX_N));
    assert!(!ring.has_capacity(super::queue::TX_N + 1));
    for _ in 0..super::queue::TX_N {
      push_tx(&mut ring, 1);
    }
    assert!(!ring.has_capacity(1));
    let mut drained = 0usize;
    while ring.poll().is_some() {
      drained += 1;
    }
    assert_eq!(drained, super::queue::TX_N);
    for _ in 0..3 {
      push_tx(&mut ring, 1);
    }
    while ring.poll().is_some() {}
  }
}

mod ring {
  use super::*;
  use crate::connection::queue::{TX_CAP, TX_N, TxRing};
  use proptest::prelude::*;
  use std::collections::VecDeque;

  /// One use of the ring.
  #[derive(Debug, Clone, Copy)]
  enum Use {
    /// A transmit of so many octets.
    Send(usize),
    /// A transmit of so many octets, with a body of five behind them.
    Data(usize),
    /// The next transmit is lent out, and so many octets of it are written, or all.
    Write(usize),
    /// What waits for one of two streams is dropped.
    Purge(u64),
  }

  fn use_of() -> impl Strategy<Value = Use> {
    prop_oneof![
      4 => prop_oneof![0usize..20, 90usize..100, 2_000usize..=TX_CAP].prop_map(Use::Send),
      2 => (1usize..=9).prop_map(Use::Data),
      5 => prop_oneof![Just(usize::MAX), 0usize..2_100].prop_map(Use::Write),
      1 => (0u64..2).prop_map(|n| Use::Purge(4 * n)),
    ]
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 4 } else { 256 }))]

    /// The octets that go in come out, in their order and each once, however full the ring
    /// is and wherever its storage has its front.
    #[test]
    fn the_ring_gives_what_it_was_given(
      uses in proptest::collection::vec(use_of(), 1..=(if cfg!(miri) { 20 } else { 80 })),
    ) {
      let mut ring = TxRing::new();
      let mut waits: VecDeque<(StreamId, Vec<u8>)> = VecDeque::new();
      let mut next = 0u8;
      for (at, one) in uses.into_iter().enumerate() {
        let id = StreamId::new(4 * (at as u64 % 2));
        match one {
          Use::Send(len) | Use::Data(len) => {
            let octets: Vec<u8> = (0..len)
              .map(|_| {
                next = next.wrapping_add(1);
                next
              })
              .collect();
            let fill = |out: &mut [u8]| {
              out
                .get_mut(..len)
                .ok_or(())?
                .copy_from_slice(&octets);
              Ok::<usize, ()>(len)
            };
            let kind = StreamKind::Existing(id);
            let room = ring.has_capacity(1);
            let (sent, body) = if let Use::Data(_) = one {
              let body = bytes::Bytes::from_static(b"body!");
              (ring.enqueue_data(kind, false, body, fill), &b"body!"[..])
            } else {
              (ring.enqueue(kind, false, fill), &b""[..])
            };
            prop_assert_eq!(sent.is_ok(), room);
            if room {
              waits.push_back((id, [octets.as_slice(), body].concat()));
            }
          }
          Use::Write(len) => {
            let lent = ring.poll().map(|t| (t.kind(), transmit_all_bytes(&t)));
            let Some((id, octets)) = waits.pop_front() else {
              prop_assert_eq!(lent, None);
              continue;
            };
            prop_assert_eq!(lent, Some((StreamKind::Existing(id), octets.clone())));
            let len = len.min(octets.len());
            ring.consume(len);
            let rest = octets.get(len..).expect("within the transmit").to_vec();
            if !rest.is_empty() {
              waits.push_front((id, rest));
            }
          }
          Use::Purge(id) => {
            let _ = ring.purge_stream(StreamId::new(id));
            waits.retain(|(of, _)| *of != StreamId::new(id));
          }
        }
        prop_assert_eq!(
          [0, 4].map(|id| ring.holds(StreamId::new(id))),
          [0, 4].map(|id| waits.iter().any(|(of, _)| *of == StreamId::new(id)))
        );
      }
      prop_assert!(ring.capacity() <= 2 * TX_N * TX_CAP);
    }
  }

  #[test]
  fn the_ring_takes_what_waits() {
    let mut ring = TxRing::new();
    assert_eq!(ring.capacity(), 0);
    for _ in 0..100 {
      for role in [StreamRole::ControlOut, StreamRole::QpackEncOut] {
        let sent = ring.enqueue_small(StreamKind::OpenUni(role), false, |out| {
          out.first_mut().map(|octet| *octet = 1).ok_or(())?;
          Ok::<usize, ()>(1)
        });
        assert!(sent.is_ok());
      }
      // One goes out before the next two come, so the front of the storage moves.
      assert!(ring.poll().is_some());
      ring.consume(1);
      assert!(ring.poll().is_some());
      ring.consume(1);
    }
    assert!(ring.capacity() <= 256, "{} octets", ring.capacity());
  }
}

#[test]
fn the_event_queue_holds_its_places() {
  let update = |id| {
    PriorityUpdate::for_request(
      StreamId::new(id),
      Priority::new(1, false).expect("an urgency"),
    )
  };
  for places in [1usize, 6, 8, 12] {
    let mut q = super::queue::EventQueue::new(places);
    // Twice, and the second time after a clear.
    for _ in 0..2 {
      for n in 0..places as u64 {
        assert!(!q.is_full(), "{places} places");
        q.push_priority_update(update(4 * n));
      }
      assert!(q.is_full(), "{places} places");
      // A lifecycle event always finds one.
      q.push_lifecycle(Event::Established);
      assert_eq!(q.pop_lifecycle(), Some(Event::Established));
      assert_eq!(q.pop(), Some(Event::PriorityUpdate(update(0))));
      q.clear();
      assert_eq!(q.pop(), None);
    }
  }
}

/// A captured transmit: owned bytes plus the routing metadata.
struct Captured {
  kind: StreamKind,
  bytes: Vec<u8>,
  fin: bool,
}

/// Pairs a client and server connection over a single shared stream-id space
/// (the same [`StreamId`] identifies a stream on both ends), routing transmits
/// between them and recording the observable outcomes.
///
/// Ids are QUIC stream IDs (RFC 9000 §2.1): a request stream is client-initiated
/// bidirectional (`4k`), the client's unidirectional streams are `2 + 4k`, and the
/// server's are `3 + 4k`.
struct Harness<Mo: Mode = Tunnel> {
  client: Connection<Client, Mo>,
  server: Connection<Server, Mo>,
  /// The next client-initiated unidirectional stream id (`2 + 4k`).
  next_client_uni: u64,
  /// The next server-initiated unidirectional stream id (`3 + 4k`).
  next_server_uni: u64,
  /// The next request stream id (client-initiated bidirectional, `4k`).
  next_request: u64,
  /// Request ids the client has registered, by opening them or by one provide.
  client_requests: std::collections::BTreeSet<u64>,
  /// Request ids the server has registered, each by one provide.
  server_requests: std::collections::BTreeSet<u64>,
  client_established: bool,
  server_established: bool,
  server_saw_request: bool,
  client_saw_response: bool,
  /// Set once the client has sent its CONNECT request via `open_with` (after the
  /// peer's SETTINGS arrived). The request is sent exactly once.
  client_opened: bool,
  /// Bytes the server received over the tunnel (DATA frames).
  server_rx: Vec<u8>,
  /// Bytes the client received over the tunnel (DATA frames).
  client_rx: Vec<u8>,
  /// Bytes the server received per request stream id (general DATA bodies).
  server_rx_by_id: std::collections::BTreeMap<u64, Vec<u8>>,
  /// Bytes the client received per request stream id (general DATA bodies).
  client_rx_by_id: std::collections::BTreeMap<u64, Vec<u8>>,
  /// Every request stream id the server observed as a `Frame::Request`, in order.
  server_request_ids: Vec<StreamId>,
  /// Set when the server observes a `Frame::Trailers` on any request stream.
  server_saw_trailers: bool,
  /// Every client response, in observation order, tagged `(interim, headers)` where
  /// `headers` is the decoded field section as `(name, value)` pairs. Populated by
  /// [`Harness::pump_collect_client_responses`].
  client_responses: Vec<(bool, Vec<(String, String)>)>,
  /// Whether `deliver` should record full client responses into `client_responses`
  /// (only the interim-precedes-final test needs the decoded headers).
  collect_client_responses: bool,
  /// The id assigned to the bidirectional request stream, once opened.
  request_id: Option<StreamId>,
  /// The identifier of the last `Event::GoAway` the client observed.
  client_goaway: Option<u64>,
  /// The identifier of the last `Event::GoAway` the server observed.
  server_goaway: Option<u64>,
}

/// Which peer a captured transmit is being delivered to.
#[derive(Clone, Copy)]
enum Side {
  Client,
  Server,
}

impl<Mo: Mode> Harness<Mo> {
  fn new() -> Self {
    Self {
      client: Connection::new(Limits::new()),
      server: Connection::new(Limits::new()),
      next_client_uni: 2,
      next_server_uni: 3,
      next_request: 0,
      client_requests: std::collections::BTreeSet::new(),
      server_requests: std::collections::BTreeSet::new(),
      client_established: false,
      server_established: false,
      server_saw_request: false,
      client_saw_response: false,
      client_opened: false,
      server_rx: Vec::new(),
      client_rx: Vec::new(),
      server_rx_by_id: std::collections::BTreeMap::new(),
      client_rx_by_id: std::collections::BTreeMap::new(),
      server_request_ids: Vec::new(),
      server_saw_trailers: false,
      client_responses: Vec::new(),
      collect_client_responses: false,
      request_id: None,
      client_goaway: None,
      server_goaway: None,
    }
  }

  /// Mints the next unidirectional stream id that `side` initiates.
  fn fresh_uni(&mut self, side: Side) -> StreamId {
    let next = match side {
      Side::Client => &mut self.next_client_uni,
      Side::Server => &mut self.next_server_uni,
    };
    let id = StreamId::new(*next);
    *next = next.wrapping_add(4);
    id
  }

  /// Mints the next request stream id.
  fn fresh_request(&mut self) -> StreamId {
    let id = StreamId::new(self.next_request);
    self.next_request = self.next_request.wrapping_add(4);
    id
  }

  /// Records that `side` has registered request stream `id`; returns whether this is
  /// the first time.
  fn note_request(&mut self, side: Side, id: StreamId) -> bool {
    match side {
      Side::Client => self.client_requests.insert(id.get()),
      Side::Server => self.server_requests.insert(id.get()),
    }
  }

  /// Drains every queued transmit from `from`, assigning ids to opened streams
  /// and delivering the bytes to the other peer.
  fn flush(&mut self, from: Side) {
    loop {
      // Capture one transmit (copying its bytes so the borrow ends).
      let captured = {
        let conn_tx = match from {
          Side::Client => self.client.poll_transmit(),
          Side::Server => self.server.poll_transmit(),
        };
        match conn_tx {
          None => break,
          Some(t) => {
            // A DATA transmit is vectored (`[frame-header, body]`); concatenate the
            // segments so the receiver sees the framed DATA as on the wire. Every
            // other transmit is single-segment, so this is just its one slice.
            let mut bytes = Vec::new();
            for seg in t.segments() {
              bytes.extend_from_slice(seg);
            }
            Captured {
              kind: t.kind(),
              bytes,
              fin: t.fin(),
            }
          }
        }
      };
      self.route(from, captured);
    }
  }

  /// Routes one captured transmit: resolve/assign its stream id, register the
  /// stream on the relevant side(s), then deliver the bytes to the peer.
  fn route(&mut self, from: Side, cap: Captured) {
    let to = match from {
      Side::Client => Side::Server,
      Side::Server => Side::Client,
    };
    let id = match cap.kind {
      StreamKind::Existing(id) => {
        // `Existing(id)` targets a bidi request stream (HEADERS / DATA / FIN) — except
        // a GOAWAY, which goes on the sender's own control stream after its SETTINGS
        // and is delivered as control bytes, registering nothing. The general
        // `open_request` enqueues its request HEADERS on a driver-minted id without an
        // `OpenRequest` round-trip, so the receiving peer learns of the new inbound
        // bidi stream out of band. Model that as a driver does: the `to` side is
        // provided the id once, on the first transmit that reaches it, and the side
        // that sent on the id is never provided it.
        let on_control = match from {
          Side::Client => self.client.role_of(id) == Some(StreamRole::ControlOut),
          Side::Server => self.server.role_of(id) == Some(StreamRole::ControlOut),
        };
        if !on_control {
          self.note_request(from, id);
          if self.note_request(to, id) {
            self.provide(to, StreamRole::Request, id);
          }
        }
        id
      }
      StreamKind::OpenUni(role) => {
        let id = self.fresh_uni(from);
        // The opener records its own outbound uni stream's id↔role.
        self.provide(from, role, id);
        id
      }
      StreamKind::OpenRequest => {
        let id = self.fresh_request();
        // Both ends register the bidi request stream (the driver registers the
        // inbound request when the peer opens it).
        self.provide(from, StreamRole::Request, id);
        self.provide(to, StreamRole::Request, id);
        self.note_request(from, id);
        self.note_request(to, id);
        self.request_id = Some(id);
        id
      }
      StreamKind::ResetStream { id, code } => {
        // A `RESET_STREAM` abort carries no bytes: the driver issues a QUIC stream
        // reset, which the peer observes as `handle_stream_reset`. Deliver that and
        // stop (there is nothing to `deliver`).
        match to {
          Side::Client => self.client.handle_stream_reset(id, code),
          Side::Server => self.server.handle_stream_reset(id, code),
        }
        self.drain_events();
        return;
      }
      StreamKind::StopSending { .. } => {
        // A `STOP_SENDING` asks the peer to stop its sending half. The tests of this
        // harness end there; what it does to the peer has tests of its own (`halves`).
        return;
      }
    };
    // FIN carries no bytes for this harness; the request FSM models FIN via its
    // own `fin()`, which these tests do not exercise.
    let _ = cap.fin;
    self.deliver(to, id, &cap.bytes);
    self.drain_events();
  }

  fn provide(&mut self, side: Side, role: StreamRole, id: StreamId) {
    let _ = match side {
      Side::Client => self.client.provide_stream(role, id),
      Side::Server => self.server.provide_stream(role, id),
    };
  }

  /// Delivers `bytes` to `side`'s connection on stream `id`, draining the frames.
  fn deliver(&mut self, side: Side, id: StreamId, bytes: &[u8]) {
    let mut scratch = std::vec![0u8; 2048];
    match side {
      Side::Server => {
        let mut frames = self
          .server
          .handle_stream(id, bytes, &mut scratch)
          .expect("server handle_stream");
        while let Some(frame) = frames.next().expect("server frame") {
          match frame {
            Frame::Request(mut hs) => {
              self.server_saw_request = true;
              self.server_request_ids.push(id);
              // Drain the header set so its borrow is consumed.
              while hs.next().expect("req header").is_some() {}
            }
            Frame::HeadersTooLarge => panic!("the server's limits are the default ones"),
            Frame::Trailers(mut hs) => {
              self.server_saw_trailers = true;
              while hs.next().expect("req trailer").is_some() {}
            }
            Frame::Response { .. } | Frame::PushPromise(_) => {
              panic!("server received a Response or PushPromise")
            }
            Frame::Data(chunk) => {
              let chunk = chunk.payload();
              self.server_rx.extend_from_slice(chunk);
              self
                .server_rx_by_id
                .entry(id.get())
                .or_default()
                .extend_from_slice(chunk);
            }
          }
        }
      }
      Side::Client => {
        let mut frames = self
          .client
          .handle_stream(id, bytes, &mut scratch)
          .expect("client handle_stream");
        while let Some(frame) = frames.next().expect("client frame") {
          match frame {
            Frame::Response {
              interim,
              mut headers,
            } => {
              if !interim {
                self.client_saw_response = true;
              }
              if self.collect_client_responses {
                let mut pairs = Vec::new();
                while let Some(p) = headers.next().expect("resp header") {
                  pairs.push((
                    p.name().to_string(),
                    std::string::String::from_utf8_lossy(p.value()).into_owned(),
                  ));
                }
                self.client_responses.push((interim, pairs));
              } else {
                while headers.next().expect("resp header").is_some() {}
              }
            }
            Frame::Trailers(mut hs) => while hs.next().expect("resp trailer").is_some() {},
            Frame::Request(_) => panic!("client received a Request"),
            Frame::HeadersTooLarge => panic!("the client's limits are the default ones"),
            Frame::PushPromise(mut pp) => {
              while pp
                .headers_mut()
                .next()
                .expect("push promise header")
                .is_some()
              {}
            }
            Frame::Data(chunk) => {
              let chunk = chunk.payload();
              self.client_rx.extend_from_slice(chunk);
              self
                .client_rx_by_id
                .entry(id.get())
                .or_default()
                .extend_from_slice(chunk);
            }
          }
        }
      }
    }
  }

  /// Drains both sides' event queues, recording `Established` and `GoAway`.
  fn drain_events(&mut self) {
    while let Some(ev) = self.client.poll_event() {
      match ev {
        Event::Established => self.client_established = true,
        Event::GoAway(id) => self.client_goaway = Some(id),
        _ => {}
      }
    }
    while let Some(ev) = self.server.poll_event() {
      match ev {
        Event::Established => self.server_established = true,
        Event::GoAway(id) => self.server_goaway = Some(id),
        _ => {}
      }
    }
  }

  /// Pumps both directions once (client→server, then server→client).
  fn pump(&mut self) {
    self.flush(Side::Client);
    self.flush(Side::Server);
    self.drain_events();
  }

  /// `start()`s both roles and pumps until BOTH have decoded the peer's SETTINGS, so
  /// either direction can send HEADERS. Unlike [`run_until_established`] this opens no
  /// stream — the general tests drive `open_request` / `send_response` themselves.
  fn exchange_settings(&mut self) {
    self.client.start().expect("client start");
    self.server.start().expect("server start");
    for _ in 0..16 {
      self.pump();
      if self.client.peer_settings().is_some() && self.server.peer_settings().is_some() {
        return;
      }
    }
    panic!("peer SETTINGS never exchanged");
  }

  /// Pumps both directions with full client-response capture enabled, recording every
  /// `Frame::Response` the client observes into `client_responses` as
  /// `(interim, headers)`.
  fn pump_collect_client_responses(&mut self) {
    self.collect_client_responses = true;
    self.pump();
    self.collect_client_responses = false;
  }

  /// The bytes the server received on request stream `id` (general DATA body).
  fn server_rx_for(&self, id: StreamId) -> &[u8] {
    self
      .server_rx_by_id
      .get(&id.get())
      .map_or(&[][..], Vec::as_slice)
  }

  /// The bytes the client received on request stream `id` (general DATA body).
  fn client_rx_for(&self, id: StreamId) -> &[u8] {
    self
      .client_rx_by_id
      .get(&id.get())
      .map_or(&[][..], Vec::as_slice)
  }
}

impl Harness<Tunnel> {
  /// Drives the full new client flow to Established on both sides:
  ///
  /// 1. `start()` both roles (control + QPACK setup).
  /// 2. Pump both directions; once the client has received the peer's SETTINGS
  ///    (`peer_settings().is_some()`) advertising Extended CONNECT, call
  ///    `open_with` exactly once to send the CONNECT request.
  /// 3. When the server sees the CONNECT HEADERS, call `accept_with`.
  ///
  /// Fails the test if it does not converge within a bounded number of rounds.
  fn run_until_established(&mut self) {
    self.client.start().expect("client start");
    self.server.start().expect("server start");
    for _ in 0..16 {
      self.pump();
      // Once the peer's SETTINGS (opt-in) have arrived, send the CONNECT request.
      if !self.client_opened
        && self
          .client
          .peer_settings()
          .is_some_and(|s| s.enable_connect_protocol())
      {
        self
          .client
          .open_with(&CONNECT_REQUEST[..])
          .expect("open_with");
        self.client_opened = true;
      }
      // When the server has seen the request but not yet accepted, accept it.
      // WouldBlock (a full ring) means "retry on the next pump"; any
      // other error fails the test.
      if self.server_saw_request && !self.server_established {
        match self.server.accept_with(&RESPONSE[..]) {
          Ok(()) => {}
          Err(Error::WouldBlock) => {}
          Err(e) => panic!("accept_with failed: {e:?}"),
        }
      }
      if self.client_established && self.server_established {
        return;
      }
    }
    panic!(
      "did not establish: client_established={} server_established={} server_saw_request={} client_opened={}",
      self.client_established, self.server_established, self.server_saw_request, self.client_opened
    );
  }
}

impl Harness<General> {
  /// Brings up a GENERAL (non-CONNECT) request/response exchange to its final response
  /// on `id`: exchange SETTINGS, `open_request` a GET on `id`, then `send_response` a
  /// final 200. After this both the request and the final response have been observed,
  /// so DATA bodies flow in both directions. Returns the id it opened on.
  fn establish_general_get(&mut self, id: StreamId) -> StreamId {
    self.exchange_settings();
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "x"),
    ];
    self.client.open_request(id, get).expect("open_request");
    self.pump();
    let resp: &[(&str, &str)] = &[(":status", "200")];
    self
      .server
      .send_response(id, resp, true)
      .expect("send_response final");
    self.pump();
    id
  }
}

#[test]
fn client_server_connect_then_tunnel() {
  let mut h = Harness::new();
  h.run_until_established();
  assert!(h.client_established && h.server_established);
  assert!(h.server_saw_request);
  assert!(h.client_saw_response);
  h.client.send_data(b"ping").unwrap();
  h.pump();
  assert_eq!(h.server_rx.as_slice(), b"ping");
}

#[test]
fn connect_tunnel_is_specialization_of_general_stream() {
  // A full CONNECT establish leaves exactly one stream in the store, named by the
  // tunnel-slot pointer; tunnel send_data routes through the general per-id DATA path.
  let mut h = Harness::new();
  h.run_until_established();
  let id = h.request_id.expect("request id");
  // Exactly one stream on each side, and it is the one named by the tunnel-slot
  // pointer (`tunnel_id`): the CONNECT tunnel IS the general per-id stream, not a
  // separate channel.
  assert_eq!(h.client.streams.len(), 1, "tunnel is the one client stream");
  assert_eq!(h.server.streams.len(), 1, "tunnel is the one server stream");
  // Both sides point `tunnel_id` at that single stream (the client via `open_with`, the
  // server via `accept_with`): on the `Tunnel` marker it is the tunnel-slot pointer that
  // scopes errors connection-fatal and drove the connection-wide `Event::Established`.
  assert_eq!(
    h.client.tunnel_id,
    Some(id),
    "client tunnel_id names the tunnel stream"
  );
  assert_eq!(
    h.server.tunnel_id,
    Some(id),
    "server tunnel_id names the tunnel stream"
  );
  // Tunnel send_data works and the byte reaches the server: it shares the general per-id
  // DATA enqueue (`enqueue_data_on`), so the DATA frame travels the SAME per-id path the
  // general body tests exercise.
  h.client.send_data(b"tunneled").expect("tunnel send_data");
  h.pump();
  assert_eq!(h.server_rx, b"tunneled");
}

#[test]
fn general_request_response_headers_roundtrip() {
  // Client opens a normal GET; server sees Frame::Request, sends a final 200.
  let mut h = Harness::new();
  h.client.start().expect("c start");
  h.server.start().expect("s start");
  // Exchange SETTINGS so both directions can send HEADERS.
  for _ in 0..8 {
    h.pump();
    if h.client.peer_settings().is_some() && h.server.peer_settings().is_some() {
      break;
    }
  }
  // Client opens a GET request on a driver-minted bidi id (general API).
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  h.client.open_request(id, get).expect("open_request");
  h.pump();
  assert!(h.server_saw_request, "server must observe Frame::Request");
  // Server responds 200 final on the same id (general API).
  let resp: &[(&str, &str)] = &[(":status", "200")];
  h.server
    .send_response(id, resp, true)
    .expect("send_response");
  h.pump();
  assert!(
    h.client_saw_response,
    "client must observe Frame::Response{{interim:false}}"
  );
}

#[test]
fn request_body_and_response_body_flow_both_directions() {
  let mut h = Harness::new();
  // SETTINGS + open GET on a driver-minted id + 200 final; returns the id.
  let id = h.establish_general_get(StreamId::new(0));
  // Client sends a request body chunk AFTER the request headers.
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"ping"))
    .expect("client body");
  h.pump();
  assert_eq!(h.server_rx, b"ping");
  // Server sends a response body chunk.
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"pong"))
    .expect("server body");
  h.pump();
  assert_eq!(h.client_rx, b"pong");
}

#[test]
fn send_data_zero_copy_vectored_output() {
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  // `send_data_on` takes `impl Into<DataBuf>` (`Bytes`). Zero-copy: the body slice in
  // the transmit points into the held buffer.
  let body = bytes::Bytes::from_static(b"hello world");
  h.client.send_data_on(id, body).expect("send");
  // The transmit is vectored: segment 0 = DATA frame header, segment 1 = body.
  let t = h.client.poll_transmit().expect("transmit");
  let segs = t.segments();
  assert_eq!(segs.len(), 2);
  assert!(!segs[0].is_empty(), "frame header segment");
  assert_eq!(segs[1], b"hello world", "body segment (zero-copy)");
}

#[test]
fn partial_write_resumes_from_offset() {
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"abcdef"))
    .unwrap();
  // First poll: full vector. Simulate the driver writing only 2 total bytes.
  let total = h.client.poll_transmit().expect("t").len();
  assert!(total > 2);
  h.client.consume_transmit(2);
  // Next poll resumes: the same transmit, fewer remaining bytes.
  let remaining = h.client.poll_transmit().expect("t2").len();
  assert_eq!(remaining, total - 2);
  // Finish writing it.
  h.client.consume_transmit(remaining);
  assert!(h.client.poll_transmit().is_none());
}

#[test]
fn partial_write_then_poll_without_consume_advances() {
  // Regression: after a partial `consume` re-yields the remainder, a NEXT poll with NO
  // intervening `consume` means "the remainder was fully written, advance" (the
  // poll-advances model) — it must NOT re-yield the same remainder again. Before the
  // fix, `consume_seen` stayed set on the re-yielded remainder, so the ring looped on
  // the same bytes forever.
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"abcdef"))
    .unwrap();
  // Poll the full transmit, then report a partial write of 2 bytes.
  let total = h.client.poll_transmit().expect("t").len();
  assert!(total > 2);
  h.client.consume_transmit(2);
  // Poll re-yields the remainder once.
  let remaining = h.client.poll_transmit().expect("t2").len();
  assert_eq!(remaining, total - 2);
  // The driver wrote the remainder fully and re-polls WITHOUT a consume: this must
  // advance (the transmit is done), not re-yield the same remainder.
  assert!(
    h.client.poll_transmit().is_none(),
    "a poll with no consume after re-yielding the remainder must advance, not duplicate"
  );
}

#[test]
fn partial_write_two_steps_then_advance_no_duplicate() {
  // Two partial writes in a row each re-yield exactly the un-written tail (no
  // duplication between them), and once fully written a poll-without-consume advances.
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"abcdef"))
    .unwrap();
  let total = h.client.poll_transmit().expect("t").len();
  assert!(total > 4, "need room for two partial steps");
  // Step 1: write 1 byte, re-poll → remainder shrinks by exactly 1.
  h.client.consume_transmit(1);
  let after1 = h.client.poll_transmit().expect("t after 1").len();
  assert_eq!(
    after1,
    total - 1,
    "first re-yield drops exactly the written byte"
  );
  // Step 2: write 1 more byte, re-poll → remainder shrinks by exactly 1 again (not
  // reset, not duplicated).
  h.client.consume_transmit(1);
  let after2 = h.client.poll_transmit().expect("t after 2").len();
  assert_eq!(
    after2,
    total - 2,
    "second re-yield drops exactly one more byte"
  );
  // Now write the rest, then re-poll WITHOUT consume → advance.
  h.client.consume_transmit(after2);
  assert!(
    h.client.poll_transmit().is_none(),
    "the transmit is fully written; a bare poll advances to None"
  );
}

#[test]
fn partial_write_mid_body_yields_only_remaining_body() {
  // A partial write that has fully written the frame header resumes mid-body: the
  // next poll's header segment is empty and the body segment is the unwritten tail.
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"abcdef"))
    .unwrap();
  let first = h.client.poll_transmit().expect("t");
  let header_len = first.segments().first().map(|s| s.len()).expect("header");
  let total = first.len();
  // Consume the whole header plus the first body byte.
  h.client.consume_transmit(header_len + 1);
  let t2 = h.client.poll_transmit().expect("t2");
  assert_eq!(t2.len(), total - header_len - 1);
  let segs = t2.segments();
  assert_eq!(segs.len(), 2, "still a vectored DATA transmit");
  assert!(segs[0].is_empty(), "header fully written");
  assert_eq!(segs[1], b"bcdef", "only the unwritten body tail remains");
}

#[test]
fn interim_1xx_precedes_final_response() {
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  // Server sends 103 interim (last=false), then 200 final (last=true).
  h.server
    .send_response(id, &[(":status", "103")][..], false)
    .unwrap();
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .unwrap();
  // Collect every response frame the client observes, tagging interim.
  h.pump_collect_client_responses();
  assert_eq!(
    h.client_responses,
    std::vec![
      (true, std::vec![(":status".to_string(), "103".to_string())]),
      (false, std::vec![(":status".to_string(), "200".to_string())])
    ]
  );
}

#[test]
fn dropped_interim_does_not_abandon_later_final_still_establishes() {
  // Regression: a CLIENT that receives ONLY an interim 1xx in one `handle_stream` and
  // DROPS the iterator without pulling it must NOT permanently abandon the stream — an
  // interim is optional and does NOT complete the leading message, so a LATER final
  // response must still be observable and establish the stream.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  // Deliver ONLY an interim 100 response, dropped without pulling (the drain validates it).
  let interim = request_headers_frame(&[(":status", "100")][..]);
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = h
      .client
      .handle_stream(id, &interim, &mut scratch)
      .expect("builds iterator");
    // Drop WITHOUT pulling: an interim alone must not abandon the stream.
  }
  assert!(
    !h.client.is_failed(),
    "an unobserved interim is not a protocol violation"
  );
  // A LATER read carrying the FINAL response HEADERS coalesced with a DATA frame: if the
  // stream were wrongly abandoned, this read would route to the validation-only path and
  // surface NOTHING (and the premature-DATA gate would even fail the connection, since an
  // abandoned stream never establishes). Correctly, the final response surfaces and
  // establishes the per-stream entry, so the following DATA surfaces as `Frame::Data`.
  let mut tail = request_headers_frame(&[(":status", "200")][..]);
  tail.extend_from_slice(&request_data_frame(b"resp-body"));
  h.deliver(Side::Client, id, &tail);
  assert!(
    h.client_saw_response,
    "the later FINAL response must still be observable after a dropped interim"
  );
  assert!(
    !h.client.is_failed(),
    "the final response establishes the stream, so the coalesced DATA is NOT premature"
  );
  assert_eq!(
    h.client_rx_for(id),
    b"resp-body",
    "DATA flows on the now-established stream after the dropped interim"
  );
}

#[test]
fn trailers_after_body_both_directions() {
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"x"))
    .unwrap();
  h.client
    .send_trailers(id, &[("x-checksum", "abc")][..])
    .unwrap();
  h.pump();
  assert!(h.server_saw_trailers, "server observes Frame::Trailers");
}

#[test]
fn incomplete_message_fin_before_headers_is_error() {
  let mut s = Connection::<Server>::new(Limits::new());
  s.start().unwrap();
  let id = StreamId::new(0);
  s.provide_stream(StreamRole::Request, id);
  let _ = s.handle_stream_fin(id); // FIN before any HEADERS
  assert!(matches!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::RequestIncomplete))
  ));
}

// The `General`-marker contrast to the tunnel-default test above: a GENERAL HTTP/3
// server that receives a MALFORMED request (FIN before any HEADERS) BEFORE it has
// responded scopes the error PER-STREAM (RFC 9114 §4.1.2) rather than failing the
// whole connection — the type-state `General` connection's per-stream error scope. The
// offending stream is reset (`RESET_STREAM`) and freed, the connection survives (no
// `Event::ConnError`, `!is_failed()`), and a SECOND concurrent general request stream
// stays fully usable end to end. On the default `Tunnel` marker the same
// FIN-before-HEADERS is connection-fatal
// (`incomplete_message_fin_before_headers_is_error`, above).
#[test]
fn general_mode_malformed_request_before_response_resets_alone() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let id_a = StreamId::new(0);
  let id_b = StreamId::new(4);
  // Stream A: registered on the server but kept HEADERS-less — the malformed stream.
  // (Registered directly so no valid HEADERS ever arrive on it, unlike B below.)
  h.server.provide_stream(StreamRole::Request, id_a);
  assert!(
    !h.server.stream_is_gone(id_a),
    "stream A is registered before the FIN"
  );
  // Stream B: a real concurrent general request the client opens, the server observes,
  // and (below) responds to end to end.
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id_b, get).unwrap();
  h.pump();
  assert_eq!(
    h.server_request_ids,
    std::vec![id_b],
    "the server observed B's request"
  );
  // Drain any transmits queued so far (the SETTINGS setup) so the only transmit left
  // after the malformed FIN is A's stream-scoped reset.
  while h.server.poll_transmit().is_some() {}
  // Stream A is now malformed BEFORE the server responds: a FIN before ANY HEADERS
  // (`RequestIncomplete`) — exactly the scenario the tunnel-default test treats as
  // connection-fatal. In general mode this is stream-scoped, not connection-fatal.
  let _ = h.server.handle_stream_fin(id_a);
  // The connection is NOT failed and surfaces NO terminal `ConnError`.
  assert!(
    !h.server.is_failed(),
    "a malformed pre-response request must NOT fail a general-mode connection"
  );
  assert!(
    !matches!(h.server.poll_event(), Some(Event::ConnError(_))),
    "no connection error is surfaced for a stream-scoped reset"
  );
  // A `RESET_STREAM` for stream A is enqueued and A's slot freed. Copy the transmit's
  // facts out so its borrow of the server ends before the `stream_is_gone` read below.
  let (kind, empty, no_fin) = {
    let t = h.server.poll_transmit().expect("a reset transmit for A");
    (t.kind(), t.bytes().is_empty(), !t.fin())
  };
  assert!(
    matches!(kind, StreamKind::ResetStream { id, code }
      if id == id_a && code == H3Error::RequestIncomplete.code()),
    "a RESET_STREAM(RequestIncomplete) for stream A is enqueued, got {kind:?}"
  );
  assert!(empty, "a RESET_STREAM carries no bytes");
  assert!(no_fin, "a RESET_STREAM is not a FIN");
  assert!(h.server.stream_is_gone(id_a), "the reset stream A is freed");
  // Stream B is fully usable end to end: the server responds, and the client receives a
  // body the server sends on B — proving the connection survived A's stream-scoped reset.
  h.server
    .send_response(id_b, &[(":status", "200")][..], true)
    .expect("send_response on the surviving stream B");
  h.server
    .send_data_on(id_b, bytes::Bytes::from_static(b"still-ok"))
    .expect("server body on B");
  h.pump();
  assert_eq!(
    h.client_rx_for(id_b),
    b"still-ok",
    "stream B works end to end after A's stream-scoped reset"
  );
  assert!(
    !h.server.is_failed() && !h.client.is_failed(),
    "neither side failed"
  );
}

#[test]
fn general_client_final_response_establishes_per_stream_without_connection_event() {
  // A GENERAL client stream's FINAL response sets up `Frame::Data` flow (the per-stream
  // entry is `established`) but emits NO connection `Event::Established` and does NOT flip
  // the connection to `Phase::Open` — events are connection-scoped only (RFC 9114 §2), and
  // a general request stream is not the connection-scoped CONNECT tunnel. (The tunnel
  // keeps `Event::Established` + `Open`; see `client_server_connect_then_tunnel`.)
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  // No connection-level establish for a general stream.
  assert!(
    !h.client_established,
    "a general client final response must NOT emit Event::Established"
  );
  assert!(
    !h.client.is_established(),
    "a general stream must NOT flip the connection to Open"
  );
  // Yet the per-stream entry IS established: DATA flows both ways.
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"req-body"))
    .expect("client body");
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"resp-body"))
    .expect("server body");
  h.pump();
  assert_eq!(h.server_rx, b"req-body");
  assert_eq!(h.client_rx, b"resp-body");
}

// Two concurrent request streams (distinct driver-minted ids) exchange interleaved
// frames with per-stream body isolation — the whole point of Phase 0 (#15). The
// per-stream RESET isolation half (a non-tunnel reset is stream-scoped) lives in the
// sibling test below.
#[test]
fn two_concurrent_request_streams_are_isolated() {
  let mut h = Harness::new();
  h.exchange_settings();
  let id_a = StreamId::new(0);
  let id_b = StreamId::new(4);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  // Open both request streams concurrently (distinct ids => distinct slots).
  h.client.open_request(id_a, get).unwrap();
  h.client.open_request(id_b, get).unwrap();
  h.pump();
  // Server saw two independent Frame::Request streams.
  assert_eq!(h.server_request_ids, std::vec![id_a, id_b]);
  // Interleave: respond on A, respond on B, body on A, body on B, in mixed order.
  h.server
    .send_response(id_a, &[(":status", "200")][..], true)
    .unwrap();
  h.server
    .send_response(id_b, &[(":status", "200")][..], true)
    .unwrap();
  h.client
    .send_data_on(id_a, bytes::Bytes::from_static(b"a-body"))
    .unwrap();
  h.client
    .send_data_on(id_b, bytes::Bytes::from_static(b"b-body"))
    .unwrap();
  h.pump();
  assert_eq!(h.server_rx_for(id_a), b"a-body");
  assert_eq!(h.server_rx_for(id_b), b"b-body");
  // Both streams remain usable: a trailing server→client body on each lands on the
  // right stream, proving per-stream isolation of the DATA path.
  h.server
    .send_data_on(id_a, bytes::Bytes::from_static(b"a-tail"))
    .unwrap();
  h.server
    .send_data_on(id_b, bytes::Bytes::from_static(b"b-tail"))
    .unwrap();
  h.pump();
  assert_eq!(h.client_rx_for(id_a), b"a-tail");
  assert_eq!(h.client_rx_for(id_b), b"b-tail");
  // Neither stream's traffic leaked into the connection-scoped tunnel buffers as the
  // sole occupant (each id has its own per-id buffer).
  assert!(!h.client.is_failed() && !h.server.is_failed());
}

// The per-stream RESET-isolation half of the concurrent-streams scenario: a real
// per-stream `reset_stream` for a non-tunnel stream is stream-scoped (not
// connection-fatal) and frees only the reset stream's slot, leaving the connection and
// every other stream live.
#[test]
fn two_concurrent_request_streams_reset_is_isolated() {
  let mut h = Harness::new();
  h.exchange_settings();
  let id_a = StreamId::new(0);
  let id_b = StreamId::new(4);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id_a, get).unwrap();
  h.client.open_request(id_b, get).unwrap();
  h.pump();
  h.server
    .send_response(id_a, &[(":status", "200")][..], true)
    .unwrap();
  h.server
    .send_response(id_b, &[(":status", "200")][..], true)
    .unwrap();
  h.pump();
  // Reset stream A only (non-tunnel => stream-scoped). The connection and stream B
  // survive: B still carries a trailing exchange end to end.
  h.client.reset_stream(id_a, 0x010c); // H3_REQUEST_CANCELLED (raw u64 code)
  h.pump();
  assert!(
    !h.client.is_failed() && !h.server.is_failed(),
    "connection survives a per-stream reset"
  );
  assert!(h.server.stream_is_gone(id_a), "reset stream A is freed");
  h.server
    .send_data_on(id_b, bytes::Bytes::from_static(b"still-ok"))
    .unwrap();
  h.pump();
  assert_eq!(
    h.client_rx_for(id_b),
    b"still-ok",
    "stream B is undisturbed by A's reset"
  );
}

// A malformed RESPONSE on a GENERAL client stream is a STREAM error (RFC 9114 §4.1.2),
// not connection-fatal: `Frames::next` surfaces the `MessageError`, the connection is
// NOT failed, a `RESET_STREAM` for that stream is enqueued, the stream's slot is freed,
// and a concurrent general stream keeps working. This is the lazy-carrier
// (`fail_or_reset` → `pending_resets` → `reconcile_pending_resets`) path, distinct from the
// driver-requested `reset_stream` above. The client `open_request` stream is
// unambiguously non-tunnel (vs `open_with`'s tunnel), so the scope is clear.
#[test]
fn malformed_response_on_general_client_stream_resets_alone() {
  let mut h = Harness::new();
  h.exchange_settings();
  let id_a = StreamId::new(0);
  let id_b = StreamId::new(4);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id_a, get).unwrap();
  h.client.open_request(id_b, get).unwrap();
  h.pump();
  // Stream B gets a valid final 200 (established end to end).
  h.server
    .send_response(id_b, &[(":status", "200")][..], true)
    .unwrap();
  h.pump();
  // Feed a MALFORMED response on stream A straight to the client: a HEADERS section with
  // NO `:status` (it cannot be tagged interim/final) is a malformed message.
  let bad = request_headers_frame(&[("x", "y")][..]);
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id_a, &bad, &mut scratch)
      .expect("handle_stream builds the iterator");
    // The stream-scoped error surfaces to the driver as `MessageError`...
    assert_eq!(frames.next().err(), Some(H3Error::MessageError));
    // ...and the connection is NOT failed (a stream error is not connection-fatal).
    drop(frames);
  }
  assert!(
    !h.client.is_failed(),
    "a malformed response on a general stream must NOT fail the connection"
  );
  // The pending reset materializes on the next API entry: a `RESET_STREAM` transmit for
  // A is emitted and A's slot is freed. Copy the transmit's facts out so its borrow of
  // the client ends before the `stream_is_gone` read below.
  let (kind, empty, no_fin) = {
    let t = h.client.poll_transmit().expect("a reset transmit");
    (t.kind(), t.bytes().is_empty(), !t.fin())
  };
  assert!(
    matches!(kind, StreamKind::ResetStream { id, code }
      if id == id_a && code == H3Error::MessageError.code()),
    "a RESET_STREAM(MessageError) for stream A is enqueued"
  );
  assert!(empty, "a RESET_STREAM carries no bytes");
  assert!(no_fin, "a RESET_STREAM is not a FIN");
  assert!(h.client.stream_is_gone(id_a), "reset stream A is freed");
  // Stream B is undisturbed: a trailing server body lands on it end to end.
  h.server
    .send_data_on(id_b, bytes::Bytes::from_static(b"still-ok"))
    .unwrap();
  h.pump();
  assert_eq!(
    h.client_rx_for(id_b),
    b"still-ok",
    "stream B is undisturbed by A's stream-scoped reset"
  );
}

// ── NON-first HEADERS sections (interim / trailers) are validated + error-routed
//    identically on the live (`Frames::next`) and DROP-drain (`drain_for_errors`) paths,
//    through the ONE shared `accept_headers_section`. The recv FSM eager-validates only
//    the FIRST section; a malformed non-first section materializes a ConnError on a tunnel
//    stream and a RESET_STREAM on a general one, on BOTH paths.

/// Drives a general client stream `id` to its final 200 response, then feeds it a valid
/// DATA frame (advancing the recv FSM to `Phase::Body`) followed by `trailing` raw
/// bytes, returning the harness positioned to pull/drop the resulting `Frames`. The DATA
/// is consumed first (the stream is established), so `trailing` parses as a `Trailers`
/// section — the NON-first section the FSM defers.
fn general_client_with_trailing(id: StreamId, trailing: &[u8]) -> (Harness<General>, Vec<u8>) {
  let mut h = Harness::new();
  h.establish_general_get(id);
  let mut bytes = data_frame(b"body");
  bytes.extend_from_slice(trailing);
  (h, bytes)
}

#[test]
fn live_qpack_malformed_trailers_on_general_stream_fails_connection() {
  // RFC 9204 §4.5.1 / §7.4: a peer QPACK decompression violation (here a non-zero
  // Required Insert Count) is a connection error (QPACK_DECOMPRESSION_FAILED), not a
  // silent `Err` or per-stream reset, even on a general stream.
  let id = StreamId::new(0);
  let (mut h, bytes) =
    general_client_with_trailing(id, &headers_frame_from_qpack(&MALFORMED_QPACK_PREFIX));
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    // The valid DATA frame yields first, then the malformed trailers surfaces its error.
    let mut saw_data = false;
    let err = loop {
      match frames.next() {
        Ok(Some(Frame::Data(_))) => saw_data = true,
        Ok(Some(_)) => panic!("only DATA then the trailers error"),
        Ok(None) => panic!("the malformed trailers must surface an error, not Ok(None)"),
        Err(e) => break e,
      }
    };
    assert!(
      saw_data,
      "the leading DATA frame is delivered before the trailers error"
    );
    assert_eq!(
      err,
      H3Error::QpackDecompressionFailed,
      "the malformed trailers decode error"
    );
    drop(frames);
  }
  assert!(
    h.client.is_failed(),
    "peer QPACK decompression failure on trailers is connection-fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(h.client.poll_transmit().is_none());
}

#[test]
fn drop_qpack_malformed_trailers_on_general_stream_fails_like_next() {
  // The SAME malformed trailers, but the driver DROPS `Frames` without consuming the
  // section, classifies identically to the live path — connection-fatal.
  let id = StreamId::new(0);
  let (mut h, bytes) =
    general_client_with_trailing(id, &headers_frame_from_qpack(&MALFORMED_QPACK_PREFIX));
  let mut scratch = std::vec![0u8; 2048];
  {
    // Build the iterator and DROP it without a single pull (the drop-drain runs).
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    h.client.is_failed(),
    "drop path: peer QPACK error is connection-fatal like next"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(h.client.poll_transmit().is_none());
}

#[test]
fn drop_semantic_malformed_trailers_on_general_stream_resets_like_next() {
  // SEMANTIC half: a trailers section that DECODES fine but carries a forbidden `:status`
  // pseudo-header (RFC 9114 §4.3) is rejected by the shared validator on the DROP path
  // too. MessageError → a stream-scoped reset; the connection survives.
  let id = StreamId::new(0);
  let (mut h, bytes) = general_client_with_trailing(id, &trailers_frame_with_pseudo_header());
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    !h.client.is_failed(),
    "a semantically-malformed trailers is not connection-fatal"
  );
  let kind = h
    .client
    .poll_transmit()
    .expect("a reset transmit materializes on drop")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code } if rid == id && code == H3Error::MessageError.code()),
    "the semantic trailers violation resets the stream on the drop path"
  );
}

/// Establishes a CONNECT tunnel, then builds `[DATA frame][trailing]` to feed the tunnel
/// client. The tunnel is established, so the DATA is delivered and `trailing` parses as a
/// `Trailers` section. Returns the tunnel request id and the bytes.
fn tunnel_client_with_trailing(h: &mut Harness, trailing: &[u8]) -> (StreamId, Vec<u8>) {
  h.run_until_established();
  let id = h.request_id.expect("tunnel request id");
  let mut bytes = data_frame(b"body");
  bytes.extend_from_slice(trailing);
  (id, bytes)
}

#[test]
fn live_qpack_malformed_trailers_on_tunnel_is_conn_error_not_silent() {
  // RFC 9114 §4.4 / §7.2.2: once a CONNECT tunnel is open (2xx final
  // response received), any further HEADERS frame is forbidden on the tunnel
  // stream and fails the connection immediately with H3_FRAME_UNEXPECTED.
  let mut h = Harness::new();
  let (id, bytes) =
    tunnel_client_with_trailing(&mut h, &headers_frame_from_qpack(&MALFORMED_QPACK_PREFIX));
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    let err = loop {
      match frames.next() {
        Ok(Some(Frame::Data(_))) => {}
        Ok(Some(_)) => panic!("only DATA then the forbidden HEADERS error"),
        Ok(None) => panic!("the forbidden HEADERS must surface an error, not Ok(None)"),
        Err(e) => break e,
      }
    };
    assert_eq!(err, H3Error::FrameUnexpected);
  }
  assert!(
    h.client.is_terminal(),
    "a HEADERS frame on an open tunnel is connection-fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "the forbidden tunnel HEADERS surfaces as the terminal ConnError"
  );
}

#[test]
fn drop_qpack_malformed_trailers_on_tunnel_is_conn_error_like_next() {
  // The SAME forbidden tunnel HEADERS DROPPED before consumption is connection-fatal
  // identically to the live path.
  let mut h = Harness::new();
  let (id, bytes) =
    tunnel_client_with_trailing(&mut h, &headers_frame_from_qpack(&MALFORMED_QPACK_PREFIX));
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    h.client.is_terminal(),
    "drop path: a HEADERS frame on an open tunnel is still fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "drop path surfaces the same terminal ConnError as next"
  );
}

#[test]
fn drop_semantic_malformed_trailers_on_tunnel_is_conn_error_like_next() {
  // RFC 9114 §4.4: a HEADERS frame on an open CONNECT tunnel is rejected
  // at frame framing as H3_FRAME_UNEXPECTED on the DROP path identically to next.
  let mut h = Harness::new();
  let (id, bytes) = tunnel_client_with_trailing(&mut h, &trailers_frame_with_pseudo_header());
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    h.client.is_terminal(),
    "drop path: a tunnel HEADERS violation is fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "drop path surfaces the terminal FrameUnexpected"
  );
}

/// A harness whose CLIENT has SETTINGS exchanged and a general GET opened on `id`, with
/// the outbound request HEADERS transmit DRAINED — so the transmit ring is empty and a
/// subsequent `poll_transmit` returns only what the test causes (e.g. a RESET_STREAM).
fn general_client_after_open(id: StreamId) -> Harness<General> {
  let mut h = Harness::new();
  h.exchange_settings();
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).expect("open_request");
  drain_transmits(&mut h.client);
  h
}

/// `[valid interim 100 HEADERS][`a second interim section from `malformed_qpack`]`. The
/// first interim is eager-validated by the FSM (it is the FIRST section); the second is a
/// NON-first leading section the FSM defers — so a malformed QPACK body there is exactly
/// the deferred-validation case findings #1/#2 cover. Both are `Initial` (no DATA between
/// them), and an interim 1xx never establishes, so the second is not a placement reject.
fn interim_then_malformed_interim(malformed_qpack: &[u8]) -> Vec<u8> {
  let mut bytes = request_headers_frame(&[(":status", "100")][..]);
  bytes.extend_from_slice(&headers_frame_from_qpack(malformed_qpack));
  bytes
}

#[test]
fn live_qpack_malformed_interim_on_general_stream_fails_connection() {
  // RFC 9204 §3.1 / §7.4: a peer QPACK decompression violation on a second interim
  // section is connection-fatal (QPACK_DECOMPRESSION_FAILED), not a silent `Err`.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = interim_then_malformed_interim(&MALFORMED_QPACK_FIRST_LINE);
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    // The valid interim yields first (as Frame::Response { interim: true }).
    match frames.next() {
      Ok(Some(Frame::Response {
        interim: true,
        mut headers,
      })) => while headers.next().expect("hdr").is_some() {},
      _ => panic!("expected the valid interim Frame::Response first"),
    }
    // The malformed second interim surfaces its decode error (not Ok(None)).
    assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
  }
  assert!(
    h.client.is_failed(),
    "peer QPACK error on interim is connection-fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(h.client.poll_transmit().is_none());
}

#[test]
fn drop_qpack_malformed_interim_on_general_stream_fails_like_next() {
  // The SAME malformed interim DROPPED classifies identically — connection-fatal.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = interim_then_malformed_interim(&MALFORMED_QPACK_FIRST_LINE);
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    h.client.is_failed(),
    "drop path: peer QPACK error on interim is connection-fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(h.client.poll_transmit().is_none());
}

#[test]
fn live_qpack_malformed_interim_on_tunnel_is_conn_error_not_silent() {
  // A QPACK-malformed second interim section on a tunnel client (registered via
  // `provide_stream`, so `is_tunnel`) is connection-fatal, not a silent `Err`. A raw
  // client receives response sections before establish (mirrors
  // `malformed_response_headers_does_not_establish_without_draining`).
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id);
  let bytes = interim_then_malformed_interim(&MALFORMED_QPACK_FIRST_LINE);
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = c
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    match frames.next() {
      Ok(Some(Frame::Response {
        interim: true,
        mut headers,
      })) => while headers.next().expect("hdr").is_some() {},
      _ => panic!("expected the valid interim Frame::Response first"),
    }
    assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
  }
  assert!(
    c.is_terminal(),
    "a tunnel interim violation is connection-fatal"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed)),
    "the malformed tunnel interim surfaces as the terminal ConnError"
  );
}

#[test]
fn drop_qpack_malformed_interim_on_tunnel_is_conn_error_like_next() {
  // The SAME malformed tunnel interim DROPPED is fatal identically to the live path.
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id);
  let bytes = interim_then_malformed_interim(&MALFORMED_QPACK_FIRST_LINE);
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = c
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    c.is_terminal(),
    "drop path: a tunnel interim violation is still fatal"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed)),
    "drop path surfaces the same terminal ConnError as next"
  );
}

// ── a second HEADERS section AFTER the client's final response is the TRAILING section,
//    even with NO intervening DATA (bodyless trailers, RFC 9114 §4.1): the connection
//    signals the recv FSM leading-complete on the final response (`complete_leading`), so
//    the next HEADERS is classified `Trailers` and validated under `MessageKind::Trailers`
//    — on the live (`Frames::next`) AND DROP-drain (`drain_for_errors`) paths identically
//    (the signal lives in the shared `accept_headers_section`). A `:status`-BEARING section
//    is a pseudo-header in trailers, which the validator rejects with `MessageError` (a
//    genuine malformed second leading section is therefore still rejected — bodyless
//    trailers does not open a hole for it; the error code is the trailers-validator
//    `MessageError`).
//    `[final 200][second 200]` (no DATA between → the second is bodyless trailers).

/// `[valid final 200 response HEADERS][a second 200 HEADERS]`. No DATA separates them, so
/// the second is BODYLESS trailers: the connection signals leading-complete on the final
/// response, the FSM tags the second `Trailers`, and the validator rejects its `:status`
/// pseudo-header as malformed trailers (`MessageError`). This is the regression guard that
/// a genuine pseudo-header-bearing second section after the final is STILL rejected.
fn final_then_second_leading() -> Vec<u8> {
  let mut bytes = request_headers_frame(&[(":status", "200")][..]);
  bytes.extend_from_slice(&request_headers_frame(&[(":status", "200")][..]));
  bytes
}

#[test]
fn live_second_leading_after_final_on_general_resets() {
  // Baseline (general, live): the second `:status`-bearing section after the final
  // response is BODYLESS trailers, rejected by the trailers validator (a pseudo-header is
  // forbidden in trailers) as a stream-scoped `MessageError`; the connection survives.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = final_then_second_leading();
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    // The final response yields first, then the malformed bodyless trailers surfaces.
    let mut saw_final = false;
    let err = loop {
      match frames.next() {
        Ok(Some(Frame::Response { interim: false, .. })) => saw_final = true,
        Ok(Some(_)) => panic!("only the final response then the trailers error"),
        Ok(None) => panic!("the malformed bodyless trailers must surface an error"),
        Err(e) => break e,
      }
    };
    assert!(saw_final, "the final response is delivered first");
    assert_eq!(
      err,
      H3Error::MessageError,
      "a :status-bearing bodyless trailers section is malformed"
    );
    drop(frames);
  }
  assert!(!h.client.is_failed(), "a general stream error is not fatal");
  let kind = h
    .client
    .poll_transmit()
    .expect("a reset transmit materializes")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::MessageError.code()),
    "a RESET_STREAM(MessageError) for the stream is enqueued"
  );
  assert!(h.client.stream_is_gone(id), "the reset stream is freed");
}

#[test]
fn drop_second_leading_after_final_on_general_resets_like_next() {
  // DROP parity (general): the SAME sequence DROPPED before consumption classifies and
  // rejects the bodyless trailers identically to `next` — the stream resets, the
  // connection survives. The leading-complete signal lives in the shared
  // `accept_headers_section`, so the FSM reaches its post-leading phase on the drop path
  // too and the second section is validated as trailers (`MessageError`).
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = final_then_second_leading();
  let mut scratch = std::vec![0u8; 2048];
  {
    // Build and DROP without a single pull (the drop-drain runs both sections).
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(!h.client.is_failed(), "drop path: still not fatal");
  let kind = h
    .client
    .poll_transmit()
    .expect("a reset transmit materializes on drop")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::MessageError.code()),
    "drop path resets the stream identically to next"
  );
  assert!(
    h.client.stream_is_gone(id),
    "drop path frees the reset stream"
  );
}

#[test]
fn live_second_leading_after_final_on_tunnel_is_conn_error() {
  // Baseline (tunnel, live): once the 2xx final response opens the CONNECT
  // tunnel, any following HEADERS frame is forbidden and connection-fatal
  // (`H3_FRAME_UNEXPECTED`).
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(0);
  // A client `provide_stream(Request, ..)` is the tunnel stream (Mode::Tunnel default).
  c.provide_stream(StreamRole::Request, id);
  let bytes = final_then_second_leading();
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = c.handle_stream(id, &bytes, &mut scratch).expect("iterator");
    let err = loop {
      match frames.next() {
        Ok(Some(Frame::Response { interim: false, .. })) => {}
        Ok(Some(_)) => panic!("only the final response then the forbidden HEADERS error"),
        Ok(None) => panic!("the forbidden HEADERS must surface an error"),
        Err(e) => break e,
      }
    };
    assert_eq!(err, H3Error::FrameUnexpected);
  }
  assert!(c.is_terminal(), "a tunnel HEADERS violation is fatal");
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "the forbidden tunnel HEADERS surfaces as the terminal ConnError"
  );
}

#[test]
fn drop_second_leading_after_final_on_tunnel_is_conn_error_like_next() {
  // DROP parity (tunnel): the SAME sequence DROPPED is connection-fatal
  // identically to the live path (`H3_FRAME_UNEXPECTED`).
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id);
  let bytes = final_then_second_leading();
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = c.handle_stream(id, &bytes, &mut scratch).expect("iterator");
  }
  assert!(
    c.is_terminal(),
    "drop path: a tunnel HEADERS violation is still fatal"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "drop path surfaces the same terminal ConnError as next"
  );
}

// ── bodyless trailers: trailers that follow the leading message with ZERO intervening
//    DATA (a bodyless final response / request, then trailers) are RFC 9114 §4.1-legal and
//    must classify as `Frame::Trailers`, NOT be rejected as a second leading section. The
//    recv FSM cannot decode `:status`, so the connection signals leading-complete via
//    `complete_leading` (on the SERVER's request / the CLIENT's FINAL response, NOT an
//    interim 1xx); the next HEADERS is then trailers even with no DATA between.

/// A HEADERS frame carrying one VALID trailer field (a regular, non-pseudo lowercase field),
/// so it passes the trailers validator (no pseudo-headers, no connection-specific fields).
/// Distinct from `trailers_frame_with_pseudo_header` (which is malformed AS trailers).
fn valid_trailers_frame() -> Vec<u8> {
  request_headers_frame(&[("x-checksum", "abc")][..])
}

#[test]
fn client_bodyless_final_response_then_trailers_yields_trailers() {
  // CLIENT: a bodyless final response (`:status 200`, NO DATA) immediately followed by
  // trailers must surface `Frame::Response { interim: false }` then `Frame::Trailers` — the
  // trailers are recognised even though no DATA arrived. The connection is NOT failed.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let mut bytes = request_headers_frame(&[(":status", "200")][..]);
  bytes.extend_from_slice(&valid_trailers_frame());
  let mut scratch = std::vec![0u8; 2048];
  let mut saw_final = false;
  let mut saw_trailers = false;
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    while let Some(f) = frames.next().expect("a frame, never an error") {
      match f {
        Frame::Response { interim: false, .. } => saw_final = true,
        Frame::Trailers(mut hs) => {
          saw_trailers = true;
          while hs.next().expect("trailer field").is_some() {}
        }
        other => panic!("unexpected frame: {:?}", other.is_data()),
      }
    }
  }
  assert!(saw_final, "the bodyless final response is observed");
  assert!(
    saw_trailers,
    "the bodyless trailers are observed as Frame::Trailers, not rejected"
  );
  assert!(
    !h.client.is_failed(),
    "a conforming bodyless-final-then-trailers peer must NOT fail the connection"
  );
}

#[test]
fn server_bodyless_request_then_trailers_yields_trailers() {
  // SERVER: a bodyless request (HEADERS, NO DATA) immediately followed by trailers must
  // surface `Frame::Request` then `Frame::Trailers`. The single request completes the
  // leading message (the connection signals `complete_leading`), so the following HEADERS
  // is trailers even with no DATA. (Non-CONNECT request: CONNECT tunnels forbid trailers
  // per RFC 9114 §4.4.)
  let mut s = Connection::<Server, General>::new(Limits::new());
  s.start().expect("start");
  while s.poll_transmit().is_some() {}
  let id = StreamId::new(0);
  s.provide_stream(StreamRole::Request, id);
  let mut bytes = request_headers_frame(&GET_REQUEST[..]);
  bytes.extend_from_slice(&valid_trailers_frame());
  let mut scratch = std::vec![0u8; 2048];
  let mut saw_request = false;
  let mut saw_trailers = false;
  {
    let mut frames = s
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    while let Some(f) = frames.next().expect("a frame, never an error") {
      match f {
        Frame::Request(mut hs) => {
          saw_request = true;
          while hs.next().expect("request field").is_some() {}
        }
        Frame::Trailers(mut hs) => {
          saw_trailers = true;
          while hs.next().expect("trailer field").is_some() {}
        }
        other => panic!("unexpected frame: {:?}", other.is_data()),
      }
    }
  }
  assert!(saw_request, "the bodyless request is observed");
  assert!(
    saw_trailers,
    "the bodyless trailers are observed as Frame::Trailers, not rejected"
  );
  assert!(
    !s.is_failed(),
    "a conforming bodyless-request-then-trailers peer must NOT fail the connection"
  );
}

#[test]
fn client_interim_then_final_then_bodyless_trailers_classify_correctly() {
  // CLIENT, no DATA ANYWHERE: `[interim 103][final 200][trailers]`. The interim stays a
  // leading section (the FSM is NOT signalled on an interim), the final completes the
  // leading message (signalled), and the trailers — bodyless — are recognised. So the
  // client observes interim, then final, then `Frame::Trailers`, and the connection is not
  // failed. This pins that the leading-complete signal fires on the FINAL response only,
  // not the interim (an interim that signalled would make the FINAL look like trailers).
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let mut bytes = request_headers_frame(&[(":status", "103")][..]);
  bytes.extend_from_slice(&request_headers_frame(&[(":status", "200")][..]));
  bytes.extend_from_slice(&valid_trailers_frame());
  let mut scratch = std::vec![0u8; 2048];
  let mut seq: Vec<&'static str> = Vec::new();
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    while let Some(f) = frames.next().expect("a frame, never an error") {
      match f {
        Frame::Response {
          interim: true,
          mut headers,
        } => {
          seq.push("interim");
          while headers.next().expect("interim field").is_some() {}
        }
        Frame::Response {
          interim: false,
          mut headers,
        } => {
          seq.push("final");
          while headers.next().expect("final field").is_some() {}
        }
        Frame::Trailers(mut hs) => {
          seq.push("trailers");
          while hs.next().expect("trailer field").is_some() {}
        }
        Frame::Data(_) | Frame::Request(_) | Frame::PushPromise(_) | Frame::HeadersTooLarge => {
          panic!("no DATA / Request / PushPromise expected")
        }
      }
    }
  }
  assert_eq!(
    seq,
    std::vec!["interim", "final", "trailers"],
    "interim stays leading, final completes the leading message, trailers follow bodyless"
  );
  assert!(
    !h.client.is_failed(),
    "the conforming sequence must not fail"
  );
}

#[test]
fn client_malformed_second_leading_after_final_still_rejected_as_trailers() {
  // REGRESSION: bodyless trailers must NOT open a hole for a genuine invalid second LEADING
  // section. A `:status`-bearing section after the final response is the trailing section —
  // and a pseudo-header is forbidden in trailers, so the validator rejects it with
  // `MessageError` (a stream-scoped reset on this general client stream). The final response
  // is still delivered first; the connection survives. The malformed second section is
  // caught with the trailers code.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = final_then_second_leading();
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    let mut saw_final = false;
    let err = loop {
      match frames.next() {
        Ok(Some(Frame::Response { interim: false, .. })) => saw_final = true,
        Ok(Some(_)) => panic!("only the final response then the trailers error"),
        Ok(None) => panic!("the malformed bodyless trailers must surface an error"),
        Err(e) => break e,
      }
    };
    assert!(
      saw_final,
      "the final response is delivered before the error"
    );
    assert_eq!(
      err,
      H3Error::MessageError,
      "a pseudo-header-bearing second section is rejected by the trailers validator"
    );
  }
  assert!(
    !h.client.is_failed(),
    "a stream-scoped trailers violation is not connection-fatal on a general stream"
  );
  // The stream-scoped reset materializes at the next &mut self entry (poll_transmit
  // reconciles the pending reset and emits the RESET_STREAM), freeing the slot.
  let kind = h
    .client
    .poll_transmit()
    .expect("a reset transmit materializes")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::MessageError.code()),
    "a RESET_STREAM(MessageError) for the offending stream is enqueued"
  );
  assert!(h.client.stream_is_gone(id), "the offending stream is reset");
}

#[test]
fn live_malformed_first_headers_on_general_stream_fails_connection() {
  // RFC 9204 §3.1 / §7.4: a peer QPACK decompression error on the first response
  // HEADERS section is connection-fatal on General as well as Tunnel.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = headers_frame_from_qpack(&MALFORMED_QPACK_FIRST_LINE);
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
    assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
  }
  assert!(
    h.client.is_failed(),
    "peer QPACK decompression failure is connection-fatal"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(h.client.poll_transmit().is_none());
}

#[test]
fn drop_malformed_first_headers_on_general_stream_fails_like_next() {
  // FIRST section: the SAME malformed first response DROPPED fails the connection
  // identically to the live path.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let bytes = headers_frame_from_qpack(&MALFORMED_QPACK_FIRST_LINE);
  let mut scratch = std::vec![0u8; 2048];
  {
    let _frames = h
      .client
      .handle_stream(id, &bytes, &mut scratch)
      .expect("builds iterator");
  }
  assert!(
    h.client.is_failed(),
    "drop path: peer QPACK error is connection-fatal like next"
  );
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(h.client.poll_transmit().is_none());
}

// ── after a malformed General-mode request records a deferred pending reset, a condemned
//    stream cannot be used by ANY public send method. The server marks `observed` only
//    AFTER validation (so a malformed request never reads as observed), and every public
//    send guard materializes the deferred reset FIRST (so the entry is gone before the
//    send proceeds).

/// Drives a `Mode::General` server to the point where request stream `id` has a malformed
/// request CONDEMNED (its abort recorded in `pending_resets` by the live `Frames::next`),
/// WITHOUT yet running any `&mut self` entry that would materialize it. Returns the
/// harness with the pending reset still latched, so a subsequent send guard is what must
/// reject it.
fn general_server_with_condemned_request(id: StreamId) -> Harness<General> {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  h.server.provide_stream(StreamRole::Request, id);
  // A request HEADERS section that DECODES but is SEMANTICALLY malformed (no `:method`),
  // so the server's `Frames::next` validates it, records the stream's abort in
  // `pending_resets`, and returns the error — leaving the stream condemned but still
  // present until the reset is materialized.
  let bad = request_headers_frame(&[("x", "y")][..]);
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .server
      .handle_stream(id, &bad, &mut scratch)
      .expect("builds iterator");
    assert_eq!(
      frames.next().err(),
      Some(H3Error::MessageError),
      "the malformed request surfaces MessageError"
    );
    // Drop WITHOUT pumping / polling: the pending reset is recorded but not yet applied.
    drop(frames);
  }
  assert!(
    !h.server.is_failed(),
    "a malformed general-mode request is not connection-fatal"
  );
  h
}

#[test]
fn malformed_general_request_is_not_observed() {
  // A malformed request is NOT marked observed (the flip runs only after validation
  // passes), so the server's response gate reads it as not-ready.
  let id = StreamId::new(0);
  let h = general_server_with_condemned_request(id);
  assert!(
    !h.server.request_received(),
    "a request that failed validation must not be marked observed"
  );
}

#[test]
fn send_response_on_condemned_general_stream_is_rejected() {
  // `send_response` on the condemned stream is rejected — the guard materializes the
  // deferred reset first, so the entry is gone and the response cannot be enqueued. (It is
  // never allowed through onto a stream condemned for reset.)
  let id = StreamId::new(0);
  let mut h = general_server_with_condemned_request(id);
  let resp: &[(&str, &str)] = &[(":status", "200")];
  assert!(
    h.server.send_response(id, resp, true).is_err(),
    "send_response must be rejected on a condemned stream"
  );
  // The deferred reset was materialized by the guard: the stream is gone and a
  // RESET_STREAM(MessageError) is enqueued.
  assert!(
    h.server.stream_is_gone(id),
    "the condemned stream is freed by the send guard"
  );
  let kind = h
    .server
    .poll_transmit()
    .expect("the deferred reset materialized")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code } if rid == id && code == H3Error::MessageError.code()),
    "the condemned stream's RESET_STREAM is emitted"
  );
}

#[test]
fn send_data_on_condemned_general_stream_is_rejected() {
  // `send_data_on` on the condemned stream is rejected too — its guard (`guard_send_on`)
  // materializes the deferred reset first, so the entry reads as unknown (`Error::Closed`).
  // The DATA is never enqueued onto a condemned stream.
  let id = StreamId::new(0);
  let mut h = general_server_with_condemned_request(id);
  let res = h.server.send_data_on(id, bytes::Bytes::from_static(b"x"));
  assert_eq!(
    res,
    Err(Error::Closed),
    "send_data_on must be rejected (Closed) on a condemned stream"
  );
  assert!(
    h.server.stream_is_gone(id),
    "the condemned stream is freed by the send guard"
  );
  let kind = h
    .server
    .poll_transmit()
    .expect("the deferred reset materialized")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code } if rid == id && code == H3Error::MessageError.code()),
    "the condemned stream's RESET_STREAM is emitted"
  );
}

// The reset-emission path is ONE never-drop, ordered mechanism.
// #1 — a general-stream FIN error (`reset_stream` via `fail_or_reset_stream`) under a FULL
// transmit ring must NOT drop the `RESET_STREAM`: it is recorded in the bounded retry queue
// and materializes on a later `poll_transmit` once the ring drains.
// #2 — a reset PURGES the stream's already-queued `Existing(id)` DATA/FIN, so no stale
// same-stream transmit precedes the abort (and held bodies are freed).

#[test]
fn general_fin_error_reset_not_lost_under_full_tx_ring() {
  // At the `reset_stream` call site: a FIN-before-HEADERS on a general request stream
  // resets it, but when the transmit ring is FULL the wire `RESET_STREAM` cannot be
  // enqueued directly — it must survive in the pending-reset retry queue and materialize
  // later, never be dropped.
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  // Stream A: registered HEADERS-less — the malformed stream we will FIN.
  let id_a = StreamId::new(0);
  h.server.provide_stream(StreamRole::Request, id_a);
  // Stream B: a real general request the client opens and the server observes, so the
  // server can queue a response + body on it to FILL the ring.
  let id_b = StreamId::new(4);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id_b, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id_b], "B observed");
  // Drain the ring (setup transmits), then fill it: a final response on B (which also arms
  // B's server send-state gate) plus DATA on B until the ring is FULL (`WouldBlock`).
  while h.server.poll_transmit().is_some() {}
  h.server
    .send_response(id_b, &[(":status", "200")][..], true)
    .expect("final response on B");
  let mut filled = false;
  for _ in 0..(super::queue::TX_N + 1) {
    if h
      .server
      .send_data_on(id_b, bytes::Bytes::from_static(b"x"))
      .is_err()
    {
      filled = true;
      break;
    }
  }
  assert!(filled, "the ring is full after the response + DATA on B");
  // A FIN before ANY HEADERS on A (`RequestIncomplete`): a stream-scoped reset whose wire
  // enqueue loses to the full ring. The connection survives.
  let _ = h.server.handle_stream_fin(id_a);
  assert!(!h.server.is_failed(), "a general FIN error is not fatal");
  assert!(
    !matches!(h.server.poll_event(), Some(Event::ConnError(_))),
    "no connection error for a stream-scoped reset"
  );
  assert!(h.server.stream_is_gone(id_a), "A's slot is freed at once");
  // Drain every transmit: A's RESET_STREAM(RequestIncomplete) MUST appear (from the retry
  // queue, once the ring drained) — it was not lost under backpressure.
  let mut saw_reset = false;
  let mut total = 0usize;
  while let Some(t) = h.server.poll_transmit() {
    if matches!(t.kind(), StreamKind::ResetStream { id, code }
      if id == id_a && code == H3Error::RequestIncomplete.code())
    {
      saw_reset = true;
    }
    total = total.saturating_add(1);
    assert!(total < 32, "transmit drain terminates");
  }
  assert!(
    saw_reset,
    "the backpressured general-FIN reset materializes once the ring drains (never dropped)"
  );
}

#[test]
fn reset_purges_queued_same_stream_data() {
  // Condemning a stream PURGES its already-queued `Existing(id)` DATA so the RESET_STREAM
  // supersedes — does not queue behind — the stale bytes. After the reset, `poll_transmit`
  // yields the abort FIRST (no ordinary same-stream transmit precedes it) and the purged
  // DATA is gone (its held body freed).
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  // Queue several response-body transmits on the stream WITHOUT pumping, so they sit in the
  // ring ahead of any reset.
  for _ in 0..3 {
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"stale-body"))
      .expect("queue response body");
  }
  // Condemn the stream (a driver-requested per-stream cancel). This purges the queued DATA
  // and enqueues the RESET_STREAM.
  h.server.reset_stream(id, H3Error::RequestRejected.code());
  assert!(h.server.stream_is_gone(id), "the reset stream is freed");
  // The FIRST transmit polled is the RESET_STREAM — NO `Existing(id)` DATA precedes it.
  let first = {
    let t = h.server.poll_transmit().expect("a transmit after reset");
    (t.kind(), t.bytes().is_empty())
  };
  assert!(
    matches!(first.0, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::RequestRejected.code()),
    "the reset supersedes the queued DATA (it is the first transmit), got {:?}",
    first.0
  );
  assert!(first.1, "a RESET_STREAM carries no bytes");
  // Follow with STOP_SENDING while the peer's sending half is open (RFC 9114 §4.1.1),
  // then no further transmits: the queued DATA was purged, not reordered behind the abort.
  assert_eq!(
    h.server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id,
      code: H3Error::RequestRejected.code()
    }),
    "explicit General reset also stops the peer's open sending half"
  );
  assert!(
    h.server.poll_transmit().is_none(),
    "the purged same-stream DATA is gone (only the stream abort remained)"
  );
}

// A stream-scoped reset REMOVES the bidi request entry, but the driver may still deliver
// buffered bytes on that id afterwards (QUIC streams are unordered). Were a store-absent
// id to fall through to the inbound-uni classifier, a DATA frame's `0x00` type byte would
// alias the control stream type (`STREAM_TYPE_CONTROL == FrameType::Data == 0x00`): the
// payload would be reparsed as a uni/control stream and corrupt control state / fail the
// whole connection — breaking the per-stream isolation the reset is supposed to guarantee.
// The id's type (client-initiated bidirectional, RFC 9000 §2.1) makes `handle_stream`
// ABSORB the bytes instead: no uni classification, no control/QPACK mutation, no
// `ConnError`, the connection and every other stream stay live.
#[test]
fn general_reset_id_late_bytes_are_absorbed_not_uni_classified() {
  let mut h = Harness::<General>::new();
  // Two established general streams: A (reset below) and B (must survive A's reset).
  let id_a = h.establish_general_get(StreamId::new(0));
  let id_b = add_general_get(&mut h, StreamId::new(4));
  // Reset A (driver-requested per-stream cancel): A's entry is freed.
  h.server.reset_stream(id_a, H3Error::RequestRejected.code());
  assert!(h.server.stream_is_gone(id_a), "the reset stream A is freed");
  // The driver now delivers late buffered DATA on A (already in flight when the reset
  // landed). A DATA frame leads with type `0x00` — the exact byte that, store-absent,
  // would otherwise classify A as a new inbound CONTROL stream.
  let late = data_frame(b"late-after-reset");
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .server
      .handle_stream(id_a, &late, &mut scratch)
      .expect("handle_stream builds an (empty) iterator for the reset id");
    // The bytes are absorbed: the iterator is inert (no frame, no error) — the late DATA is
    // neither surfaced nor misparsed.
    assert!(
      matches!(frames.next(), Ok(None)),
      "late bytes on a reset id yield no frame and no error"
    );
    drop(frames);
  }
  // The connection is NOT failed and surfaces NO terminal `ConnError`: the bytes were not
  // reparsed as a control/uni stream.
  assert!(
    !h.server.is_failed(),
    "late bytes on a reset id must NOT fail the connection"
  );
  assert!(
    !matches!(h.server.poll_event(), Some(Event::ConnError(_))),
    "no connection error is surfaced — the late bytes were absorbed, not classified"
  );
  // The peer's real control stream is intact: stream B is fully usable end to end, proving
  // control/QPACK state was not corrupted by the absorbed bytes.
  h.server
    .send_data_on(id_b, bytes::Bytes::from_static(b"still-ok"))
    .expect("server body on the surviving stream B");
  h.pump();
  assert_eq!(
    h.client_rx_for(id_b),
    b"still-ok",
    "stream B works end to end after A's reset + absorbed late bytes"
  );
  assert!(
    !h.server.is_failed() && !h.client.is_failed(),
    "neither side failed"
  );
}

// FIN half: a FIN arriving on a just-reset bidi request id is the driver reporting the
// stream fully closed. It must be absorbed cleanly — no `PeerClosed` (the stream was reset,
// not gracefully half-closed), no error, no re-classification.
#[test]
fn general_reset_id_late_fin_is_absorbed_cleanly() {
  let mut h = Harness::<General>::new();
  let id_a = h.establish_general_get(StreamId::new(0));
  let id_b = add_general_get(&mut h, StreamId::new(4));
  h.server.reset_stream(id_a, H3Error::RequestRejected.code());
  assert!(h.server.stream_is_gone(id_a), "the reset stream A is freed");
  // Drain the queued RESET_STREAM so the only later signal is the FIN's (non-)effect.
  while h.server.poll_transmit().is_some() {}
  // The driver reports A's QUIC stream closed (FIN) after the reset.
  let _ = h.server.handle_stream_fin(id_a);
  // Absorbed cleanly: no failure, no `ConnError`, and crucially NO `PeerClosed` (the stream
  // was reset, not half-closed).
  assert!(!h.server.is_failed(), "a FIN on a reset id is not fatal");
  assert!(
    h.server.poll_event().is_none(),
    "a FIN on a reset id surfaces no event (no PeerClosed, no ConnError)"
  );
  // Stream B remains fully usable end to end.
  h.server
    .send_data_on(id_b, bytes::Bytes::from_static(b"still-ok"))
    .expect("server body on B");
  h.pump();
  assert_eq!(
    h.client_rx_for(id_b),
    b"still-ok",
    "stream B is undisturbed by A's reset + FIN"
  );
}

// A peer can hold MANY reset-but-unclosed request ids at once, more than there are places for aborts.
// Absorbing their late bytes needs no per-stream state — the id's type routes them — so
// even the FIRST-reset id is STILL absorbed: late bytes on it are never parsed as a NEW
// inbound uni stream (a DATA frame's `0x00` aliases the control type).
#[test]
fn many_reset_ids_first_reset_id_still_absorbed_under_churn() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  // Open and establish six general streams (bidi client ids 0, 4, 8, …), then
  // reset every one WITHOUT closing it — more reset-but-unclosed ids than there are places for aborts.
  let count = Limits::new().max_aborts() + 2;
  let mut ids = Vec::new();
  for i in 0..count {
    let id = StreamId::new((i as u64) * 4);
    if i == 0 {
      h.establish_general_get(id);
    } else {
      add_general_get(&mut h, id);
    }
    ids.push(id);
  }
  // A surviving LIVE stream opened last (its id beyond the reset ones): it must stay usable
  // end to end, proving control/QPACK state is intact after the churn.
  let live = add_general_get(&mut h, StreamId::new((count as u64) * 4));
  // Reset all `count` streams (driver-requested per-stream cancel), none closed afterwards.
  // Drain the `RESET_STREAM` transmit after each so the dedicated reset CHANNEL (of four
  // places) stays within bound — the driver emits each abort promptly — while the
  // reset-but-unclosed ids accumulate (no close ever arrives here).
  for &id in &ids {
    h.server.reset_stream(id, H3Error::RequestRejected.code());
    assert!(h.server.stream_is_gone(id), "each reset stream is freed");
    while h.server.poll_transmit().is_some() {}
  }
  // Late buffered DATA arrives on the FIRST-reset id. It must STILL be absorbed (not
  // uni-classified).
  let first = ids[0];
  let late = data_frame(b"late-on-first");
  let mut scratch = std::vec![0u8; 2048];
  {
    let mut frames = h
      .server
      .handle_stream(first, &late, &mut scratch)
      .expect("handle_stream builds an (empty) iterator for the first-reset id");
    assert!(
      matches!(frames.next(), Ok(None)),
      "late bytes on the first-reset id yield no frame and no error"
    );
  }
  assert!(
    !h.server.is_failed(),
    "late bytes on the first-reset id are absorbed: the connection survives"
  );
  assert!(
    !matches!(h.server.poll_event(), Some(Event::ConnError(_))),
    "no ConnError — the late bytes were absorbed, not classified as a uni stream"
  );
  // The live stream still works end to end (control/QPACK uncorrupted).
  h.server
    .send_data_on(live, bytes::Bytes::from_static(b"survivor"))
    .expect("server body on the surviving live stream");
  h.pump();
  assert_eq!(
    h.client_rx_for(live),
    b"survivor",
    "the live stream is fully usable after the reset churn"
  );
}

// Many PEER-initiated resets, far more than the bounded reset channel holds, each free their
// stream and never fail the connection: a peer `RESET_STREAM` terminates the peer's SENDING
// side, and nothing about the stream outlives its freed entry.
#[test]
fn many_peer_resets_park_their_streams_and_never_fail() {
  let mut h = Harness::<General>::new();
  // Open and establish many general streams, far more than the bounded reset channel
  // holds, then PEER-reset every one without any local reset.
  let count = Limits::new().max_aborts() + 8;
  let mut ids = Vec::new();
  for i in 0..count {
    let id = StreamId::new((i as u64) * 4);
    if i == 0 {
      h.establish_general_get(id);
    } else {
      add_general_get(&mut h, id);
    }
    ids.push(id);
  }
  // The PEER resets every stream (the inbound `handle_stream_reset` path). Each is gone
  // to the driver but parked, holding its slot until our RESET_STREAM for it is sent;
  // the parked cancellations have their own bound (256), outside the reset channel, so
  // the connection stays live.
  for &id in &ids {
    h.server
      .handle_stream_reset(id, H3Error::RequestCancelled.code());
    assert!(
      h.server.stream_is_gone(id),
      "each peer-reset stream is parked until its RESET_STREAM is sent"
    );
  }
  // The connection survived all `count` peer resets (no `ExcessiveLoad` fail-closed).
  assert!(
    !h.server.is_failed(),
    "many peer resets must not fail the connection"
  );
  assert!(
    !matches!(h.server.poll_event(), Some(Event::ConnError(_))),
    "no ConnError from peer-reset churn"
  );
}

// The general per-stream send guard is ROLE-AWARE. A SERVER must not send response body /
// trailers / FIN before its FINAL response HEADERS (premature DATA / malformed ordering —
// RFC 9114 §4.1, `H3_FRAME_UNEXPECTED`); an interim 1xx does NOT lift the gate. A CLIENT has
// no such restriction (its request body legitimately follows the request HEADERS before any
// response).

#[test]
fn server_body_before_final_response_is_rejected() {
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id], "request observed");
  // No response sent yet: every server send path is rejected with H3_FRAME_UNEXPECTED.
  assert_eq!(
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"early")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "server body before the final response is premature DATA"
  );
  assert_eq!(
    h.server.send_trailers(id, &[("x", "y")][..]),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "server trailers before the final response are rejected"
  );
  assert_eq!(
    h.server.finish(id),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "server FIN before the final response is rejected"
  );
  assert!(!h.server.is_failed(), "the refusal is local, not fatal");
  // An INTERIM (1xx) response does NOT lift the gate — more responses follow, no body yet.
  h.server
    .send_response(id, &[(":status", "103")][..], false)
    .expect("interim response");
  assert_eq!(
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"still-early")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "after an interim-only response the body is still premature"
  );
  // The FINAL response lifts the gate: body / trailers / FIN now flow.
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .expect("final response");
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"ok-body"))
    .expect("body after the final response is allowed");
  h.server
    .send_trailers(id, &[("x", "y")][..])
    .expect("trailers after the final response are allowed");
  h.server
    .finish(id)
    .expect("FIN after the final response is allowed");
}

#[test]
fn client_request_body_before_any_response_is_allowed() {
  // The role-aware gate must NOT regress the CLIENT: a client legitimately sends its request
  // body right after the request HEADERS, before any response — a client entry starts the
  // send FSM in `RequestSent` (body-open), with no server-style final-response gate.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  // No response has been received: the client may still send request body, trailers, FIN.
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"req-body"))
    .expect("client request body before any response is allowed");
  h.client
    .send_trailers(id, &[("x", "y")][..])
    .expect("client request trailers before any response are allowed");
  h.client
    .finish(id)
    .expect("client FIN before any response is allowed");
  assert!(!h.client.is_failed(), "the client side is unaffected");
}

// The RECEIVE-DATA gate is role/mode-aware: a GENERAL server receives a request body (DATA)
// that the client legitimately sends AFTER the request HEADERS but BEFORE the server
// responds (RFC 9114 §4.1: `HEADERS DATA*`). The gate keys on the request's LEADING section
// having completed (the recv FSM left `Phase::Headers`), so the body is delivered as
// `Frame::Data`, no reset.
#[test]
fn general_server_receives_request_body_before_response() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let post: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  // Client opens the request and sends its body — all BEFORE the server has responded.
  h.client.open_request(id, post).expect("open_request");
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"req-body"))
    .expect("client request body before any response");
  // Pump: the server observes the request HEADERS, then the request-body DATA — it yields
  // `Frame::Data`, not a premature-DATA error.
  h.pump();
  assert_eq!(
    h.server_request_ids,
    std::vec![id],
    "the request was observed"
  );
  assert_eq!(
    h.server_rx_for(id),
    b"req-body",
    "the request body before the response is delivered, not premature-reset"
  );
  assert!(
    !h.server.is_failed() && !h.client.is_failed(),
    "a General request body before the response is legitimate, not a fault"
  );
  // The server can still respond afterwards and the stream stays usable.
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .expect("send_response after the request body");
  h.pump();
  assert!(h.client_saw_response, "the response flows after the body");
}

// The COALESCED path: a General client coalesces the request HEADERS and a DATA frame into
// ONE `handle_stream` read, before the server responds. The server must yield
// `Frame::Request` then `Frame::Data` — the request body, not a premature error. The
// single-input shape mirrors the tunnel test below (which stays an error), proving the gate
// split is by role/mode and not by framing.
#[test]
fn general_server_coalesced_request_then_body_yields_data() {
  let mut s = general_server_handshaking_with_peer_settings();
  let req_id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  let mut input = request_headers_frame(get);
  input.extend_from_slice(&data_frame(b"coalesced-body"));
  let mut sc = std::vec![0u8; 512];
  let mut got = Vec::new();
  {
    let mut frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream builds the iterator");
    match frames.next().expect("request HEADERS yield") {
      Some(Frame::Request(mut hs)) => while hs.next().expect("req header").is_some() {},
      _ => panic!("expected Frame::Request first"),
    }
    // The coalesced DATA is the request body, NOT a premature error.
    match frames.next().expect("the coalesced body must NOT error") {
      Some(Frame::Data(chunk)) => got.extend_from_slice(chunk.payload()),
      _ => panic!("expected Frame::Data for the request body"),
    }
    assert!(
      matches!(frames.next(), Ok(None)),
      "nothing follows the body"
    );
  }
  assert_eq!(got.as_slice(), b"coalesced-body", "the request body flows");
  assert!(
    !s.is_failed(),
    "a coalesced General request body is not a §4.4 violation"
  );
}

// The DROP path (next/drain parity): the SAME coalesced request HEADERS + body on a General
// server, but the driver DROPS the iterator after observing only the request (never pulling
// the body). The drop-drain runs the same role/mode-aware gate, so the request body is NOT
// premature — the connection stays live.
#[test]
fn general_server_dropped_request_body_is_not_premature() {
  let mut s = general_server_handshaking_with_peer_settings();
  let req_id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  let mut input = request_headers_frame(get);
  input.extend_from_slice(&data_frame(b"coalesced-body"));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream builds the iterator");
    // Observe only the request HEADERS, then DROP (leaving the body for the drain).
    match frames.next().expect("request HEADERS yield") {
      Some(Frame::Request(mut hs)) => while hs.next().expect("req header").is_some() {},
      _ => panic!("expected Frame::Request first"),
    }
    // Drop here: `drain_for_errors` runs the role/mode-aware gate over the unread body.
  }
  assert!(
    !s.is_failed(),
    "the drop-drain must NOT treat a General request body as premature DATA"
  );
  assert!(
    !matches!(s.poll_event(), Some(Event::ConnError(_))),
    "no terminal ConnError: the request body is legitimate on both next and drain"
  );
  // The stream must NOT have been stream-scoped reset by the drain. With the role-aware gate
  // the entry survives and the request stays observed, so the server can respond on it —
  // which a condemned (reset, then reconciled-away) stream would reject with `WouldBlock`.
  assert!(
    !s.stream_is_gone(req_id),
    "the request stream must survive the drop (not stream-reset as premature)"
  );
  s.send_response(req_id, &RESPONSE[..], true)
    .expect("the surviving stream is still observed and respondable");
}

// The CLIENT is unchanged: a client response body still requires the FINAL response first
// (RFC 9114 §4.4 — the response body follows the final response), and an INTERIM (1xx)
// response does NOT open the body gate. The genuinely-premature client case
// is only constructable through an interim (a final response would establish on observe
// before any same-drain DATA — see `client_establish_then_data_yields_frame_data`): the
// client observes a `103` interim (sets `headers_seen`, does NOT establish), then a DATA
// frame is premature because the client gate stays `established` (still false after the
// interim) — proving the gate did NOT switch to the server's leading-complete rule.
#[test]
fn client_response_body_after_interim_is_still_premature() {
  let req_id = StreamId::new(0);
  let mut c: Connection<Client, General> = Connection::new(Limits::new());
  c.start().expect("client start");
  drain_transmits(&mut c);
  // Feed the peer's (server's) SETTINGS so the client can open its request.
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut sc = [0u8; 128];
    let mut frames = c
      .handle_stream(StreamId::new(3), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  c.open_request(req_id, get).expect("open_request");
  drain_transmits(&mut c);
  // The client observes an INTERIM 1xx response: `headers_seen` is set, but the stream is
  // NOT established (an interim establishes nothing).
  let interim = request_headers_frame(&[(":status", "103")]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &interim, &mut sc)
      .expect("interim response decode");
    match frames.next().expect("interim response frame") {
      Some(Frame::Response {
        interim: true,
        mut headers,
      }) => while headers.next().expect("resp header").is_some() {},
      _ => panic!("expected an interim Frame::Response"),
    }
    assert!(matches!(frames.next(), Ok(None)), "only the interim");
  }
  assert!(!c.is_failed(), "an interim response is fine on its own");
  // Now a DATA frame: the response body BEFORE the final response. The client gate is
  // `established` (an interim did NOT open it), so this is premature — H3_MESSAGE_ERROR.
  let body = data_frame(b"early-resp-body");
  {
    let mut frames = c
      .handle_stream(req_id, &body, &mut sc)
      .expect("handle_stream builds the iterator");
    assert_eq!(
      frames.next().err(),
      Some(H3Error::MessageError),
      "a client response body after only an interim is premature (gate stays `established`)"
    );
  }
}

// Reset-delivery LIVENESS: a mandatory pending reset must reach the wire even if the driver
// stops its `poll_transmit` loop on the first `None`. The hazard: a reset that purges a ring
// FULL of same-stream DATA tombstones every slot, but tombstones still count against the
// ring's `len`, so the reset cannot fit and is re-queued. `poll_transmit` drains the
// tombstoned capacity FIRST, then retries the reset into it, so the reset materializes in
// the SAME drain cycle.

#[test]
fn reset_not_stranded_when_ring_full_of_same_stream_data() {
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  // Drain setup / HEADERS, then FILL the ring entirely with same-stream DATA on `id`.
  while h.server.poll_transmit().is_some() {}
  let mut queued = 0usize;
  for _ in 0..(super::queue::TX_N + 1) {
    if h
      .server
      .send_data_on(id, bytes::Bytes::from_static(b"stale"))
      .is_err()
    {
      break;
    }
    queued = queued.saturating_add(1);
  }
  assert_eq!(
    queued,
    super::queue::TX_N,
    "the ring is full of same-stream DATA"
  );
  // Condemn the stream: purge tombstones every queued DATA slot, but the abort cannot fit
  // the still-full ring, so it is re-queued (not dropped).
  h.server.reset_stream(id, H3Error::RequestRejected.code());
  assert!(h.server.stream_is_gone(id), "the reset stream is freed");
  // Drive the driver's poll loop, STOPPING on the first `None` (the pattern most likely to
  // strand a re-queued reset). The RESET_STREAM must still be observed.
  let mut saw_reset = false;
  let mut polls = 0usize;
  while let Some(t) = h.server.poll_transmit() {
    if matches!(t.kind(), StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::RequestRejected.code())
    {
      saw_reset = true;
    }
    polls = polls.saturating_add(1);
    assert!(polls < 32, "the poll loop terminates");
  }
  assert!(
    saw_reset,
    "the reset materializes once tombstone draining frees capacity (never stranded on None)"
  );
}

#[test]
fn poll_transmit_does_not_strand_reset_returning_none_first() {
  // A sharper form of the liveness invariant: the VERY FIRST `poll_transmit` after a reset
  // purged a full ring of same-stream DATA must NOT return `None` — it must yield the
  // RESET_STREAM (the freed-by-tombstone capacity is visible to the reset retry in the same
  // drain cycle).
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  while h.server.poll_transmit().is_some() {}
  for _ in 0..super::queue::TX_N {
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"stale"))
      .expect("ring not yet full");
  }
  assert_eq!(
    h.server.send_data_on(id, bytes::Bytes::from_static(b"x")),
    Err(Error::WouldBlock),
    "the ring is full"
  );
  h.server.reset_stream(id, H3Error::RequestRejected.code());
  let first = h
    .server
    .poll_transmit()
    .expect("the first poll after reset must not return None")
    .kind();
  assert!(
    matches!(first, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::RequestRejected.code()),
    "the first transmit is the reset, got {first:?}"
  );
}

// Reset-delivery LIVENESS, held-front class: a reset for stream B queued BEHIND a held front
// transmit on stream A must still reach the wire. The dedicated reset control channel emits
// the abort FIRST and unconditionally (never byte-ring-gated, so B's abort never competes
// with A's bytes for ring capacity), so it is impossible to strand behind a held front.

/// Brings up a second GENERAL request/response stream on `id` to its final response, on a
/// harness whose first general stream is already established. Returns `id`.
fn add_general_get(h: &mut Harness<General>, id: StreamId) -> StreamId {
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).expect("open_request B");
  h.pump();
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .expect("send_response final B");
  h.pump();
  id
}

#[test]
fn reset_not_stranded_behind_held_front_transmit() {
  let mut h = Harness::<General>::new();
  // Two established general streams: A (the held-front stream) and B (the reset target).
  let id_a = h.establish_general_get(StreamId::new(0));
  let id_b = add_general_get(&mut h, StreamId::new(4));
  // Drain setup + HEADERS so the ring holds only the DATA queued below.
  while h.server.poll_transmit().is_some() {}
  // FILL the ring: A's DATA at the head, then B's DATA in every remaining slot. Polling A
  // sets the held front; reset_stream(B) then purges every B slot but the abort cannot fit
  // the (still-full) ring — the held-front strand hazard.
  h.server
    .send_data_on(id_a, bytes::Bytes::from_static(b"aaaa"))
    .expect("DATA on A (head)");
  let mut filled = false;
  for _ in 0..super::queue::TX_N {
    if h
      .server
      .send_data_on(id_b, bytes::Bytes::from_static(b"bbbb"))
      .is_err()
    {
      filled = true;
      break;
    }
  }
  assert!(filled, "the ring is full (A at the head, B in the rest)");
  // Poll A: A's slot is now HELD at the ring front. While a front is held the byte-ring
  // capacity freed by purging B's slots is not reclaimable, so a ring-gated abort could not
  // fit — but the reset control channel is not ring-gated.
  let first = h.server.poll_transmit().expect("A's DATA").kind();
  assert!(
    matches!(first, StreamKind::Existing(rid) if rid == id_a),
    "the held front is A's DATA, got {first:?}"
  );
  // Reset B (queued behind the held front, ring full). Purges B's DATA, records the abort.
  h.server.reset_stream(id_b, H3Error::RequestRejected.code());
  assert!(h.server.stream_is_gone(id_b), "B is freed");
  // Drive the driver's poll loop, STOPPING on the first `None` (no `consume_transmit`: the
  // "re-poll advances" model drains A and B's purged slots). The dedicated reset channel
  // emits B's RESET_STREAM FIRST, before any `None`.
  let mut saw_reset_b = false;
  let mut polls = 0usize;
  while let Some(t) = h.server.poll_transmit() {
    if matches!(t.kind(), StreamKind::ResetStream { id: rid, code }
      if rid == id_b && code == H3Error::RequestRejected.code())
    {
      saw_reset_b = true;
    }
    polls = polls.saturating_add(1);
    assert!(polls < 32, "the poll loop terminates");
  }
  assert!(
    saw_reset_b,
    "B's reset reaches the wire despite A's held front (never stranded behind it)"
  );
}

// Reset-delivery EXACTLY-ONCE + reconcile: a carrier-recorded pending reset must be
// reconciled at the head of EVERY public method that observes/mutates request-stream
// membership (`reset_stream` / `handle_stream_fin` / `handle_stream_reset`), so acting on a
// still-present condemned entry cannot emit a DUPLICATE RESET_STREAM (nor, via
// `reset_stream`, one with a DIFFERENT code than the one already queued). The invariant: at
// most ONE RESET_STREAM per stream, carrying the FIRST (original) code.

/// Drains every queued server transmit, returning the codes of all RESET_STREAM transmits
/// for `id` (in order) and asserting the loop terminates.
fn collect_resets_for(h: &mut Harness<General>, id: StreamId) -> Vec<u64> {
  let mut codes = Vec::new();
  let mut polls = 0usize;
  while let Some(t) = h.server.poll_transmit() {
    if let StreamKind::ResetStream { id: rid, code } = t.kind()
      && rid == id
    {
      codes.push(code);
    }
    polls = polls.saturating_add(1);
    assert!(polls < 32, "the poll loop terminates");
  }
  codes
}

#[test]
fn reset_stream_after_carrier_reset_is_exactly_once_original_code() {
  // A `Frames` carrier condemns stream `id` (records a Carrier pending reset with
  // MessageError). The iterator is dropped without pumping. Then `reset_stream(id, OTHER)`
  // is called BEFORE any poll: it must reconcile the carrier reset first and NOT emit a
  // second abort with the other code. Exactly one RESET_STREAM(MessageError).
  // A request id clear of the harness's inbound uni-stream ids (see the FIN test).
  let id = StreamId::new(40);
  let mut h = general_server_with_condemned_request(id);
  // A different code than the carrier recorded; it must NOT win / NOT duplicate.
  h.server.reset_stream(id, H3Error::RequestRejected.code());
  assert!(h.server.stream_is_gone(id), "the condemned stream is freed");
  let codes = collect_resets_for(&mut h, id);
  assert_eq!(
    codes,
    std::vec![H3Error::MessageError.code()],
    "exactly one RESET_STREAM with the ORIGINAL carrier code, no duplicate / overwrite"
  );
}

#[test]
fn handle_stream_fin_after_carrier_reset_is_exactly_once_original_code() {
  // Same condemned stream, but now a peer FIN arrives before the reset materializes. The FIN
  // must reconcile the carrier reset first (so `id` reads as gone — no PeerClosed on a
  // condemned stream, no re-reset) and leave exactly one RESET_STREAM(MessageError).
  // A request id clear of the harness's inbound uni-stream ids (the client's setup
  // streams), so the FIN's non-request fallthrough does not collide with a tracked
  // control / QPACK stream in this shared id space.
  let id = StreamId::new(40);
  let mut h = general_server_with_condemned_request(id);
  let _ = h.server.handle_stream_fin(id);
  assert!(h.server.stream_is_gone(id), "the condemned stream is freed");
  assert!(
    !matches!(h.server.poll_event(), Some(Event::PeerClosed)),
    "no PeerClosed on a stream condemned for reset"
  );
  let codes = collect_resets_for(&mut h, id);
  assert_eq!(
    codes,
    std::vec![H3Error::MessageError.code()],
    "exactly one RESET_STREAM with the ORIGINAL carrier code (the FIN did not duplicate it)"
  );
}

#[test]
fn handle_stream_reset_after_carrier_reset_is_exactly_once_original_code() {
  // The peer resets the condemned stream before our carrier reset materializes. The inbound
  // reset reconciles first (the carrier abort is queued, `id` then reads as gone), so exactly
  // one RESET_STREAM(MessageError) — and a general stream's inbound reset surfaces no event.
  // A request id clear of the harness's inbound uni-stream ids (see the FIN test).
  let id = StreamId::new(40);
  let mut h = general_server_with_condemned_request(id);
  // The peer's inbound reset code is arbitrary; it must NOT replace our carrier code.
  h.server.handle_stream_reset(id, 0x0102);
  assert!(h.server.stream_is_gone(id), "the condemned stream is freed");
  let codes = collect_resets_for(&mut h, id);
  assert_eq!(
    codes,
    std::vec![H3Error::MessageError.code()],
    "exactly one RESET_STREAM with the ORIGINAL carrier code"
  );
}

// Server send-ordering: the COMPLETE legal server sequence is enforced —
// zero or more interim `send_response(last = false)`, then exactly one final
// `send_response(last = true)`, then body / trailers, then optional `finish`. A second leading
// HEADERS after the final response, and ANY send after `finish`, are rejected.

#[test]
fn second_send_response_after_final_is_rejected() {
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  // `establish_general_get` already sent the FINAL 200. A second response of either kind is
  // a placement violation (no second leading section after the final).
  assert_eq!(
    h.server.send_response(id, &[(":status", "200")][..], true),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "a second FINAL response after the final is rejected"
  );
  assert_eq!(
    h.server.send_response(id, &[(":status", "204")][..], false),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "an interim response after the final is rejected"
  );
  assert!(!h.server.is_failed(), "the refusal is local, not fatal");
}

#[test]
fn interims_then_final_then_second_final_rejected() {
  // Several interim responses are allowed before the final; the final is accepted once; a
  // further response after it is then rejected.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id], "request observed");
  // Multiple interim (1xx) responses: all allowed (none is the final).
  h.server
    .send_response(id, &[(":status", "100")][..], false)
    .expect("first interim allowed");
  h.server
    .send_response(id, &[(":status", "103")][..], false)
    .expect("second interim allowed");
  // The single final response: allowed exactly once.
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .expect("final response allowed once");
  // Any further response is now rejected.
  assert_eq!(
    h.server.send_response(id, &[(":status", "200")][..], true),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "a second final after interims+final is rejected"
  );
}

#[test]
fn server_sends_after_finish_are_rejected() {
  // After `finish` closes the local send half, NOTHING may follow the FIN: body, trailers, a
  // second finish, or a response are all rejected (RFC 9114 §4.1).
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  // A body then the FIN are legal after the final response.
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"body"))
    .expect("body after final response");
  h.server.finish(id).expect("finish closes the send half");
  // Everything after the FIN is rejected.
  assert_eq!(
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"more")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "body after finish is rejected"
  );
  assert_eq!(
    h.server.send_trailers(id, &[("x", "y")][..]),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "trailers after finish are rejected"
  );
  assert_eq!(
    h.server.finish(id),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "a second finish is rejected"
  );
  assert_eq!(
    h.server.send_response(id, &[(":status", "200")][..], true),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "a response after finish is rejected"
  );
  assert!(!h.server.is_failed(), "the refusals are local, not fatal");
}

#[test]
fn client_sends_after_finish_are_rejected_but_body_before_response_ok() {
  // The CLIENT must not be over-restricted: body / trailers / FIN before any response stay
  // legal. Only sends AFTER the client's own `finish` are rejected.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let post: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, post).unwrap();
  // Body + trailers before any response: allowed (no regression).
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"req-body"))
    .expect("client body before any response is allowed");
  h.client
    .send_trailers(id, &[("x", "y")][..])
    .expect("client trailers before any response are allowed");
  // The client closes its send half.
  h.client.finish(id).expect("client finish");
  // After the client's own finish, further client sends are rejected.
  assert_eq!(
    h.client
      .send_data_on(id, bytes::Bytes::from_static(b"late")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "client body after its own finish is rejected"
  );
  assert_eq!(
    h.client.finish(id),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "a second client finish is rejected"
  );
  assert!(!h.client.is_failed(), "the client side stays live");
}

// ── a trailing section CLOSES the send state for further body / trailers. The per-stream
// send FSM moves to `TrailersSent` on a successful `send_trailers`, so a following
// `send_data_on` (DATA after trailers) or a second `send_trailers` (a second trailing
// section) is rejected — only the FIN may follow (RFC 9114 §4.1).

#[test]
fn send_trailers_then_data_is_rejected() {
  // DATA after a trailing section is invalid: the trailers are the last field section, and
  // only the FIN may follow them.
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"body"))
    .expect("body after the final response is allowed");
  h.server
    .send_trailers(id, &[("x-checksum", "abc")][..])
    .expect("a single trailing section after the body is allowed");
  assert_eq!(
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"after-trailers")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "DATA after the trailing section is rejected"
  );
  assert!(!h.server.is_failed(), "the refusal is local, not fatal");
}

#[test]
fn send_trailers_then_trailers_is_rejected() {
  // A SECOND trailing section is invalid: at most one trailing section per stream.
  let mut h = Harness::new();
  let id = h.establish_general_get(StreamId::new(0));
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"body"))
    .expect("body after the final response is allowed");
  h.server
    .send_trailers(id, &[("x-checksum", "abc")][..])
    .expect("the first trailing section is allowed");
  assert_eq!(
    h.server.send_trailers(id, &[("x-extra", "z")][..]),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "a second trailing section is rejected"
  );
  // `finish` (the FIN) is the ONLY legal follow-up after a trailing section.
  h.server
    .finish(id)
    .expect("a FIN after the trailing section is allowed");
  // ...and after the FIN, even trailers are rejected (the send half is closed).
  assert_eq!(
    h.server.send_trailers(id, &[("x", "y")][..]),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "trailers after the FIN are rejected"
  );
  assert!(!h.server.is_failed(), "the refusals are local, not fatal");
}

#[test]
fn client_trailers_then_body_is_rejected() {
  // The trailers-terminal rule is role-symmetric: a CLIENT that sent request trailers
  // cannot then send more request body (only the FIN may follow).
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let post: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, post).unwrap();
  h.client
    .send_data_on(id, bytes::Bytes::from_static(b"req-body"))
    .expect("client request body is allowed");
  h.client
    .send_trailers(id, &[("x-checksum", "abc")][..])
    .expect("client request trailers are allowed");
  assert_eq!(
    h.client
      .send_data_on(id, bytes::Bytes::from_static(b"more-body")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "client body after its own trailers is rejected"
  );
  // The FIN is still legal after the trailing section.
  h.client
    .finish(id)
    .expect("client FIN after trailers is allowed");
  assert!(!h.client.is_failed(), "the client side stays live");
}

// ── finality is DERIVED from the response `:status`, not taken from `last`. The SAME
// classifier used on a received response (1xx ⇒ interim, 2xx–5xx ⇒ final) decides it;
// `last` is asserted to MATCH and a contradiction is a caller bug (`MessageError`), never
// trusted.

#[test]
fn send_response_final_status_with_last_false_is_rejected() {
  // `:status 200` is final, but `last = false` claims interim: the assertion fails, so the
  // response is refused before anything reaches the wire.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id], "request observed");
  assert_eq!(
    h.server.send_response(id, &[(":status", "200")][..], false),
    Err(Error::Protocol(H3Error::MessageError)),
    "a final :status with last = false is a caller-bug contradiction"
  );
  assert!(!h.server.is_failed(), "the refusal is local, not fatal");
  // The contradiction did not advance the send state: the correct final response still works.
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .expect("the correctly-classified final response is accepted");
}

#[test]
fn send_response_interim_status_with_last_true_is_rejected() {
  // `:status 103` is interim, but `last = true` claims final: the assertion fails. Sending
  // body afterwards would be premature DATA — exactly what deriving finality from `:status`
  // prevents.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id], "request observed");
  assert_eq!(
    h.server.send_response(id, &[(":status", "103")][..], true),
    Err(Error::Protocol(H3Error::MessageError)),
    "an interim :status with last = true is a caller-bug contradiction"
  );
  // The contradiction did not arm the body gate: a body is still premature (the stream
  // never reached the final-response state).
  assert_eq!(
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"early")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "no body after a rejected (contradictory) interim response"
  );
  assert!(!h.server.is_failed(), "the refusals are local, not fatal");
}

#[test]
fn send_response_without_status_is_rejected() {
  // A response with no `:status` cannot be classified interim vs final, so it is a malformed
  // response (a caller bug) regardless of `last`.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id], "request observed");
  assert_eq!(
    h.server
      .send_response(id, &[("x-only", "no-status")][..], true),
    Err(Error::Protocol(H3Error::MessageError)),
    "a response with no :status is unclassifiable"
  );
  assert!(!h.server.is_failed(), "the refusal is local, not fatal");
}

#[test]
fn interims_with_consistent_last_then_final_accepted() {
  // The positive path of the `:status`-derived finality: interim responses with the matching
  // `last = false`, then a final with `last = true`, all flow; a body follows the final.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).unwrap();
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![id], "request observed");
  h.server
    .send_response(id, &[(":status", "100")][..], false)
    .expect("interim 100 accepted");
  h.server
    .send_response(id, &[(":status", "103")][..], false)
    .expect("interim 103 accepted");
  // Body before the final is still premature even after interims.
  assert_eq!(
    h.server
      .send_data_on(id, bytes::Bytes::from_static(b"early")),
    Err(Error::Protocol(H3Error::FrameUnexpected)),
    "body after interims but before the final is premature"
  );
  h.server
    .send_response(id, &[(":status", "200")][..], true)
    .expect("final 200 accepted");
  h.server
    .send_data_on(id, bytes::Bytes::from_static(b"ok"))
    .expect("body after the final response is allowed");
  assert!(!h.server.is_failed(), "the connection stays live");
}

#[test]
fn send_data_before_established_errors() {
  // A fresh client (only `start`ed, no CONNECT exchange) cannot send tunnel DATA.
  let mut h = Harness::new();
  h.client.start().unwrap();
  assert!(h.client.send_data(b"x").is_err());
}

#[test]
fn server_receives_connect_protocol_setting() {
  let mut h = Harness::new();
  h.run_until_established();
  // The client received the server's SETTINGS, which advertise Extended CONNECT.
  let peer = h.client.peer_settings().expect("client has peer settings");
  assert!(peer.enable_connect_protocol());
  // The server received the client's SETTINGS (client does not advertise it).
  let peer = h.server.peer_settings().expect("server has peer settings");
  assert!(!peer.enable_connect_protocol());
}

#[test]
fn peer_settings_exposes_max_field_section_size() {
  // Both roles announce SETTINGS_MAX_FIELD_SECTION_SIZE = 65_536 so peers
  // know the decoded limit enforced on both static and dynamic header paths.
  let mut h = Harness::new();
  h.run_until_established();
  let expected = Some(crate::qpack::MAX_DECODED_FIELD_SECTION_BYTES as u64);
  let client_view = h.client.peer_settings().expect("client has peer settings");
  assert_eq!(
    client_view.max_field_section_size(),
    expected,
    "the server peer advertises MAX_FIELD_SECTION_SIZE = 65_536"
  );
  let server_view = h.server.peer_settings().expect("server has peer settings");
  assert_eq!(
    server_view.max_field_section_size(),
    expected,
    "the client peer advertises MAX_FIELD_SECTION_SIZE = 65_536"
  );
}

#[test]
fn bidirectional_tunnel_data() {
  let mut h = Harness::new();
  h.run_until_established();
  h.client.send_data(b"client->server").unwrap();
  h.server.send_data(b"server->client").unwrap();
  h.pump();
  assert_eq!(h.server_rx.as_slice(), b"client->server");
  assert_eq!(h.client_rx.as_slice(), b"server->client");
}

#[test]
fn close_enqueues_fin_transmit() {
  let mut h = Harness::new();
  h.run_until_established();
  h.client.close();
  // The next client transmit is an empty FIN on the request stream.
  let t = h.client.poll_transmit().expect("fin transmit");
  assert!(t.fin());
  assert!(t.bytes().is_empty());
  assert!(matches!(t.kind(), StreamKind::Existing(_)));
  // After close, further sends error.
  assert!(h.client.send_data(b"x").is_err());
}

#[test]
fn close_under_transmit_backpressure_eventually_emits_fin() {
  // If the transmit ring is full when `close()` is called, the empty FIN cannot
  // be enqueued immediately. It must NOT be dropped: once the driver drains the
  // ring via `poll_transmit`, the FIN is retried and eventually emitted (exactly
  // once) on the request stream.
  let mut h = Harness::new();
  h.run_until_established();
  let req_id = h.request_id.expect("request id assigned");
  // Fill the transmit ring completely (the ring holds TX_N slots).
  for _ in 0..super::queue::TX_N {
    h.client.send_data(b"x").expect("ring not yet full");
  }
  // The ring is now full; the next send would block.
  assert_eq!(h.client.send_data(b"x"), Err(Error::WouldBlock));
  // Close under this backpressure: the FIN cannot be enqueued right now.
  h.client.close();
  // Drain via repeated poll_transmit; a fin:true transmit on the request stream
  // must eventually appear (and exactly once).
  let mut fin_count = 0usize;
  let mut polls = 0usize;
  while let Some(t) = h.client.poll_transmit() {
    polls += 1;
    if t.fin() {
      assert!(
        matches!(t.kind(), StreamKind::Existing(id) if id == req_id),
        "FIN must target the request stream"
      );
      assert!(t.bytes().is_empty(), "the close FIN carries no payload");
      fin_count += 1;
    }
    // Guard against an infinite loop if the FIN were re-enqueued endlessly.
    assert!(polls < 100, "poll_transmit did not terminate");
  }
  assert_eq!(fin_count, 1, "the close FIN must be emitted exactly once");
}

#[test]
fn close_before_request_stream_exists_still_emits_fin() {
  // If `close()` is called before the request stream has been opened, the FIN is
  // held pending (no request id to target yet) and emitted once the stream id is
  // provided and the driver polls — never lost.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  // Close before any request stream id is assigned: the FIN cannot target a
  // stream yet, so it is held pending rather than dropped.
  c.close();
  // Draining the setup transmits now yields NO FIN (the request stream does not
  // exist yet).
  let mut saw_early_fin = false;
  while let Some(t) = c.poll_transmit() {
    saw_early_fin |= t.fin();
  }
  assert!(!saw_early_fin, "no FIN before the request stream exists");
  // The driver opens the request stream and reports its id.
  let req_id = StreamId::new(100);
  c.provide_stream(StreamRole::Request, req_id);
  // Now the deferred FIN is retried on the next poll and emitted exactly once.
  let mut fin_count = 0usize;
  while let Some(t) = c.poll_transmit() {
    if t.fin() && matches!(t.kind(), StreamKind::Existing(id) if id == req_id) {
      fin_count += 1;
    }
  }
  assert_eq!(
    fin_count, 1,
    "deferred close FIN must be emitted exactly once"
  );
}

#[test]
fn reset_enqueues_reset_event_and_closes() {
  let mut h = Harness::new();
  h.run_until_established();
  let req_id = h.request_id.expect("request id assigned");
  h.client.handle_stream_reset(req_id, 0x010c);
  let ev = h.client.poll_event().expect("reset event");
  assert!(matches!(ev, Event::Reset(0x010c)));
  assert!(h.client.send_data(b"x").is_err());
}

#[test]
fn server_accept_before_request_errors() {
  let mut s: Connection<Server> = Connection::new(Limits::new());
  s.start().unwrap();
  // No request HEADERS decoded (and no peer SETTINGS) yet → not ready to respond,
  // so accept_with is the retriable WouldBlock, not a terminal error.
  assert_eq!(s.accept_with(&RESPONSE[..]), Err(Error::WouldBlock));
}

#[test]
fn data_split_across_transmits_reassembles() {
  let mut h = Harness::new();
  h.run_until_established();
  h.client.send_data(b"aa").unwrap();
  h.client.send_data(b"bb").unwrap();
  h.client.send_data(b"cc").unwrap();
  h.pump();
  assert_eq!(h.server_rx.as_slice(), b"aabbcc");
}

#[test]
fn send_data_body_larger_than_slot_is_zero_copy_not_an_error() {
  // The DATA body is held zero-copy in the refcounted `DataBuf`, so only the small
  // frame header is bounded by a transmit slot: a body larger than `TX_CAP` is sent as
  // a vectored transmit whose body segment is the whole payload.
  let mut h = Harness::new();
  h.run_until_established();
  let big = std::vec![7u8; super::queue::TX_CAP + 1];
  h.client
    .send_data(&big)
    .expect("an over-slot body is held zero-copy");
  let t = h.client.poll_transmit().expect("vectored DATA transmit");
  let segs = t.segments();
  assert_eq!(segs.len(), 2, "DATA is vectored: [header, body]");
  assert_eq!(
    segs[1].len(),
    big.len(),
    "body segment is the whole payload"
  );
  assert!(segs[1].iter().all(|&b| b == 7));
}

#[test]
fn filling_transmit_queue_returns_would_block() {
  let mut h = Harness::new();
  h.run_until_established();
  // After establishment the client's transmit ring is drained; fill it without
  // draining. The ring holds TX_N slots, so by TX_N + 1 enqueues it is full.
  let mut last = Ok(());
  for _ in 0..(super::queue::TX_N + 1) {
    last = h.client.send_data(b"x");
    if last.is_err() {
      break;
    }
  }
  assert_eq!(last, Err(Error::WouldBlock));
}

#[test]
fn grease_uni_stream_is_ignored() {
  let mut c: Connection<Client> = Connection::new(Limits::new());
  let id = StreamId::new(43);
  let mut scratch = std::vec![0u8; 64];
  // 0x21 is a reserved/GREASE stream type (0x1f * N + 0x21); its bytes are
  // discarded with no frames and no error (RFC 9114 §6.2 / §9).
  {
    let mut frames = c
      .handle_stream(id, &[0x21, 0xaa, 0xbb], &mut scratch)
      .expect("grease uni stream must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Subsequent bytes on the same ignored stream are still discarded cleanly.
  {
    let mut frames = c
      .handle_stream(id, &[0xcc, 0xdd], &mut scratch)
      .expect("ignored stream stays ignored");
    assert!(frames.next().expect("no frames").is_none());
  }
}

#[test]
fn tunnel_client_fin_before_final_response_fails_with_message_error() {
  // A CONNECT client sent its request, and the server FINs the stream before any
  // response HEADERS: the response is incomplete, not a clean half-close. RFC 9114 §8.1
  // defines H3_REQUEST_INCOMPLETE (0x010d) for a client's stream, so the client fails
  // the connection with H3_MESSAGE_ERROR (0x010e), the code a General client resets the
  // stream with. The connection turns terminal, so a peer cannot FIN the request stream
  // before the CONNECT exchange and leave the connection stuck handshaking.
  let id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, id);
  let _ = c.handle_stream_fin(id);
  let error = match c.poll_event() {
    Some(Event::ConnError(error)) => error,
    other => panic!("expected a connection error, got {other:?}"),
  };
  assert_eq!(error, H3Error::MessageError);
  assert_eq!(
    error.code(),
    0x010e,
    "H3_MESSAGE_ERROR, not the server's H3_REQUEST_INCOMPLETE (0x010d)"
  );
  assert_eq!(c.poll_event(), None);
  assert!(
    c.is_terminal(),
    "a FIN before the CONNECT response makes the connection terminal"
  );
}

#[test]
fn handle_stream_fin_mid_frame_enqueues_conn_error() {
  let mut c: Connection<Client> = Connection::new(Limits::new());
  let id = StreamId::new(8);
  c.provide_stream(StreamRole::Request, id);
  // Feed one byte of a frame header (0x01 = HEADERS type, length varint missing),
  // leaving the FSM mid-frame; no items are produced yet. Scope the borrow so the
  // connection is free for the FIN call below.
  let mut scratch = std::vec![0u8; 64];
  {
    let mut frames = c
      .handle_stream(id, &[0x01], &mut scratch)
      .expect("partial header must not error");
    assert!(frames.next().expect("no frames yet").is_none());
  }
  // A FIN now ends the stream mid-frame: a connection-level frame error.
  let _ = c.handle_stream_fin(id);
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::FrameError)));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn malformed_response_headers_does_not_establish_without_draining() {
  // A client receiving a response HEADERS frame whose field section is malformed
  // in a LATER field line must surface the QPACK error from the FIRST
  // `Frames::next` pull EAGERLY — without the caller draining the yielded
  // `Frame`'s header set — and must NOT mark the tunnel established. The field
  // section is validated in full before any `Response` frame is yielded.
  //
  // This lazy fatal error routes through the centralized `fail` transition: the
  // connection becomes terminal and exactly one ConnError(QpackDecompressionFailed)
  // is enqueued (and NO Established).
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(8);
  c.provide_stream(StreamRole::Request, id);
  // A HEADERS frame: prefix 0x00 0x00; 0xd9 = indexed static `:status 200` (a
  // valid first field line); 0x80 = indexed line with the static (T) bit clear,
  // i.e. a dynamic-table reference this static-only decoder rejects.
  let fs = [0x00u8, 0x00, 0xd9, 0x80];
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(crate::frame::FrameType::Headers, fs.len() as u64, &mut hdr)
    .unwrap();
  let mut frame = std::vec::Vec::new();
  frame.extend_from_slice(&hdr[..hn]);
  frame.extend_from_slice(&fs);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(id, &frame, &mut sc)
      .expect("handle_stream itself only builds the iterator");
    // The FIRST frame pull is the error — the caller never drains a HeaderSet.
    assert!(matches!(
      frames.next(),
      Err(H3Error::QpackDecompressionFailed)
    ));
  }
  // The malformed response must NOT have established the tunnel ...
  assert!(
    !c.is_established(),
    "a malformed response field section must not establish the tunnel"
  );
  // ... and the lazy error routed through `fail`: the connection is now terminal
  // with exactly one ConnError(QpackDecompressionFailed), no Established.
  assert!(
    c.is_terminal(),
    "a lazy QPACK error makes the connection terminal"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed)),
    "the lazy QPACK error is surfaced as the terminal ConnError"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "no Established (or duplicate) event on a malformed response"
  );
}

#[test]
fn duplicate_control_stream_is_stream_creation_error() {
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // First control stream (uni type byte 0x00) on id 7 — OK.
  let _ = c.handle_stream(StreamId::new(7), &[0x00], &mut sc);
  // Second, different id 11, also control → H3_STREAM_CREATION_ERROR.
  assert!(matches!(
    c.handle_stream(StreamId::new(11), &[0x00], &mut sc).err(),
    Some(Error::Protocol(H3Error::StreamCreation))
  ));
}

#[test]
fn reregistering_same_critical_stream_id_is_ok() {
  // Re-seeing the same id for the same critical role is a no-op, not an error.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let _ = c.handle_stream(StreamId::new(11), &[0x00], &mut sc);
  // Feeding the same id again (its type byte was already consumed; further bytes
  // route through the registered handler) must not be a stream-creation error.
  assert!(c.handle_stream(StreamId::new(11), &[], &mut sc).is_ok());
}

#[test]
fn control_stream_fin_is_closed_critical() {
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let _ = c.handle_stream(StreamId::new(11), &[0x00], &mut sc); // register control stream
  let _ = c.handle_stream_fin(StreamId::new(11));
  assert!(matches!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  ));
}

// ── client sends the CONNECT request only after the peer's SETTINGS (RFC 8441) ──

/// A peer (server) control stream's bytes: the type byte 0x00 followed by a
/// SETTINGS frame whose payload is `settings_payload`.
fn peer_control_settings(settings_payload: &[u8]) -> Vec<u8> {
  let len = u8::try_from(settings_payload.len()).expect("tiny settings payload");
  let mut v = std::vec![0x00u8, 0x04, len]; // ctrl type, SETTINGS frame type, length
  v.extend_from_slice(settings_payload);
  v
}

/// Drains and discards a connection's queued transmits, returning their count.
fn drain_transmits<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>) -> usize {
  let mut n = 0usize;
  while c.poll_transmit().is_some() {
    n += 1;
  }
  n
}

/// Feeds a fresh client its setup transmits, then the peer's control-stream
/// SETTINGS (`settings_payload`), so `open_with` can be exercised against a known
/// peer-SETTINGS state. Leaves the transmit ring drained.
fn client_after_peer_settings(settings_payload: &[u8]) -> Connection<Client> {
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("client start");
  drain_transmits(&mut c);
  let bytes = peer_control_settings(settings_payload);
  let mut sc = [0u8; 128];
  {
    let mut frames = c
      .handle_stream(StreamId::new(3), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  c
}

#[test]
fn open_with_before_peer_settings_is_would_block() {
  // `open_with` must be called only AFTER the peer's SETTINGS arrive. Before then
  // there is no opt-in to check, so it returns WouldBlock — the caller pumps more
  // inbound bytes and retries. The request is NOT enqueued.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::WouldBlock),
    "open_with before peer SETTINGS must be WouldBlock"
  );
  assert!(
    c.poll_transmit().is_none(),
    "no request transmit before the peer's SETTINGS are known"
  );
  // The connection is healthy: WouldBlock is retriable, not terminal.
  assert!(!c.is_terminal());
  assert_eq!(c.poll_event(), None);
}

#[test]
fn open_with_after_opt_in_enqueues_the_request() {
  // After the peer's SETTINGS advertise ENABLE_CONNECT_PROTOCOL=1, `open_with`
  // returns Ok and enqueues the CONNECT request HEADERS as an OpenRequest.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  assert!(
    c.peer_settings()
      .expect("peer settings stored")
      .enable_connect_protocol()
  );
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c.poll_transmit().expect("request enqueued after opt-in");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  assert!(!t.bytes().is_empty());
  // No error event on the conformant opt-in path.
  assert_eq!(c.poll_event(), None);
}

#[test]
fn open_with_second_call_is_noop_ok() {
  // The request is sent exactly once: a second `open_with` after the first
  // succeeded is a no-op Ok and enqueues no further request transmit.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("first open_with");
  // Drain the request transmit produced by the first call.
  assert!(drain_transmits(&mut c) >= 1);
  // The second call is Ok but produces nothing.
  c.open_with(&CONNECT_REQUEST[..])
    .expect("second open_with is a no-op Ok");
  assert!(
    c.poll_transmit().is_none(),
    "a second open_with must not enqueue another request"
  );
}

#[test]
fn open_with_when_peer_opted_out_is_extended_connect_unsupported() {
  // A peer that omits ENABLE_CONNECT_PROTOCOL (or sends value 0) is making a
  // VALID refusal to support Extended CONNECT (RFC 9220 / RFC 8441), NOT a
  // protocol violation. `open_with` returns ExtendedConnectUnsupported (synchronous
  // opt-out) without sending the request; the connection stays healthy.
  let mut c = client_after_peer_settings(&[]); // empty payload = ENABLE_CONNECT_PROTOCOL absent
  assert!(
    !c.peer_settings()
      .expect("peer settings stored")
      .enable_connect_protocol()
  );
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::ExtendedConnectUnsupported),
    "opt-out must surface as ExtendedConnectUnsupported"
  );
  // The request must NOT be sent (no transmit at all).
  assert!(
    c.poll_transmit().is_none(),
    "no request transmit when the peer does not support Extended CONNECT"
  );
  // The opt-out is not a connection error: the connection is healthy, no event.
  assert!(
    !c.is_terminal(),
    "a conformant non-Extended-CONNECT peer must not close the connection"
  );
  assert_eq!(c.poll_event(), None);
}

#[test]
fn open_with_explicit_opt_out_value_zero_is_extended_connect_unsupported() {
  // The peer explicitly sends ENABLE_CONNECT_PROTOCOL=0 (id 0x08, value 0x00):
  // still a valid opt-out, so `open_with` is ExtendedConnectUnsupported.
  let mut c = client_after_peer_settings(&[0x08, 0x00]);
  assert!(
    !c.peer_settings()
      .expect("peer settings stored")
      .enable_connect_protocol()
  );
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::ExtendedConnectUnsupported)
  );
  assert!(c.poll_transmit().is_none());
  assert!(!c.is_terminal());
}

#[test]
fn open_with_over_peer_max_field_section_size_is_field_section_too_large() {
  // The peer opts in to Extended CONNECT AND advertises a tiny
  // MAX_FIELD_SECTION_SIZE (id 0x06, value 10). A normal CONNECT request's decoded
  // field-section size (each field's name+value length + 32 overhead) far exceeds
  // 10, so `open_with` returns FieldSectionTooLarge and sends nothing.
  // Payload: ENABLE_CONNECT_PROTOCOL=1 (0x08,0x01) AND MAX_FIELD_SECTION_SIZE=10
  // (0x06,0x0a).
  let mut c = client_after_peer_settings(&[0x08, 0x01, 0x06, 0x0a]);
  let peer = c.peer_settings().expect("peer settings stored");
  assert!(peer.enable_connect_protocol());
  assert_eq!(peer.max_field_section_size(), Some(10));
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::FieldSectionTooLarge),
    "a request over the peer's MAX_FIELD_SECTION_SIZE must be rejected"
  );
  assert!(
    c.poll_transmit().is_none(),
    "no request transmit when the field section is too large"
  );
  // Field-section-too-large is a synchronous send-time refusal, not a teardown.
  assert!(!c.is_terminal());
  assert_eq!(c.poll_event(), None);
}

#[test]
fn open_with_within_peer_max_field_section_size_succeeds() {
  // With a generous MAX_FIELD_SECTION_SIZE (id 0x06, value 0x4000 = 16384, encoded
  // as the 4-byte varint 0x80 0x00 0x40 0x00) plus opt-in, a normal CONNECT request
  // fits and `open_with` succeeds.
  let mut c = client_after_peer_settings(&[0x08, 0x01, 0x06, 0x80, 0x00, 0x40, 0x00]);
  let peer = c.peer_settings().expect("peer settings stored");
  assert!(peer.enable_connect_protocol());
  assert_eq!(peer.max_field_section_size(), Some(16384));
  c.open_with(&CONNECT_REQUEST[..])
    .expect("a request within the limit must be sent");
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
}

#[test]
fn accept_with_over_peer_max_field_section_size_is_field_section_too_large() {
  // Server symmetry: if the peer (client) advertised a tiny MAX_FIELD_SECTION_SIZE,
  // `accept_with` rejects an oversized response with FieldSectionTooLarge. Feed the
  // server a client control stream carrying MAX_FIELD_SECTION_SIZE=10 (0x06,0x0a),
  // register the request stream, then accept a multi-field response.
  let mut s = Connection::<Server>::new(Limits::new());
  s.start().unwrap();
  drain_transmits(&mut s);
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x06, 0x0a]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert_eq!(
    s.peer_settings()
      .expect("peer settings stored")
      .max_field_section_size(),
    Some(10)
  );
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  // The request HEADERS must be decoded before the response is sized/sent. (This
  // inbound decode is not bounded by the peer's outbound MAX_FIELD_SECTION_SIZE.)
  deliver_connect_request(&mut s, StreamId::new(0));
  // A response whose decoded field-section size (>= 32 for one field) exceeds 10.
  let big_response: [(&str, &str); 2] = [(":status", "200"), ("sec-websocket-accept", "abc")];
  assert_eq!(
    s.accept_with(&big_response[..]),
    Err(Error::FieldSectionTooLarge),
    "an oversized response must be rejected against a peer's MAX_FIELD_SECTION_SIZE"
  );
  // Rejected synchronously without establishing or sending.
  assert!(!s.is_established());
  assert!(s.poll_transmit().is_none());
}

// ── server parity: accept_with gates on peer SETTINGS and is exactly-once ───────

/// Feeds a fresh server its setup transmits, then registers the request stream;
/// the peer's (client's) control-stream SETTINGS are NOT yet delivered, so this is
/// the pre-SETTINGS state in which `accept_with` must block. Leaves the transmit
/// ring drained.
fn server_request_registered_no_peer_settings() -> Connection<Server> {
  let mut s = Connection::<Server>::new(Limits::new());
  s.start().expect("server start");
  drain_transmits(&mut s);
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  s
}

/// A HEADERS frame carrying `fields` as its QPACK field section, ready to feed on a
/// request stream (`[frame header][field section]`).
fn request_headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
  let mut fs = [0u8; 256];
  let n = crate::qpack::encode_field_section(fields.iter().copied(), &mut fs)
    .expect("CONNECT field section encodes");
  let fs = &fs[..n];
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(crate::frame::FrameType::Headers, fs.len() as u64, &mut hdr)
    .expect("HEADERS frame header encodes");
  let mut v = Vec::new();
  v.extend_from_slice(&hdr[..hn]);
  v.extend_from_slice(fs);
  v
}

/// A HEADERS frame whose field-section body is the RAW QPACK bytes `qpack` (not
/// re-encoded), so a test can feed a deliberately MALFORMED section (e.g. a dynamic
/// reference this static-only decoder rejects). `[frame header][qpack]`.
fn headers_frame_from_qpack(qpack: &[u8]) -> Vec<u8> {
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(
    crate::frame::FrameType::Headers,
    qpack.len() as u64,
    &mut hdr,
  )
  .expect("HEADERS frame header encodes");
  let mut v = Vec::new();
  v.extend_from_slice(&hdr[..hn]);
  v.extend_from_slice(qpack);
  v
}

/// A DATA frame carrying `payload`: `[frame header][payload]`. Used to advance a recv
/// FSM into `Phase::Body` (so a following HEADERS section parses as `Trailers`).
fn data_frame(payload: &[u8]) -> Vec<u8> {
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(
    crate::frame::FrameType::Data,
    payload.len() as u64,
    &mut hdr,
  )
  .expect("DATA frame header encodes");
  let mut v = Vec::new();
  v.extend_from_slice(&hdr[..hn]);
  v.extend_from_slice(payload);
  v
}

/// A field section that decodes (valid QPACK) but is SEMANTICALLY invalid as the given
/// kind — here a `:status` pseudo-header, forbidden in a trailers section (RFC 9114
/// §4.3). Wrapped as a HEADERS frame. The QPACK is well-formed, so the error surfaces
/// from the semantic `validate`, not the decode — exercising the validation half of the
/// shared acceptance routine on a NON-first section.
fn trailers_frame_with_pseudo_header() -> Vec<u8> {
  request_headers_frame(&[(":status", "200")][..])
}

/// A raw QPACK field section whose PREFIX is malformed: the Required Insert Count byte is
/// `0x80` (128 ≠ 0), which this static-only decoder rejects (`QpackDecompressionFailed`)
/// EAGERLY in `decode_field_section_into` — before any field line. On a NON-first (trailers)
/// section the decode runs before the semantic `validate`, so this shape pins the
/// requirement that a malformed-prefix trailers section route through `fail_or_reset`,
/// not return a silent `Err`.
const MALFORMED_QPACK_PREFIX: [u8; 2] = [0x80, 0x00];

/// A raw QPACK field section with a valid 2-byte prefix but a malformed FIRST field line
/// (`0x80` = a dynamic-table reference this static-only decoder rejects), and NO `:status`
/// before it. As a non-first INTERIM section the `:status` scan (`response_is_interim`)
/// hits the decode error before any `:status`, so it exercises the path that must route
/// through `fail_or_reset` rather than return a silent `Err`.
const MALFORMED_QPACK_FIRST_LINE: [u8; 3] = [0x00, 0x00, 0x80];

/// Delivers the peer's CONNECT request HEADERS to `s` on the request stream
/// `req_id`, asserting the server yields exactly the `Frame::Request` (which sets
/// `request_received`, the gate `accept_with` waits on). The request stream must
/// already be registered (via `provide_stream`).
fn deliver_connect_request(s: &mut Connection<Server>, req_id: StreamId) {
  let frame = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut sc = std::vec![0u8; 512];
  let mut frames = s
    .handle_stream(req_id, &frame, &mut sc)
    .expect("request HEADERS decode");
  let mut saw_request = false;
  while let Some(f) = frames.next().expect("request frame") {
    match f {
      Frame::Request(mut hs) => {
        saw_request = true;
        while hs.next().expect("req header").is_some() {}
      }
      Frame::Response { .. }
      | Frame::Trailers(_)
      | Frame::Data(_)
      | Frame::PushPromise(_)
      | Frame::HeadersTooLarge => {
        panic!("expected only the request HEADERS")
      }
    }
  }
  assert!(
    saw_request,
    "the server must yield the CONNECT request HEADERS"
  );
}

#[test]
fn accept_with_does_not_wait_for_the_peers_settings() {
  // QUIC streams are unordered, so the request stream (and this call) can arrive before the
  // client's control-stream SETTINGS. Until they are here there is no limit for a field
  // section (RFC 9114 §7.2.4.2), so the tunnel is accepted.
  let mut s = server_request_registered_no_peer_settings();
  assert_eq!(s.accept_with(&RESPONSE[..]), Err(Error::WouldBlock));
  deliver_connect_request(&mut s, StreamId::new(0));
  assert_eq!(s.accept_with(&RESPONSE[..]), Ok(()));
  assert!(s.peer_settings().is_none(), "and nobody is told otherwise");
  assert!(s.is_established());
  assert_eq!(s.poll_event(), Some(Event::Established));
  let early = s.poll_transmit().expect("the response").bytes().to_vec();
  // The same octets go out after the SETTINGS.
  let mut s = server_ready_to_accept();
  assert_eq!(s.accept_with(&RESPONSE[..]), Ok(()));
  assert_eq!(s.poll_transmit().expect("the response").bytes(), early);
}

#[test]
fn accept_with_after_peer_settings_succeeds() {
  // Once the client's request is decoded, the same `accept_with` that previously returned
  // WouldBlock now succeeds: the response HEADERS are enqueued, the tunnel is established,
  // and Event::Established is pushed.
  let mut s = server_request_registered_no_peer_settings();
  assert_eq!(s.accept_with(&RESPONSE[..]), Err(Error::WouldBlock));
  // Deliver the client's control-stream SETTINGS.
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(s.peer_settings().is_some(), "peer SETTINGS now decoded");
  // Peer SETTINGS alone are not enough: the request HEADERS must also be decoded
  // (the request stream id was registered when the stream opened, before HEADERS).
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::WouldBlock),
    "accept_with before the request HEADERS are decoded must be WouldBlock"
  );
  // Deliver the peer's CONNECT request HEADERS; now `request_received` is set.
  deliver_connect_request(&mut s, StreamId::new(0));
  // The retry now succeeds.
  s.accept_with(&RESPONSE[..])
    .expect("accept_with after the peer's SETTINGS and request must succeed");
  assert!(s.is_established(), "the tunnel is now established");
  let t = s.poll_transmit().expect("response HEADERS enqueued");
  assert!(matches!(t.kind(), StreamKind::Existing(_)));
  assert!(!t.bytes().is_empty());
  assert_eq!(s.poll_event(), Some(Event::Established));
}

/// A server whose peer SETTINGS are decoded AND whose CONNECT request HEADERS have been
/// observed, so `accept_with`'s readiness gates are open and the only remaining decision
/// is the response itself. The request is on stream 0 (`request_id`).
fn server_ready_to_accept() -> Connection<Server> {
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  deliver_connect_request(&mut s, StreamId::new(0));
  s
}

#[test]
fn accept_with_rejects_non_2xx_status_and_commits_nothing() {
  // `accept_with` ESTABLISHES the tunnel, so a CONNECT acceptance MUST be a valid 2xx final
  // response (RFC 9114 §4.4). A missing / malformed / interim (1xx) / non-2xx final
  // (3xx–5xx) `:status` must be rejected with MessageError BEFORE anything is committed: no
  // response transmit, no `Established`, the tunnel NOT established, the connection still
  // live (a local caller bug, retriable with a valid response).
  let cases: &[(&str, &[(&str, &str)])] = &[
    ("interim 103", &[(":status", "103")]),
    ("interim 100", &[(":status", "100")]),
    ("non-2xx final 404", &[(":status", "404")]),
    ("non-2xx final 503", &[(":status", "503")]),
    ("malformed 2xx-but-too-long", &[(":status", "2000")]),
    ("malformed non-digit", &[(":status", "2xx")]),
    ("no :status", &[("x-foo", "bar")]),
  ];
  for (label, resp) in cases {
    let mut s = server_ready_to_accept();
    assert_eq!(
      s.accept_with(*resp),
      Err(Error::Protocol(H3Error::MessageError)),
      "accept_with({label}) must be rejected as MessageError"
    );
    assert!(
      s.poll_transmit().is_none(),
      "accept_with({label}) must commit NO response transmit"
    );
    assert!(
      !s.is_established(),
      "accept_with({label}) must NOT establish the tunnel"
    );
    assert!(
      !matches!(s.poll_event(), Some(Event::Established)),
      "accept_with({label}) must NOT emit Event::Established"
    );
    assert!(
      !s.is_terminal(),
      "a rejected (local caller-bug) accept_with leaves the connection live"
    );
    // The readiness gates are still open: a VALID 2xx now succeeds on the same connection.
    s.accept_with(&RESPONSE[..])
      .unwrap_or_else(|e| panic!("a valid 2xx after a rejected {label} must succeed: {e:?}"));
    assert!(
      s.is_established(),
      "the retry with a 2xx establishes the tunnel"
    );
    assert_eq!(s.poll_event(), Some(Event::Established));
  }
}

#[test]
fn accept_with_rejects_structurally_malformed_response_and_commits_nothing() {
  // `accept_with` ESTABLISHES the tunnel, so its response field section must be a
  // structurally valid RESPONSE (RFC 9114 §4), not merely a 2xx. A duplicate or misplaced
  // `:status`, a request pseudo-header, or a forbidden connection-specific / uppercase
  // field must be rejected with MessageError BEFORE anything is committed: no response
  // transmit, no `Established`, the tunnel NOT established, the connection still live. Each
  // of these cases carries a valid 2xx `:status`, so the full structural validator (not a
  // `:status` class check alone) is what must reject the malformed field section.
  let cases: &[(&str, &[(&str, &str)])] = &[
    // A valid 2xx `:status`, but DUPLICATED — the class check alone would pass it.
    (
      "duplicate :status",
      &[(":status", "200"), (":status", "201")],
    ),
    // A pseudo-header AFTER a regular field (misplaced).
    (
      "misplaced pseudo after regular",
      &[("x-foo", "bar"), (":status", "200")],
    ),
    // A request pseudo-header in a response.
    (
      "request pseudo in response",
      &[(":status", "200"), (":method", "GET")],
    ),
    // Forbidden connection-specific fields (RFC 9114 §4.2).
    (
      "forbidden connection field",
      &[(":status", "200"), ("connection", "keep-alive")],
    ),
    (
      "forbidden transfer-encoding",
      &[(":status", "200"), ("transfer-encoding", "chunked")],
    ),
    // An uppercase field name (§4.2: names MUST be lowercase).
    (
      "uppercase field name",
      &[(":status", "200"), ("X-Foo", "bar")],
    ),
  ];
  for (label, resp) in cases {
    let mut s = server_ready_to_accept();
    assert_eq!(
      s.accept_with(*resp),
      Err(Error::Protocol(H3Error::MessageError)),
      "accept_with({label}) must be rejected as MessageError"
    );
    assert!(
      s.poll_transmit().is_none(),
      "accept_with({label}) must commit NO response transmit"
    );
    assert!(
      !s.is_established(),
      "accept_with({label}) must NOT establish the tunnel"
    );
    assert!(
      !matches!(s.poll_event(), Some(Event::Established)),
      "accept_with({label}) must NOT emit Event::Established"
    );
    assert!(
      !s.is_terminal(),
      "a rejected (local caller-bug) accept_with leaves the connection live"
    );
    // The readiness gates are still open: a VALID 2xx now succeeds on the same connection,
    // proving the rejected call advanced no send-state and reserved nothing.
    s.accept_with(&RESPONSE[..])
      .unwrap_or_else(|e| panic!("a valid 2xx after a rejected {label} must succeed: {e:?}"));
    assert!(
      s.is_established(),
      "the retry with a valid 2xx establishes the tunnel"
    );
    assert_eq!(s.poll_event(), Some(Event::Established));
  }
}

#[test]
fn accept_with_accepts_2xx_other_than_200() {
  // The 2xx check is the whole class, not just 200: a 201 CONNECT acceptance establishes
  // the tunnel exactly like 200 (the existing tunnel tests use 200, which still works).
  let mut s = server_ready_to_accept();
  s.accept_with(&[(":status", "201")][..])
    .expect("a 201 acceptance establishes the tunnel");
  assert!(s.is_established(), "201 is a valid CONNECT acceptance");
  let t = s.poll_transmit().expect("response HEADERS enqueued");
  assert!(matches!(t.kind(), StreamKind::Existing(_)));
  assert!(!t.bytes().is_empty());
  assert_eq!(s.poll_event(), Some(Event::Established));
}

#[test]
fn accept_with_second_call_is_noop_ok() {
  // Server parity with the client's exactly-once `request_sent` guard: a single
  // CONNECT phase carries exactly one response HEADERS, so a second `accept_with`
  // after a successful one is a no-op Ok — no second HEADERS transmit and no second
  // Event::Established.
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  deliver_connect_request(&mut s, StreamId::new(0));
  s.accept_with(&RESPONSE[..]).expect("first accept_with");
  // Drain the response HEADERS and the Established event from the first call.
  assert!(drain_transmits(&mut s) >= 1);
  assert_eq!(s.poll_event(), Some(Event::Established));
  // The second call is Ok but enqueues nothing and pushes no further event.
  s.accept_with(&RESPONSE[..])
    .expect("second accept_with is a no-op Ok");
  assert!(
    s.poll_transmit().is_none(),
    "a second accept_with must not enqueue another response HEADERS"
  );
  assert_eq!(
    s.poll_event(),
    None,
    "a second accept_with must not push another Established"
  );
}

#[test]
fn accept_with_requires_request_headers_decoded_first() {
  // `provide_stream(Request, id)` registers the request stream id the moment the
  // QUIC stream opens — BEFORE any HEADERS are decoded. `accept_with` must NOT
  // treat that registration as "the request was received": it must block until
  // `handle_stream` has actually yielded the CONNECT request as `Frame::Request`.
  // Otherwise the server could respond and flip `established` without ever decoding
  // or validating the client's CONNECT request.
  let mut s = server_request_registered_no_peer_settings();
  // Make peer SETTINGS available so the SETTINGS gate is satisfied and we isolate
  // the request-received gate.
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(s.peer_settings().is_some(), "peer SETTINGS decoded");
  // The request stream id is registered, peer SETTINGS are in — but no request
  // HEADERS have been decoded yet, so accept_with still blocks.
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::WouldBlock),
    "accept_with must block until the request HEADERS are decoded"
  );
  assert!(
    s.poll_transmit().is_none(),
    "no response before the request"
  );
  assert!(!s.is_established(), "the tunnel must not be established");
  assert!(!s.is_terminal(), "WouldBlock is retriable, not a teardown");
  // Now decode the peer's CONNECT request HEADERS (yields Frame::Request).
  deliver_connect_request(&mut s, StreamId::new(0));
  // The retry now succeeds.
  s.accept_with(&RESPONSE[..])
    .expect("accept_with after Frame::Request must succeed");
  assert!(s.is_established());
  let t = s.poll_transmit().expect("response HEADERS enqueued");
  assert!(matches!(t.kind(), StreamKind::Existing(_)));
  assert_eq!(s.poll_event(), Some(Event::Established));
}

// ── the control stream rejects forbidden frames after SETTINGS (RFC 9114 §7.2) ─

/// Feeds `frame_bytes` on the peer control stream of a fresh server, after the
/// initial SETTINGS frame, returning the `handle_stream` result.
fn feed_after_settings(frame_bytes: &[u8]) -> Result<(), H3Error> {
  let mut c = Connection::<Server>::new(Limits::new());
  let mut sc = [0u8; 128];
  let id = StreamId::new(2);
  let map_err = |e: Error| match e {
    Error::Protocol(h3) => h3,
    other => panic!("unexpected non-protocol handle_stream error: {other:?}"),
  };
  // First, the control stream + a valid (empty) SETTINGS frame.
  let setup = peer_control_settings(&[]);
  c.handle_stream(id, &setup, &mut sc)
    .map(|_| ())
    .map_err(map_err)?;
  // Then the frame under test, on the (now registered) control stream.
  c.handle_stream(id, frame_bytes, &mut sc)
    .map(|_| ())
    .map_err(map_err)
}

#[test]
fn control_data_frame_after_settings_is_frame_unexpected() {
  // DATA frame (type 0x00, length 0) on the control stream after SETTINGS.
  assert_eq!(
    feed_after_settings(&[0x00, 0x00]),
    Err(H3Error::FrameUnexpected)
  );
}

#[test]
fn control_headers_frame_after_settings_is_frame_unexpected() {
  // HEADERS frame (type 0x01, length 0) on the control stream after SETTINGS.
  assert_eq!(
    feed_after_settings(&[0x01, 0x00]),
    Err(H3Error::FrameUnexpected)
  );
}

#[test]
fn duplicate_control_settings_is_frame_unexpected() {
  // A second SETTINGS frame (type 0x04, length 0) after the first.
  assert_eq!(
    feed_after_settings(&[0x04, 0x00]),
    Err(H3Error::FrameUnexpected)
  );
}

#[test]
fn unknown_control_frame_after_settings_is_ignored() {
  // A GREASE / unknown frame type (0x21) with a 2-byte payload is skipped.
  assert_eq!(feed_after_settings(&[0x21, 0x02, 0xaa, 0xbb]), Ok(()));
}

#[test]
fn reserved_control_frame_after_settings_is_frame_unexpected() {
  // An HTTP/2-reserved frame type (0x02, length 0) is forbidden on HTTP/3
  // (RFC 9114 §7.2.8): H3_FRAME_UNEXPECTED, not silently skipped.
  assert_eq!(
    feed_after_settings(&[0x02, 0x00]),
    Err(H3Error::FrameUnexpected)
  );
}

#[test]
fn goaway_control_frame_after_settings_is_accepted() {
  // GOAWAY (0x07) is a valid control-stream frame after SETTINGS (RFC 9114 §7.2.6).
  // A client's carries a push ID, so a server takes any value; here push ID 0. (The
  // payload `[0x07, 0x02, 0xaa, 0xbb]` is not accepted: a 4-byte varint cut to 2 bytes
  // is an H3_FRAME_ERROR, because GOAWAY is parsed — see
  // `malformed_goaway_payload_is_frame_error`.)
  assert_eq!(feed_after_settings(&[0x07, 0x01, 0x00]), Ok(()));
}

#[test]
fn push_promise_control_frame_after_settings_is_frame_unexpected() {
  // PUSH_PROMISE (0x05) is a push frame; we never enable server push, so on the
  // control stream it is unexpected (RFC 9114 §7.2.5).
  assert_eq!(
    feed_after_settings(&[0x05, 0x00]),
    Err(H3Error::FrameUnexpected)
  );
}

#[test]
fn non_settings_first_control_frame_is_missing_settings() {
  let mut c = Connection::<Server>::new(Limits::new());
  let mut sc = [0u8; 128];
  // Control stream type byte 0x00, then a DATA frame (type 0x00) as the FIRST
  // frame — the first control frame must be SETTINGS (RFC 9114 §6.2.1).
  let bytes = [0x00u8, 0x00, 0x00]; // ctrl type, DATA frame type, length 0
  assert_eq!(
    c.handle_stream(StreamId::new(2), &bytes, &mut sc).err(),
    Some(Error::Protocol(H3Error::MissingSettings))
  );
}

#[test]
fn oversized_control_settings_is_excessive_load_not_panic() {
  let mut c = Connection::<Server>::new(Limits::new());
  let mut sc = [0u8; 128];
  // A SETTINGS frame claiming a payload larger than the generous bounded buffer
  // (CTRL_CAP = 1024): type 0x04, length 0x44 0x01 (the 2-byte varint for 1025 >
  // 1024). This is implausibly large, so it is an excessive-load policy error
  // (H3_EXCESSIVE_LOAD), NOT a malformed-frame error — and never a panic.
  let bytes = [0x00u8, 0x04, 0x44, 0x01];
  assert_eq!(
    c.handle_stream(StreamId::new(2), &bytes, &mut sc).err(),
    Some(Error::Protocol(H3Error::ExcessiveLoad))
  );
}

#[test]
fn control_settings_with_grease_over_64_bytes_decodes() {
  // A conforming peer may include unknown / GREASE extension settings (RFC 9114
  // §7.2.4.1 / §9), legitimately pushing the SETTINGS payload well past 64 bytes.
  // With the bound at CTRL_CAP = 1024, such a payload must decode successfully and
  // still apply the KNOWN settings — never be rejected just for carrying GREASE.
  let mut payload = std::vec::Vec::new();
  // A known setting we expect to read back: ENABLE_CONNECT_PROTOCOL=1.
  payload.extend_from_slice(&[0x08, 0x01]);
  // Many unknown / GREASE settings (id 0x21, value 0x00 = 2 bytes each). 40 of them
  // add 80 bytes, so the total payload is 82 bytes (> 64, < 1024).
  for _ in 0..40 {
    payload.extend_from_slice(&[0x21, 0x00]);
  }
  assert!(
    payload.len() > 64 && payload.len() < 1024,
    "the GREASE-laden payload ({}) must straddle the old/new bounds",
    payload.len()
  );
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  // Build the control bytes manually: a payload of 82 bytes needs a real varint
  // length (the single-byte `peer_control_settings` helper only encodes lengths
  // < 64). [ctrl type 0x00][SETTINGS frame header][payload].
  let mut bytes = std::vec![0x00u8];
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(
    crate::frame::FrameType::Settings,
    payload.len() as u64,
    &mut hdr,
  )
  .expect("settings frame header encodes");
  bytes.extend_from_slice(&hdr[..hn]);
  bytes.extend_from_slice(&payload);
  let mut sc = std::vec![0u8; 256];
  {
    let mut frames = c
      .handle_stream(StreamId::new(3), &bytes, &mut sc)
      .expect("a GREASE-laden SETTINGS payload over 64 bytes must decode");
    assert!(frames.next().expect("no frames").is_none());
  }
  // The known setting was applied despite the surrounding GREASE.
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(
    peer.enable_connect_protocol(),
    "the known ENABLE_CONNECT_PROTOCOL setting must survive the GREASE"
  );
  // And the now-permitted CONNECT request can be sent as a result.
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
}

#[test]
fn control_settings_split_across_calls_reassembles() {
  // The SETTINGS frame and its payload arrive split across several feeds; the
  // continuous parser must reassemble and decode it.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let id = StreamId::new(3);
  let mut sc = [0u8; 128];
  // Full peer control bytes: type byte + SETTINGS(enable_connect_protocol=1).
  let full = peer_control_settings(&[0x08, 0x01]);
  for chunk in full.chunks(1) {
    let mut frames = c.handle_stream(id, chunk, &mut sc).expect("split ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Once fully reassembled the peer settings are stored, so the now-permitted
  // CONNECT request can be sent.
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(peer.enable_connect_protocol());
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
}

// ── inbound uni tracking: bounded, classified, never silently hidden ───────────

#[test]
fn grease_uni_continuation_is_discarded_not_reclassified() {
  // A tracked GREASE stream's continuation bytes are discarded *by lookup* — they
  // are never reinterpreted as a fresh stream-type varint (RFC 9114 §6.2/§9).
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(1003);
  // First chunk classifies id as GREASE (type 0x21 → Ignored).
  {
    let mut frames = c.handle_stream(id, &[0x21], &mut sc).expect("grease ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // A continuation chunk that *looks* like a control stream type (0x00) followed
  // by a SETTINGS frame must NOT register a control stream: the id is already
  // tracked as Ignored, so these bytes are discarded.
  {
    let mut frames = c
      .handle_stream(id, &[0x00, 0x04, 0x00], &mut sc)
      .expect("grease continuation discarded");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(c.peer_settings().is_none(), "no SETTINGS were processed");
  assert_eq!(c.poll_event(), None);
}

#[test]
fn flooding_inbound_uni_streams_past_cap_is_excessive_load() {
  // A peer flooding more distinct GREASE uni streams than the tracking table
  // holds is failed with H3_EXCESSIVE_LOAD — never silently dropped (which would
  // let a later real control stream be hidden).
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // The first UNI_CAP distinct GREASE streams are tracked cleanly.
  for i in 0..(super::UNI_CAP as u64) {
    let id = StreamId::new(1003 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x21, 0xaa, 0xbb], &mut sc)
      .expect("grease uni stream under cap must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // The table is now full; one more distinct inbound uni stream overflows it.
  let overflow = StreamId::new(9999);
  assert_eq!(
    c.handle_stream(overflow, &[0x21, 0xaa], &mut sc).err(),
    Some(Error::Protocol(H3Error::ExcessiveLoad))
  );
}

#[test]
fn control_stream_after_grease_flood_is_still_classified() {
  // Saturation-then-control must NOT hide SETTINGS: a control stream opened after
  // several GREASE streams (while still under the cap) is classified and its
  // SETTINGS processed, so the client's CONNECT request can then be sent.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let mut sc = [0u8; 128];
  // Several GREASE uni streams first (well under UNI_CAP).
  for i in 0..(super::UNI_CAP as u64 - 4) {
    let id = StreamId::new(2003 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x21, 0xaa, 0xbb], &mut sc)
      .expect("grease uni stream must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Now the peer's REAL control stream (type 0x00 + SETTINGS enabling Extended
  // CONNECT). Its SETTINGS must be processed despite the preceding flood.
  let ctrl = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = c
      .handle_stream(StreamId::new(3), &ctrl, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // SETTINGS were processed (stored + opt-in observed) ...
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(peer.enable_connect_protocol());
  // ... and the now-permitted CONNECT request can be sent as a result.
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c
    .poll_transmit()
    .expect("request enqueued after control SETTINGS");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn duplicate_control_stream_survives_when_table_has_room() {
  // The duplicate-critical check fires by role, independent of GREASE entries.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // One real control stream (id 7), then some GREASE streams.
  let _ = c.handle_stream(StreamId::new(7), &[0x00], &mut sc);
  for i in 0..3u64 {
    let _ = c.handle_stream(StreamId::new(23 + 4 * i), &[0x21], &mut sc);
  }
  // A second control stream on a different id is still a creation error.
  assert_eq!(
    c.handle_stream(StreamId::new(11), &[0x00], &mut sc).err(),
    Some(Error::Protocol(H3Error::StreamCreation))
  );
}

#[test]
fn push_uni_stream_is_id_error() {
  // An inbound push unidirectional stream (leading type byte 0x01) is a peer
  // violation: this crate never enables server push (it never sends MAX_PUSH_ID,
  // so the max push id stays 0), so receiving a push stream is H3_ID_ERROR
  // (RFC 9114 §6.2.2 / §7.2.7) — NOT a silently-ignored GREASE stream.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // 0x01 = push stream type, then some would-be push payload.
  assert_eq!(
    c.handle_stream(StreamId::new(7), &[0x01, 0xaa, 0xbb], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError)),
    "a push unidirectional stream must fail the connection with H3_ID_ERROR"
  );
}

#[test]
fn push_uni_stream_with_split_type_varint_is_id_error() {
  // The push type 0x01 encoded as a 2-byte varint (0x40 0x01) split across two
  // feeds must still classify to H3_ID_ERROR once the type completes — the
  // partial first byte stays Pending, then the second byte resolves to push.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  {
    let mut frames = c
      .handle_stream(id, &[0x40], &mut sc)
      .expect("partial type varint must not error yet");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert_eq!(
    c.handle_stream(id, &[0x01], &mut sc).err(),
    Some(Error::Protocol(H3Error::IdError)),
    "a push type completing across feeds is still H3_ID_ERROR"
  );
}

#[test]
fn fin_on_classified_ignored_uni_stream_frees_its_slot() {
  // A cleanly FINed *classified Ignored* (GREASE / extension) uni stream must
  // free its tracking slot. Otherwise a peer could open + FIN UNI_CAP GREASE
  // streams to wedge the bounded table and have the real inbound control stream
  // rejected with H3_EXCESSIVE_LOAD — a connection kill-switch.
  //
  // Open UNI_CAP distinct GREASE streams (each a complete 1-byte type varint
  // 0x21 -> Ignored, so they are CLASSIFIED, not merely Pending), cleanly FIN all
  // of them, then open the peer's real control stream: it must classify and
  // process SETTINGS with no ExcessiveLoad, proving the FINed Ignored streams
  // released their slots.
  // An overflow is connection-fatal (ExcessiveLoad routes through `fail`), so this
  // test must NOT trip the overflow on the live connection: it proves slot-freeing
  // directly by re-tracking UNI_CAP fresh streams after the FINs. (A separate test
  // asserts that an overflow is the terminal ConnError(ExcessiveLoad).)
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let mut sc = std::vec![0u8; 128];
  // Fill the whole table with classified-Ignored GREASE streams.
  for i in 0..(super::UNI_CAP as u64) {
    let id = StreamId::new(3003 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x21, 0xaa, 0xbb], &mut sc)
      .expect("grease uni stream under cap must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Cleanly FIN every GREASE stream: each closed extension stream must free its
  // slot, and FINing an Ignored stream is NOT a closed-critical-stream error.
  for i in 0..(super::UNI_CAP as u64) {
    let _ = c.handle_stream_fin(StreamId::new(3003 + 4 * i));
  }
  assert_eq!(
    c.poll_event(),
    None,
    "FINing Ignored streams produces no events"
  );
  assert!(
    !c.is_terminal(),
    "FINing Ignored streams (no overflow tripped) keeps the connection healthy"
  );
  // With the slots freed, the peer's REAL control stream (type 0x00 + SETTINGS
  // enabling Extended CONNECT) must now classify and have its SETTINGS processed
  // — no ExcessiveLoad.
  let ctrl = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = c
      .handle_stream(StreamId::new(3), &ctrl, &mut sc)
      .expect("control stream must classify after FINed GREASE streams freed slots");
    assert!(frames.next().expect("no frames").is_none());
  }
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(peer.enable_connect_protocol());
  // And the now-permitted CONNECT request can be sent as a result.
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c
    .poll_transmit()
    .expect("request enqueued after control SETTINGS");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  assert_eq!(c.poll_event(), None);
}

// ── partial type-varint tracking shares the unified bounded table ──

#[test]
fn partial_type_varints_do_not_block_a_later_control_stream() {
  // Several inbound uni streams that each send only ONE byte of a multi-byte
  // stream-type varint (and then stop) must share the single bounded table rather
  // than a separate partial-tracking table that could be exhausted to falsely
  // reject a later real control stream. As long as the total stays under UNI_CAP,
  // the control stream is classified and its SETTINGS processed.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let mut sc = [0u8; 128];
  // 0x40 is the first byte of a 2-byte QUIC varint (prefix 0b01); on its own it
  // is a truncated (incomplete) type varint, so each of these streams stays
  // Pending. Four such streams, all sharing the one bounded table.
  for i in 0..4u64 {
    let id = StreamId::new(503 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x40], &mut sc)
      .expect("partial type varint must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // The peer's REAL control stream now arrives (type 0x00 + SETTINGS opt-in). It
  // must still be classified despite the four lingering partials.
  let ctrl = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = c
      .handle_stream(StreamId::new(3), &ctrl, &mut sc)
      .expect("control stream classified despite partial-varint streams");
    assert!(frames.next().expect("no frames").is_none());
  }
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(peer.enable_connect_protocol());
  // And the now-permitted CONNECT request can be sent as a result.
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c
    .poll_transmit()
    .expect("request enqueued after control SETTINGS");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn fin_on_partial_type_varint_stream_frees_its_slot() {
  // A FIN on a stream that only ever sent a partial type varint frees its slot
  // (the stream closed before declaring its type), so a later new stream can still
  // be tracked. Fill the table to its last slot with partials, FIN one of them,
  // then a fresh stream must still be accepted.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // Reserve all UNI_CAP slots as Pending (each sends one byte of a 2-byte varint).
  // (An overflow is connection-fatal, so this test proves slot-freeing directly —
  // fill to the last slot, FIN one, then a fresh stream is accepted — without
  // tripping the overflow on the live connection.)
  for i in 0..(super::UNI_CAP as u64) {
    let id = StreamId::new(703 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x40], &mut sc)
      .expect("partial type varint under cap must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // FIN the first partial stream: closing before declaring a type frees its slot
  // and must NOT be treated as a closed critical stream (no ConnError event).
  let _ = c.handle_stream_fin(StreamId::new(703));
  assert_eq!(c.poll_event(), None, "pending-stream FIN is not critical");
  assert!(!c.is_terminal(), "a pending-stream FIN keeps it healthy");
  // With a slot freed, a fresh inbound uni stream is accepted again.
  let mut frames = c
    .handle_stream(StreamId::new(9003), &[0x21, 0xaa], &mut sc)
    .expect("a freed slot lets a new stream be tracked");
  assert!(frames.next().expect("no frames").is_none());
}

#[test]
fn flooding_partial_type_varint_streams_past_cap_is_excessive_load() {
  // Exceeding UNI_CAP with streams that are only ever Pending (partial type
  // varints) is H3_EXCESSIVE_LOAD — the SAME bound as classified streams — not a
  // StreamCreation error.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  for i in 0..(super::UNI_CAP as u64) {
    let id = StreamId::new(803 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x40], &mut sc)
      .expect("partial uni stream under cap must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // One more distinct (still-partial) inbound uni stream overflows the table.
  assert_eq!(
    c.handle_stream(StreamId::new(8891), &[0x40], &mut sc).err(),
    Some(Error::Protocol(H3Error::ExcessiveLoad))
  );
  // The overflow is connection-fatal — it routes through `fail`, making the
  // connection terminal and enqueuing exactly one ConnError(ExcessiveLoad).
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ExcessiveLoad))
  );
  assert_eq!(
    c.poll_event(),
    None,
    "exactly one ConnError for the overflow"
  );
  assert!(c.is_terminal(), "an ExcessiveLoad overflow is terminal");
}

#[test]
fn split_type_varint_completes_then_classifies_control() {
  // A 2-byte type varint split across two calls (first byte, then the second)
  // must reassemble in the single slot and classify correctly. 0x40 0x00 is the
  // 2-byte encoding of 0 (the control stream type), followed by a SETTINGS frame.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let mut sc = [0u8; 128];
  let id = StreamId::new(3);
  // First byte of the type varint only — stays Pending, no role yet.
  {
    let mut frames = c.handle_stream(id, &[0x40], &mut sc).expect("partial ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Second byte completes the type varint (= 0, control), then the SETTINGS frame
  // (type 0x04, len 2, ENABLE_CONNECT_PROTOCOL=1). All in one continuation feed.
  {
    let mut frames = c
      .handle_stream(id, &[0x00, 0x04, 0x02, 0x08, 0x01], &mut sc)
      .expect("control classified after the split type varint");
    assert!(frames.next().expect("no frames").is_none());
  }
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(peer.enable_connect_protocol());
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
}

// ── outbound HEADERS are measured AND encoded in a SINGLE traversal ──────

/// A `Headers` supplier whose `for_each` emits a DIFFERENT field section on each
/// call: the first traversal yields a small section (one short field), every
/// later traversal a large one (many fields). A two-pass design (size pass then
/// encode pass) would measure the small first section, pass the limit check, then
/// encode the large second section — sending bytes that were never validated. The
/// single-pass design measures and encodes the SAME (first) traversal, so the
/// bytes sent are exactly the bytes validated.
struct ShrinkingHeaders {
  calls: core::cell::Cell<u32>,
}

impl ShrinkingHeaders {
  const fn new() -> Self {
    Self {
      calls: core::cell::Cell::new(0),
    }
  }
}

impl Headers for ShrinkingHeaders {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    let n = self.calls.get();
    self.calls.set(n.saturating_add(1));
    if n == 0 {
      // First traversal: a small, VALID plain CONNECT (well within any sane limit) —
      // the outbound validator now runs on this same pass, so the section must be a
      // well-formed request, not just small.
      f(crate::headers::HeaderField::new(":method", b"CONNECT"));
      f(crate::headers::HeaderField::new(
        ":authority",
        b"example.com",
      ));
    } else {
      // Any later traversal: a much larger section (would blow a tiny limit).
      for _ in 0..16 {
        f(crate::headers::HeaderField::new(
          "x-large-header-name",
          b"a-fairly-long-header-value-component",
        ));
      }
    }
    Ok(())
  }
}

#[test]
fn open_with_single_pass_sends_exactly_the_validated_field_section() {
  // With a non-replayable supplier, `open_with` must encode and size-account the
  // SAME traversal. We use a generous limit so the FIRST (small) section passes;
  // the single-pass design must then send exactly that small section — never the
  // larger section a SECOND traversal would emit.
  let mut c = client_after_peer_settings(&[0x08, 0x01, 0x06, 0x80, 0x00, 0x40, 0x00]);
  let headers = ShrinkingHeaders::new();
  c.open_with(&headers).expect("open_with within the limit");
  // Exactly ONE traversal happened (measure + encode fused).
  assert_eq!(
    headers.calls.get(),
    1,
    "the supplier must be traversed exactly once"
  );
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  // Decode the transmitted HEADERS frame's field section and confirm it is the
  // FIRST (small) section — i.e. the bytes sent match what was validated.
  let bytes = t.bytes();
  let (hn, hdr) = crate::frame::decode_header(bytes).expect("frame header decodes");
  assert!(matches!(hdr.kind(), crate::frame::FrameKind::Headers));
  let fs = bytes.get(hn..).expect("field section follows the header");
  let mut scratch = std::vec![0u8; 512];
  let mut lines =
    crate::qpack::decode_field_section_into(fs, &mut scratch).expect("field section decodes");
  let first = lines.next().expect("ok").expect("one field");
  assert_eq!(
    (first.name(), first.value()),
    (":method", b"CONNECT".as_slice())
  );
  let second = lines.next().expect("ok").expect("two fields");
  assert_eq!(
    (second.name(), second.value()),
    (":authority", b"example.com".as_slice())
  );
  assert!(
    lines.next().expect("ok").is_none(),
    "exactly the small first (valid CONNECT) section was sent, not the larger second section"
  );
}

#[test]
fn open_with_single_pass_too_large_sends_nothing_and_keeps_request_unsent() {
  // When the FIRST (and only) traversal's decoded section exceeds the peer's
  // MAX_FIELD_SECTION_SIZE, `open_with` returns
  // FieldSectionTooLarge, enqueues NO request transmit, and leaves `request_sent`
  // false so a later (smaller) request can still be sent — nothing inconsistent
  // is ever committed.
  //
  // The supplier emits a single field of decoded size 7 + 7 + 32 = 46 on the
  // first call; a limit of 10 rejects it. (A two-pass design that re-traversed
  // could diverge here; the single pass cannot.)
  let mut c = client_after_peer_settings(&[0x08, 0x01, 0x06, 0x0a]);
  let headers = ShrinkingHeaders::new();
  assert_eq!(
    c.open_with(&headers),
    Err(Error::FieldSectionTooLarge),
    "the first traversal is over the limit, so the request must be refused"
  );
  // The request was NOT sent: no transmit, and `request_sent` stays false.
  assert!(
    c.poll_transmit().is_none(),
    "no request transmit on the too-large path"
  );
  assert!(
    !c.request_sent,
    "request_sent must stay false so the request can be retried"
  );
  // A synchronous refusal, not a teardown.
  assert!(!c.is_terminal());
  assert_eq!(c.poll_event(), None);
  // Because `request_sent` stayed false, `open_with` is NOT short-circuited as a
  // no-op `Ok` on a second call: it genuinely re-attempts (and, still over the
  // limit, refuses again) rather than silently succeeding. This proves the
  // too-large path left the request retriable.
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::FieldSectionTooLarge),
    "a second open_with re-attempts (not a no-op Ok), proving the request is unsent"
  );
  assert!(c.poll_transmit().is_none(), "still nothing sent");
}

// ── send_response classifies finality from the SAME traversal it encodes ──────

/// A non-replayable `Headers` response supplier whose `for_each` yields a
/// DIFFERENT `:status` on each call: a FINAL `200` on the first traversal, an
/// INTERIM `103` on every later traversal. A two-pass `send_response` (classify in
/// one traversal, encode in another) could read `200` for its finality decision
/// (marking the stream `FinalSent`/established) yet put the `103` interim bytes on
/// the wire — or the inverse. The single-pass design records the `:status` class
/// DURING the one encode traversal, so the finality decision and the encoded bytes
/// can never disagree. (Models the crate's existing hostile-supplier pattern,
/// cf. `ShrinkingHeaders`.)
struct FlipStatusHeaders {
  calls: core::cell::Cell<u32>,
}

impl FlipStatusHeaders {
  const fn new() -> Self {
    Self {
      calls: core::cell::Cell::new(0),
    }
  }
}

impl Headers for FlipStatusHeaders {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    let n = self.calls.get();
    self.calls.set(n.saturating_add(1));
    if n == 0 {
      // First traversal: a FINAL status.
      f(crate::headers::HeaderField::new(":status", b"200"));
    } else {
      // Any later traversal: an INTERIM status.
      f(crate::headers::HeaderField::new(":status", b"103"));
    }
    Ok(())
  }
}

/// Decodes the single `:status` of a server-transmitted HEADERS frame's field
/// section, asserting the transmit is a HEADERS frame on `id`.
fn transmitted_status(h: &mut Harness<General>, id: StreamId) -> String {
  let t = h.server.poll_transmit().expect("a response transmit");
  assert!(
    matches!(t.kind(), StreamKind::Existing(sid) if sid == id),
    "the response transmit targets the request stream"
  );
  let bytes = t.bytes();
  let (hn, hdr) = crate::frame::decode_header(bytes).expect("frame header decodes");
  assert!(matches!(hdr.kind(), crate::frame::FrameKind::Headers));
  let fs = bytes.get(hn..).expect("field section follows the header");
  let mut scratch = std::vec![0u8; 512];
  let mut lines =
    crate::qpack::decode_field_section_into(fs, &mut scratch).expect("field section decodes");
  let first = lines.next().expect("ok").expect("one field");
  assert_eq!(first.name(), ":status", "the sole field is :status");
  core::str::from_utf8(first.value())
    .expect("status utf8")
    .to_string()
}

#[test]
fn send_response_finality_matches_the_encoded_status_not_a_separate_traversal() {
  // The request is observed on the server; the server then responds with the
  // non-replayable `FlipStatusHeaders` and `last = true` (the caller's assertion
  // that this is the FINAL response, matching the FIRST-traversal `200`).
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).expect("open_request");
  h.pump();
  assert!(h.server_saw_request, "server observed the request");

  let headers = FlipStatusHeaders::new();
  h.server
    .send_response(id, &headers, true)
    .expect("send_response of the final 200");
  // Exactly ONE traversal: classify and encode are fused.
  assert_eq!(
    headers.calls.get(),
    1,
    "the supplier must be traversed exactly once"
  );

  // The committed send state reflects a FINAL response (the FIRST-traversal class)...
  let entry = h.server.streams.get(id).expect("server entry");
  assert!(
    matches!(entry.send, SendState::FinalSent),
    "a final :status moves the send half to FinalSent"
  );
  assert!(
    entry.established,
    "a final response marks the stream established"
  );
  // ...and the bytes ACTUALLY on the wire carry that SAME final 200 — never the
  // interim 103 a second traversal would have produced.
  assert_eq!(
    transmitted_status(&mut h, id),
    "200",
    "the wire carries the SAME :status the finality decision used"
  );
}

#[test]
fn send_response_last_mismatch_with_flip_supplier_sends_nothing() {
  // Same non-replayable supplier, but the caller asserts `last = false` (interim).
  // The FIRST-traversal (and encoded) `:status` is the FINAL `200`, so `last`
  // contradicts the encoded class: the fill closure returns `MessageError`, the
  // reserved transmit slot is discarded, and NO state transition happens — nothing
  // reaches the wire and the stream stays respondable.
  let mut h = Harness::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).expect("open_request");
  h.pump();
  assert!(h.server_saw_request, "server observed the request");

  let headers = FlipStatusHeaders::new();
  assert_eq!(
    h.server.send_response(id, &headers, false),
    Err(Error::Protocol(H3Error::MessageError)),
    "last = false contradicts the encoded final :status — rejected"
  );
  // Nothing was committed: no transmit, the send half is still Idle, and the
  // connection is live (a synchronous caller refusal, not a teardown).
  assert!(
    h.server.poll_transmit().is_none(),
    "the contradicted response enqueued no bytes"
  );
  let entry = h.server.streams.get(id).expect("server entry");
  assert!(
    matches!(entry.send, SendState::Idle),
    "the refused response left the send half untouched"
  );
  assert!(!entry.established, "no establishment on the refused path");
  assert!(
    !h.server.is_failed(),
    "a caller refusal is not connection-fatal"
  );
}

#[test]
fn send_response_with_malformed_status_is_rejected() {
  // A `:status` that is not exactly three ASCII digits in `100..=599` is
  // unclassifiable: `send_response` rejects it with `MessageError` and commits
  // nothing — regardless of `last`. `0200` parses as 200 to a naive integer read,
  // but the strict three-digit-shape rule rejects the four-char form.
  for bad in ["0200", "1000", "999", "099", "2xx"] {
    let mut h = Harness::new();
    h.exchange_settings();
    let id = StreamId::new(0);
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "x"),
    ];
    h.client.open_request(id, get).expect("open_request");
    h.pump();
    assert!(h.server_saw_request, "server observed the request");

    let resp: &[(&str, &str)] = &[(":status", bad)];
    assert_eq!(
      h.server.send_response(id, resp, true),
      Err(Error::Protocol(H3Error::MessageError)),
      "malformed :status {bad:?} must be rejected"
    );
    assert!(
      h.server.poll_transmit().is_none(),
      "a malformed :status enqueues no bytes ({bad:?})"
    );
    let entry = h.server.streams.get(id).expect("server entry");
    assert!(
      matches!(entry.send, SendState::Idle),
      "the malformed response left the send half untouched ({bad:?})"
    );
    assert!(
      !h.server.is_failed(),
      "a caller refusal is not connection-fatal"
    );
  }
}

#[test]
fn send_response_with_structurally_malformed_section_is_rejected() {
  // `send_response` runs the FULL outbound validator in the same encode pass, so a
  // structurally malformed RESPONSE — a duplicate / misplaced `:status`, a request
  // pseudo-header, or a forbidden connection-specific / uppercase field — is rejected with
  // MessageError and commits nothing, even though its `:status` CLASS would classify fine.
  let cases: &[(&str, &[(&str, &str)])] = &[
    (
      "duplicate :status",
      &[(":status", "200"), (":status", "201")],
    ),
    (
      "misplaced pseudo after regular",
      &[("x-foo", "bar"), (":status", "200")],
    ),
    (
      "request pseudo in response",
      &[(":status", "200"), (":method", "GET")],
    ),
    (
      "forbidden connection field",
      &[(":status", "200"), ("connection", "keep-alive")],
    ),
    (
      "uppercase field name",
      &[(":status", "200"), ("X-Foo", "bar")],
    ),
  ];
  for (label, resp) in cases {
    let mut h = Harness::new();
    h.exchange_settings();
    let id = StreamId::new(0);
    let get: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      (":authority", "x"),
    ];
    h.client.open_request(id, get).expect("open_request");
    h.pump();
    assert!(
      h.server_saw_request,
      "server observed the request ({label})"
    );
    while h.server.poll_transmit().is_some() {}

    assert_eq!(
      h.server.send_response(id, *resp, true),
      Err(Error::Protocol(H3Error::MessageError)),
      "send_response({label}) must be rejected as MessageError"
    );
    assert!(
      h.server.poll_transmit().is_none(),
      "send_response({label}) enqueues no bytes"
    );
    let entry = h.server.streams.get(id).expect("server entry");
    assert!(
      matches!(entry.send, SendState::Idle),
      "the rejected response left the send half untouched ({label})"
    );
    assert!(
      !entry.established,
      "the rejected response did NOT establish the stream ({label})"
    );
    assert!(
      !h.server.is_failed(),
      "a caller refusal is not connection-fatal ({label})"
    );
    // The gates are still open: a valid final 200 now succeeds on the same stream.
    h.server
      .send_response(id, &[(":status", "200")][..], true)
      .unwrap_or_else(|e| panic!("a valid 200 after a rejected {label} must succeed: {e:?}"));
  }
}

#[test]
fn send_trailers_with_malformed_section_is_rejected() {
  // `send_trailers` runs the full validator (`MessageKind::Trailers`) in the encode pass,
  // so a trailing section with a pseudo-header (none allowed in trailers) or a forbidden
  // connection-specific field is rejected with MessageError and commits nothing — the
  // client send half stays `RequestSent` (NOT advanced to `TrailersSent`), so a valid
  // trailers section can still follow.
  let cases: &[(&str, &[(&str, &str)])] = &[
    ("pseudo-header in trailers", &[(":status", "200")]),
    ("request pseudo in trailers", &[(":method", "GET")]),
    ("forbidden connection field", &[("connection", "close")]),
    ("uppercase field name", &[("X-Checksum", "abc")]),
  ];
  for (label, trailers) in cases {
    let mut h = Harness::new();
    let id = h.establish_general_get(StreamId::new(0));
    // A body precedes the trailers (the client send half is `RequestSent` throughout).
    h.client
      .send_data_on(id, bytes::Bytes::from_static(b"x"))
      .expect("client body");
    while h.client.poll_transmit().is_some() {}

    assert_eq!(
      h.client.send_trailers(id, *trailers),
      Err(Error::Protocol(H3Error::MessageError)),
      "send_trailers({label}) must be rejected as MessageError"
    );
    assert!(
      h.client.poll_transmit().is_none(),
      "send_trailers({label}) enqueues no bytes"
    );
    let entry = h.client.streams.get(id).expect("client entry");
    assert!(
      matches!(entry.send, SendState::RequestSent),
      "the rejected trailers left the client send half at RequestSent ({label})"
    );
    assert!(
      !h.client.is_failed(),
      "a caller refusal is not connection-fatal ({label})"
    );
    // A valid trailing section still goes out after the rejection (state was untouched).
    h.client
      .send_trailers(id, &[("x-checksum", "abc")][..])
      .unwrap_or_else(|e| panic!("valid trailers after a rejected {label} must succeed: {e:?}"));
  }
}

#[test]
fn open_request_with_malformed_section_is_rejected_and_rolls_back() {
  // The GENERAL `open_request` validates the request section in the same encode pass
  // (`MessageKind::Request`). A forbidden connection-specific / uppercase field, or a
  // misplaced/duplicate pseudo, is rejected with MessageError; the just-inserted stream
  // entry is rolled back (no lingering entry without its HEADERS) and no HEADERS reach the
  // wire.
  let cases: &[(&str, &[(&str, &str)])] = &[
    (
      "forbidden connection field",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("connection", "keep-alive"),
      ],
    ),
    (
      "uppercase field name",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("X-Foo", "bar"),
      ],
    ),
    (
      "duplicate :method",
      &[
        (":method", "GET"),
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
      ],
    ),
  ];
  for (label, req) in cases {
    let mut h = Harness::<General>::new();
    h.exchange_settings();
    let id = StreamId::new(0);
    assert_eq!(
      h.client.open_request(id, *req),
      Err(Error::Protocol(H3Error::MessageError)),
      "open_request({label}) must be rejected as MessageError"
    );
    assert!(
      h.client.poll_transmit().is_none(),
      "open_request({label}) enqueues no HEADERS"
    );
    assert!(
      h.client.streams.get(id).is_none(),
      "the rejected open_request rolled back its just-inserted entry ({label})"
    );
    assert!(
      !h.client.is_failed(),
      "a caller refusal is not connection-fatal ({label})"
    );
  }
}

// A DUPLICATE / retried `open_request` on an already-tracked id is REJECTED before any
// transmit — it must NOT enqueue a SECOND leading HEADERS section on the same QUIC stream.
// A second leading request field section while the send FSM is already `RequestSent` would
// be an invalid `HEADERS HEADERS DATA` sequence (RFC 9114 §4.1).
#[test]
fn duplicate_open_request_same_id_is_rejected_and_enqueues_no_second_headers() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  // The first open succeeds and enqueues exactly one leading HEADERS on `id`.
  h.client.open_request(id, get).expect("first open_request");
  {
    let first_headers = h
      .client
      .poll_transmit()
      .expect("the first open enqueues its leading HEADERS");
    assert!(
      matches!(first_headers.kind(), StreamKind::Existing(eid) if eid == id),
      "the first transmit is the request HEADERS on `id`"
    );
  }
  // Drain anything else so the only later transmit could be a (forbidden) second HEADERS.
  while h.client.poll_transmit().is_some() {}
  // The send FSM is past Idle (request sent) — the precondition for the second-HEADERS bug.
  assert!(
    matches!(
      h.client.streams.get(id).expect("entry").send,
      SendState::RequestSent
    ),
    "the stream is in RequestSent after the first open"
  );
  // A SECOND open_request on the SAME id is rejected outright.
  assert_eq!(
    h.client.open_request(id, get),
    Err(Error::Protocol(H3Error::StreamCreation)),
    "a duplicate same-id open_request is rejected with StreamCreation"
  );
  // Crucially: NO second HEADERS (and no other transmit) was enqueued.
  assert!(
    h.client.poll_transmit().is_none(),
    "the rejected duplicate open enqueues NO second leading HEADERS"
  );
  // The send FSM is untouched (still RequestSent, not re-seeded), and the connection lives.
  assert!(
    matches!(
      h.client.streams.get(id).expect("entry still tracked").send,
      SendState::RequestSent
    ),
    "the duplicate open did not reset the existing stream's send state"
  );
  assert!(
    !h.client.is_failed(),
    "a duplicate-open refusal is not connection-fatal"
  );
}

// A locally reset request id cannot be re-opened while its abort is still pending: the reset
// freed the store entry and recorded the abort, and until that abort is polled a re-open is
// refused with `StreamCreation`, enqueuing NO HEADERS behind it. After the abort is polled
// the core keeps no record of the id, so opening each request stream once is the driver's
// contract (RFC 9114 §4.1). The FIN-triggered twin is
// `repeated_open_request_rejected_while_pending_reset_is_queued`.
#[test]
fn open_request_on_a_locally_reset_id_is_rejected_while_its_abort_is_pending() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let id = StreamId::new(0);
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h.client.open_request(id, get).expect("first open_request");
  while h.client.poll_transmit().is_some() {}
  // LOCALLY reset the stream (driver-requested cancel): the entry is freed and the abort is
  // recorded, not yet polled.
  let code = H3Error::RequestCancelled.code();
  h.client.reset_stream(id, code);
  assert!(h.client.stream_is_gone(id), "the reset stream is freed");
  // Re-opening the SAME id while its abort is pending is REJECTED.
  assert_eq!(
    h.client.open_request(id, get),
    Err(Error::Protocol(H3Error::StreamCreation)),
    "re-opening an id whose abort is still pending is rejected"
  );
  assert!(
    h.client.stream_is_gone(id),
    "the rejected re-open registered no fresh entry"
  );
  // The only transmits are the pending abort's — both halves, the peer's still being open —
  // and NO HEADERS follow them.
  assert_eq!(
    h.client.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream { id, code })
  );
  assert_eq!(
    h.client.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending { id, code })
  );
  assert!(
    h.client.poll_transmit().is_none(),
    "the rejected re-open enqueues NO HEADERS"
  );
  assert!(
    !h.client.is_failed(),
    "refusing a re-open inside the pending window is not connection-fatal"
  );
}

#[test]
fn open_with_malformed_connect_request_is_rejected_and_request_unsent() {
  // `open_with` validates the CONNECT request in the same encode pass
  // (`MessageKind::Request`). A non-CONNECT-shaped or otherwise malformed request is
  // rejected with MessageError, commits no transmit, and leaves `request_sent` false so a
  // valid CONNECT can still be sent.
  let cases: &[(&str, &[(&str, &str)])] = &[
    // Plain CONNECT must NOT carry :scheme / :path.
    (
      "connect with scheme/path",
      &[
        (":method", "CONNECT"),
        (":authority", "example.com"),
        (":scheme", "https"),
        (":path", "/"),
      ],
    ),
    // A forbidden connection-specific field.
    (
      "forbidden connection field",
      &[
        (":method", "CONNECT"),
        (":authority", "example.com"),
        ("connection", "keep-alive"),
      ],
    ),
  ];
  for (label, req) in cases {
    let mut c = client_after_peer_settings(&[0x08, 0x01]);
    assert_eq!(
      c.open_with(*req),
      Err(Error::Protocol(H3Error::MessageError)),
      "open_with({label}) must be rejected as MessageError"
    );
    assert!(
      c.poll_transmit().is_none(),
      "open_with({label}) enqueues no request transmit"
    );
    assert!(
      !c.request_sent,
      "open_with({label}) leaves request_sent false"
    );
    assert!(
      !c.is_terminal(),
      "a caller refusal is not a teardown ({label})"
    );
    // A valid Extended-CONNECT now succeeds on the same connection.
    c.open_with(&CONNECT_REQUEST[..])
      .unwrap_or_else(|e| panic!("a valid CONNECT after a rejected {label} must succeed: {e:?}"));
    assert!(c.request_sent, "the valid CONNECT was sent ({label})");
  }
}

// ── outbound HEADERS: the encode workspace is sized to the transmit slot (TX_CAP) ─

/// A `Headers` supplier that emits a valid plain-CONNECT leading section followed
/// by `count` copies of a fixed literal field (`name` / `value`), letting a test
/// build a field section of a chosen size that the outbound validator also accepts
/// as a well-formed request. The repeated fields use literal names so each
/// contributes its full name + value to the encoded bytes (no static-table
/// compression shrinks the wire size below the scratch bound under test). The
/// small CONNECT pseudo-header prefix is negligible against the sizes under test,
/// so every size assertion (`> 512`, the over-limit refusals) still holds.
struct RepeatedHeaders {
  count: usize,
  name: &'static str,
  value: &'static str,
}

impl Headers for RepeatedHeaders {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    // A valid plain CONNECT (`:method` + `:authority`) so the section passes the
    // outbound request validator that now runs in the same encode pass.
    f(crate::headers::HeaderField::new(":method", b"CONNECT"));
    f(crate::headers::HeaderField::new(
      ":authority",
      b"example.com",
    ));
    for _ in 0..self.count {
      f(crate::headers::HeaderField::new(
        self.name,
        self.value.as_bytes(),
      ));
    }
    Ok(())
  }
}

#[test]
fn open_with_field_section_over_512_within_peer_limit_succeeds() {
  // A valid field section larger than 512 bytes but fitting the transmit slot
  // (TX_CAP) — and within the peer's MAX_FIELD_SECTION_SIZE — must encode and send:
  // the encode scratch spans the transmit slot, not a fixed 512-byte buffer that
  // would reject it with a QPACK buffer error.
  //
  // 20 fields of a 19-byte literal name + 28-byte value encode to roughly
  // 20 * (1 + 19 + 1 + 28) ≈ 980 bytes (> 512, < TX_CAP). Decoded size is
  // 20 * (19 + 28 + 32) = 1580; a generous peer limit (16384) admits it.
  let mut c = client_after_peer_settings(&[0x08, 0x01, 0x06, 0x80, 0x00, 0x40, 0x00]);
  assert_eq!(
    c.peer_settings()
      .expect("peer settings stored")
      .max_field_section_size(),
    Some(16384)
  );
  let headers = RepeatedHeaders {
    count: 20,
    name: "x-some-header-name-",
    value: "a-moderately-long-header-val",
  };
  c.open_with(&headers)
    .expect("a >512-byte section within the peer limit must be sent");
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  // The encoded HEADERS frame's field section is genuinely larger than 512 bytes,
  // confirming the workspace spans the transmit slot.
  let bytes = t.bytes();
  let (hn, hdr) = crate::frame::decode_header(bytes).expect("frame header decodes");
  assert!(matches!(hdr.kind(), crate::frame::FrameKind::Headers));
  let fs_len = bytes.len() - hn;
  assert!(
    fs_len > 512,
    "the field section ({fs_len} bytes) must exceed the old 512-byte scratch"
  );
}

#[test]
fn open_with_no_peer_limit_field_section_over_512_succeeds() {
  // The same >512-byte valid section must also send when the peer advertises NO
  // MAX_FIELD_SECTION_SIZE (the common case for our own stack). With no limit there
  // is nothing to refuse — only the transmit slot bounds the size — so it must encode
  // successfully.
  let mut c = client_after_peer_settings(&[0x08, 0x01]); // opt-in, no field-size limit
  assert_eq!(
    c.peer_settings()
      .expect("peer settings stored")
      .max_field_section_size(),
    None
  );
  let headers = RepeatedHeaders {
    count: 20,
    name: "x-some-header-name-",
    value: "a-moderately-long-header-val",
  };
  c.open_with(&headers)
    .expect("a >512-byte section with no peer limit must be sent");
  let t = c.poll_transmit().expect("request enqueued");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
}

#[test]
fn open_with_long_over_peer_limit_section_is_field_section_too_large_not_protocol() {
  // A section that exceeds BOTH the peer's MAX_FIELD_SECTION_SIZE AND 512 bytes must
  // surface the LOCAL Error::FieldSectionTooLarge — NOT
  // Error::Protocol(QPACK_DECOMPRESSION_FAILED). The size check runs before any
  // encode-buffer pressure, so a large section maps to the local refusal rather than
  // a spurious protocol error. The request must stay unsent (request_sent false, no
  // transmit).
  //
  // Peer limit = 600 (decoded). 30 fields of (19 + 28 + 32) = 79 decoded bytes
  // each → ~2370 decoded (>> 600), and their encoded form (~1470 bytes) also exceeds
  // 512 bytes — the case that must map to FieldSectionTooLarge, not a protocol error.
  let mut c = client_after_peer_settings(&[0x08, 0x01, 0x06, 0x42, 0x58]); // MAX_FIELD_SECTION_SIZE=600
  assert_eq!(
    c.peer_settings()
      .expect("peer settings stored")
      .max_field_section_size(),
    Some(600)
  );
  let headers = RepeatedHeaders {
    count: 30,
    name: "x-some-header-name-",
    value: "a-moderately-long-header-val",
  };
  assert_eq!(
    c.open_with(&headers),
    Err(Error::FieldSectionTooLarge),
    "an over-limit long section must be the LOCAL FieldSectionTooLarge, not a protocol error"
  );
  assert!(
    c.poll_transmit().is_none(),
    "no request transmit on the too-large path"
  );
  assert!(
    !c.request_sent,
    "request_sent must stay false so a smaller request can be retried"
  );
  assert!(!c.is_terminal(), "a too-large refusal is not a teardown");
  assert_eq!(c.poll_event(), None);
}

#[test]
fn open_with_section_overflowing_workspace_is_field_section_too_large() {
  // With NO peer limit, a section so large it overflows the local TX_CAP encode
  // workspace must be refused LOCALLY as FieldSectionTooLarge (buffer exhaustion →
  // "too large for us to send"), never a peer protocol error. ~120 fields of ~47
  // encoded bytes ≈ 5640 bytes >> TX_CAP.
  let mut c = client_after_peer_settings(&[0x08, 0x01]); // opt-in, no field-size limit
  let headers = RepeatedHeaders {
    count: 120,
    name: "x-some-header-name-",
    value: "a-moderately-long-header-val",
  };
  assert_eq!(
    c.open_with(&headers),
    Err(Error::FieldSectionTooLarge),
    "a section overflowing the local workspace must be FieldSectionTooLarge"
  );
  assert!(c.poll_transmit().is_none(), "nothing sent");
  assert!(!c.request_sent, "request stays retriable");
  assert!(!c.is_terminal());
  assert_eq!(c.poll_event(), None);
}

// ── QPACK encoder/decoder stream errors use the correct codes (§6) ───────

#[test]
fn qpack_encoder_stream_instruction_is_encoder_stream_error() {
  // An instruction byte on the peer's QPACK ENCODER stream (type 0x02) is a
  // violation (we advertise QPACK_MAX_TABLE_CAPACITY=0): it must be the encoder-
  // stream code 0x0201, NOT the generic QPACK_DECOMPRESSION_FAILED.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  // Type byte 0x02 classifies the encoder stream; the trailing 0x3f is an
  // instruction byte (Set Dynamic Table Capacity), forbidden here.
  assert_eq!(
    c.handle_stream(id, &[0x02, 0x3f], &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackEncoderStreamError))
  );
}

#[test]
fn qpack_decoder_stream_instruction_is_decoder_stream_error() {
  // An instruction byte on the peer's QPACK DECODER stream (type 0x03) must be
  // the decoder-stream code 0x0202.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(3);
  assert_eq!(
    c.handle_stream(id, &[0x03, 0x01], &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackDecoderStreamError))
  );
}

#[test]
fn qpack_encoder_stream_instruction_split_after_type_is_encoder_stream_error() {
  // The type byte and the instruction arrive in separate feeds: the encoder
  // stream is classified first (no error on the bare type byte), then the later
  // instruction byte is the encoder-stream error.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  {
    let mut frames = c
      .handle_stream(id, &[0x02], &mut sc)
      .expect("bare QPACK encoder type byte is fine (stream stays idle)");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert_eq!(
    c.handle_stream(id, &[0x3f], &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackEncoderStreamError)),
    "a later instruction on the registered encoder stream is the encoder code"
  );
}

#[test]
fn qpack_encoder_stream_set_capacity_zero_is_accepted() {
  // Set Dynamic Table Capacity(0) is the single byte 0x20 and is legal even with
  // QPACK_MAX_TABLE_CAPACITY=0 (it sets the capacity to 0 — a no-op within the
  // maximum). On the peer's ENCODER stream (type 0x02) it must be accepted (no
  // error, no frames), not rejected like a dynamic-table instruction.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  {
    let mut frames = c
      .handle_stream(id, &[0x02, 0x20], &mut sc)
      .expect("Set Capacity(0) on the encoder stream must be accepted");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert_eq!(c.poll_event(), None, "Set Capacity(0) produces no events");
}

#[test]
fn qpack_encoder_stream_set_capacity_one_is_encoder_stream_error() {
  // Set Dynamic Table Capacity with value 1 (0x21) requires a non-zero dynamic
  // table, which we forbid (QPACK_MAX_TABLE_CAPACITY=0): it is the encoder-stream
  // error, NOT accepted like the value-0 special case.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  assert_eq!(
    c.handle_stream(id, &[0x02, 0x21], &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackEncoderStreamError)),
    "Set Capacity(1) on the encoder stream must be the encoder-stream error"
  );
}

#[test]
fn qpack_encoder_stream_insert_with_name_ref_is_encoder_stream_error() {
  // Insert With Name Reference (high bit set, here 0x80) is a dynamic-table
  // instruction, forbidden with QPACK_MAX_TABLE_CAPACITY=0: encoder-stream error.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  assert_eq!(
    c.handle_stream(id, &[0x02, 0x80], &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackEncoderStreamError)),
    "Insert With Name Reference on the encoder stream must be the encoder-stream error"
  );
}

#[test]
fn qpack_encoder_stream_set_capacity_zero_split_after_type_is_accepted() {
  // The type byte and the 0x20 instruction arrive in separate feeds: the bare
  // type byte classifies the encoder stream, then the later 0x20 (Set Capacity 0,
  // a complete single-byte instruction with no continuation) is accepted.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let id = StreamId::new(7);
  {
    let mut frames = c
      .handle_stream(id, &[0x02], &mut sc)
      .expect("bare QPACK encoder type byte is fine");
    assert!(frames.next().expect("no frames").is_none());
  }
  {
    let mut frames = c
      .handle_stream(id, &[0x20], &mut sc)
      .expect("a later Set Capacity(0) on the registered encoder stream is accepted");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert_eq!(c.poll_event(), None);
}

// ── role-aware control-frame handling for push / GOAWAY (§7.2) ───────────

/// Feeds `frame_bytes` on the peer control stream of a fresh CLIENT, after the
/// initial SETTINGS frame, returning the `handle_stream` result. Mirrors
/// [`feed_after_settings`] (which uses a server) for the client-only rules.
fn client_feed_after_settings(frame_bytes: &[u8]) -> Result<(), H3Error> {
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 128];
  let id = StreamId::new(3);
  let map_err = |e: Error| match e {
    Error::Protocol(h3) => h3,
    other => panic!("unexpected non-protocol handle_stream error: {other:?}"),
  };
  let setup = peer_control_settings(&[]);
  c.handle_stream(id, &setup, &mut sc)
    .map(|_| ())
    .map_err(map_err)?;
  c.handle_stream(id, frame_bytes, &mut sc)
    .map(|_| ())
    .map_err(map_err)
}

#[test]
fn client_max_push_id_on_control_after_settings_is_frame_unexpected() {
  // MAX_PUSH_ID (0x0d) is client→server only (RFC 9114 §7.2.7); a CLIENT
  // receiving it from the server is H3_FRAME_UNEXPECTED. Payload: a 1-byte push
  // id varint (0x00).
  assert_eq!(
    client_feed_after_settings(&[0x0d, 0x01, 0x00]),
    Err(H3Error::FrameUnexpected),
    "a client must reject MAX_PUSH_ID on the control stream"
  );
}

#[test]
fn server_max_push_id_on_control_after_settings_is_skipped() {
  // A SERVER receiving MAX_PUSH_ID from the client is valid (we just never push):
  // its payload is skipped, not an error.
  assert_eq!(
    feed_after_settings(&[0x0d, 0x01, 0x00]),
    Ok(()),
    "a server accepts-and-skips MAX_PUSH_ID"
  );
}

#[test]
fn cancel_push_on_control_after_settings_is_id_error() {
  // CANCEL_PUSH (0x03): push is never enabled (no MAX_PUSH_ID is ever sent), so
  // no push id can be valid — receiving it is H3_ID_ERROR (RFC 9114 §7.2.3). Both
  // roles reject it; verify on the server path. Payload: a 1-byte push id (0x00).
  assert_eq!(
    feed_after_settings(&[0x03, 0x01, 0x00]),
    Err(H3Error::IdError),
    "CANCEL_PUSH is an id error when push was never enabled"
  );
}

#[test]
fn cancel_push_on_control_after_settings_is_id_error_for_client_too() {
  // The CANCEL_PUSH rejection is role-independent.
  assert_eq!(
    client_feed_after_settings(&[0x03, 0x01, 0x00]),
    Err(H3Error::IdError)
  );
}

#[test]
fn goaway_on_control_after_settings_is_accepted_for_client() {
  // A server's GOAWAY carries a client-initiated bidirectional stream ID; 4 is one.
  // (The server case is `goaway_control_frame_after_settings_is_accepted`.)
  assert_eq!(
    client_feed_after_settings(&[0x07, 0x01, 0x04]),
    Ok(()),
    "a well-formed GOAWAY is a valid control frame"
  );
}

// ── lifecycle-guard audit: terminal / idempotency / readiness symmetry ──────────

#[test]
fn open_with_after_close_is_closed() {
  // `open_with` must honor a prior `close()`, symmetric with `accept_with`. If
  // `close()` was called while waiting for the peer's SETTINGS, a later
  // `open_with` must NOT still send the CONNECT request.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  // Close before the peer's SETTINGS arrive and before the request was sent.
  c.close();
  assert!(c.is_terminal());
  // open_with must now be terminal — not WouldBlock (SETTINGS absent) and not Ok.
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::Closed),
    "open_with after close must be Closed, mirroring accept_with"
  );
  // No request transmit was queued (only the close FIN may be pending, which has no
  // request stream to target here).
  let mut saw_request = false;
  while let Some(t) = c.poll_transmit() {
    if matches!(t.kind(), StreamKind::OpenRequest) {
      saw_request = true;
    }
  }
  assert!(
    !saw_request,
    "no OpenRequest transmit may be queued after close"
  );
  assert!(!c.request_sent, "the request must stay unsent");
}

#[test]
fn open_with_after_reset_is_closed() {
  // Audit: after a peer reset, the connection is closing, so `open_with` is
  // terminal even before the peer's SETTINGS arrive (the request stream the reset
  // targets exists; the reset makes the whole connection closing).
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let req_id = StreamId::new(8);
  c.provide_stream(StreamRole::Request, req_id);
  c.handle_stream_reset(req_id, 0x010c);
  assert!(c.is_terminal());
  let _ = c.poll_event(); // drain the Reset event
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::Closed),
    "open_with after a reset must be terminal"
  );
}

#[test]
fn accept_with_after_close_is_closed() {
  // Audit (accept_with symmetry): a `close()` before the response is sent makes
  // accept_with terminal, taking precedence over the request-received / SETTINGS
  // readiness gates.
  let mut s = server_request_registered_no_peer_settings();
  s.close();
  assert!(s.is_terminal());
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::Closed),
    "accept_with after close must be Closed"
  );
}

#[test]
fn start_is_idempotent_no_duplicate_control_stream() {
  // Audit: `start` must enqueue the control + QPACK setup exactly once. A second
  // `start` is a no-op Ok — never a duplicate control stream (which the peer would
  // reject with H3_STREAM_CREATION_ERROR).
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("first start");
  let first = drain_transmits(&mut c);
  assert_eq!(first, 3, "start enqueues the control + 2 QPACK streams");
  c.start().expect("second start is a no-op Ok");
  assert_eq!(
    drain_transmits(&mut c),
    0,
    "a second start must enqueue nothing (no duplicate control stream)"
  );
}

#[test]
fn start_after_close_is_closed() {
  // Audit: `start` is terminal once closing — it must not set up a connection that
  // has already been closed.
  let mut c = Connection::<Client>::new(Limits::new());
  c.close(); // close before start: a degenerate but legal call order
  assert_eq!(
    c.start(),
    Err(Error::Closed),
    "start after close must be terminal"
  );
  assert_eq!(drain_transmits(&mut c), 0, "no setup transmits after close");
}

#[test]
fn reset_is_idempotent_single_event() {
  // Audit: a repeated reset of the request stream must enqueue Event::Reset at most
  // once (mirroring close's exactly-once FIN), and stays terminal.
  let mut h = Harness::new();
  h.run_until_established();
  let req_id = h.request_id.expect("request id assigned");
  h.client.handle_stream_reset(req_id, 0x010c);
  h.client.handle_stream_reset(req_id, 0x010c);
  assert_eq!(h.client.poll_event(), Some(Event::Reset(0x010c)));
  assert_eq!(
    h.client.poll_event(),
    None,
    "a repeated reset must not enqueue a second Reset event"
  );
  assert!(h.client.send_data(b"x").is_err(), "still terminal");
}

#[test]
fn out_of_order_calls_do_not_panic() {
  // Audit: no public method panics when called out of order. Exercise the
  // degenerate orderings the guard matrix must tolerate: send_data before
  // established, close before start, double close, FIN/reset on unknown ids, and
  // accept_with on a fresh server.
  let mut c = Connection::<Client>::new(Limits::new());
  assert!(c.send_data(b"x").is_err(), "send before established");
  c.close(); // close before start
  c.close(); // close twice
  let _ = c.handle_stream_fin(StreamId::new(123)); // FIN on an unknown id
  c.handle_stream_reset(StreamId::new(123), 0); // reset on an unknown id
  let mut s = Connection::<Server>::new(Limits::new());
  // accept_with on a fresh server that has not `start`ed is terminal `Closed` (the
  // setup streams must precede the response), no panic. (Once `start`ed but before
  // the request/SETTINGS it would be the retriable WouldBlock; see
  // `server_accept_before_request_errors`.)
  assert_eq!(s.accept_with(&RESPONSE[..]), Err(Error::Closed));
  let _ = s.handle_stream_fin(StreamId::new(0)); // FIN before any stream registered
}

// ── provide_stream must not silently rebind a role to a new id ────────

#[test]
fn provide_stream_second_request_id_coexists_and_keeps_the_tunnel_slot() {
  // A request stream is NO LONGER write-once-singular (the multi-stream core): a
  // SECOND request id gets its OWN store entry rather than failing the connection,
  // and `request_id` — the single CONNECT tunnel-slot pointer — keeps naming the
  // FIRST id (so send_data / close / accept_with still target the original tunnel).
  // Re-providing the SAME (Request, id) is an idempotent no-op (the entry is kept).
  let mut c = Connection::<Client>::new(Limits::new());
  let id1 = StreamId::new(4);
  let id2 = StreamId::new(8);
  c.provide_stream(StreamRole::Request, id1);
  assert_eq!(
    c.tunnel_id,
    Some(id1),
    "first binding records the tunnel slot"
  );
  assert!(!c.is_terminal(), "the first binding is healthy");
  // A second, different request id: accepted (its own entry), not a teardown.
  c.provide_stream(StreamRole::Request, id2);
  assert!(
    !c.is_terminal(),
    "a second request id coexists rather than failing the connection"
  );
  assert_eq!(
    c.tunnel_id,
    Some(id1),
    "the tunnel-slot pointer keeps naming the first id"
  );
  assert_eq!(c.poll_event(), None, "no duplicate-stream error: not fatal");
  // Both ids are tracked as request streams: each routes to the request path.
  assert!(c.streams.get(id1).is_some(), "id1 has its own store entry");
  assert!(c.streams.get(id2).is_some(), "id2 has its own store entry");
  // Re-providing the ORIGINAL (role, id) is an idempotent no-op: no further event.
  c.provide_stream(StreamRole::Request, id1);
  assert_eq!(
    c.poll_event(),
    None,
    "re-providing the same (Request, id1) is a no-op"
  );
  assert_eq!(c.tunnel_id, Some(id1));
}

#[test]
fn provide_stream_rebinding_a_critical_role_to_a_different_id_is_terminal() {
  // The write-once rule generalizes to any critical role: a second control stream
  // id provided for the already-bound ControlOut role is the same
  // duplicate-critical error.
  let mut c = Connection::<Client>::new(Limits::new());
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  assert!(!c.is_terminal());
  c.provide_stream(StreamRole::ControlOut, StreamId::new(6));
  assert!(
    c.is_terminal(),
    "a different-id critical rebind is terminal"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation))
  );
  assert_eq!(c.poll_event(), None);
}

#[test]
fn close_before_provide_request_still_binds_first_id() {
  // `close()` before the request stream is bound leaves `request_id` UNBOUND
  // (close only sets the pending FIN), so the later FIRST
  // `provide_stream(Request, id)` is a first binding — NOT a different-id rebind —
  // and still records the id and lets the deferred FIN target it (emitted once).
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  c.close(); // request stream not yet bound; FIN is held pending
  assert!(c.is_terminal());
  assert_eq!(c.tunnel_id, None, "close does not bind the request id");
  let req_id = StreamId::new(12);
  c.provide_stream(StreamRole::Request, req_id);
  assert_eq!(
    c.tunnel_id,
    Some(req_id),
    "the first request binding after close still records the id"
  );
  // No spurious StreamCreation error from this first binding.
  assert_eq!(
    c.poll_event(),
    None,
    "a first binding after close is not a duplicate"
  );
  // The deferred close FIN now targets the freshly bound request stream, once.
  let mut fin_count = 0usize;
  while let Some(t) = c.poll_transmit() {
    if t.fin() && matches!(t.kind(), StreamKind::Existing(id) if id == req_id) {
      fin_count += 1;
    }
  }
  assert_eq!(fin_count, 1, "the deferred FIN is emitted exactly once");
}

// ── a connection-fatal FIN must make the connection terminal ──────────

#[test]
fn request_mid_frame_fin_is_terminal_and_signals_once() {
  // A request stream ending mid-frame enqueues ConnError(FrameError) AND
  // makes the connection terminal, so a previously-ready `open_with` / `send_data`
  // now returns Closed. A second fatal FIN must not enqueue a duplicate event.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id);
  assert!(!c.is_terminal(), "healthy and ready to open before the FIN");
  // Feed one byte of a frame header, leaving the request FSM mid-frame.
  let mut sc = std::vec![0u8; 64];
  {
    let mut frames = c
      .handle_stream(id, &[0x01], &mut sc)
      .expect("partial header must not error");
    assert!(frames.next().expect("no frames yet").is_none());
  }
  let _ = c.handle_stream_fin(id);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameError)),
    "a mid-frame request FIN is a frame error"
  );
  assert!(
    c.is_terminal(),
    "a mid-frame request FIN makes the connection terminal"
  );
  // The send paths are now terminal (they were ready before the FIN).
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::Closed),
    "open_with after a fatal request FIN must be Closed"
  );
  assert_eq!(
    c.send_data(b"x"),
    Err(Error::Closed),
    "send_data after a fatal request FIN must be Closed"
  );
  // A second fatal FIN must NOT enqueue a duplicate ConnError.
  let _ = c.handle_stream_fin(id);
  assert_eq!(
    c.poll_event(),
    None,
    "a repeated fatal FIN must not enqueue a second event"
  );
}

#[test]
fn critical_stream_fin_is_terminal_and_signals_once() {
  // A critical (control) stream closing enqueues ConnError(ClosedCriticalStream)
  // AND makes the connection terminal, so an
  // established tunnel's `send_data` now returns Closed. A second fatal FIN must
  // not enqueue a duplicate event.
  //
  // Drive a server to Established (so send_data would otherwise succeed), then FIN
  // the peer's inbound control stream (id 2, registered by the SETTINGS feed).
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  deliver_connect_request(&mut s, StreamId::new(0));
  s.accept_with(&RESPONSE[..]).expect("accept_with succeeds");
  assert!(s.is_established());
  assert_eq!(s.poll_event(), Some(Event::Established));
  s.send_data(b"ok")
    .expect("send_data works while established");
  drain_transmits(&mut s);
  assert!(!s.is_terminal(), "healthy before the critical-stream FIN");
  // FIN the inbound control stream: a closed critical stream.
  let _ = s.handle_stream_fin(StreamId::new(2));
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "closing a critical stream is H3_CLOSED_CRITICAL_STREAM"
  );
  assert!(
    s.is_terminal(),
    "a critical-stream FIN makes the connection terminal"
  );
  assert_eq!(
    s.send_data(b"x"),
    Err(Error::Closed),
    "send_data after a critical-stream FIN must be Closed"
  );
  // A second critical-stream FIN must NOT enqueue a duplicate event.
  let _ = s.handle_stream_fin(StreamId::new(2));
  assert_eq!(
    s.poll_event(),
    None,
    "a repeated critical-stream FIN must not enqueue a second event"
  );
}

#[test]
fn clean_request_fin_after_headers_is_peer_closed_and_not_a_teardown() {
  // A CLEAN request-stream FIN at a frame boundary AFTER the CONNECT HEADERS (the
  // FSM reached Tunnel) is the graceful PeerClosed signal, NOT a connection-fatal
  // error — the peer merely half-closed its send side of an established tunnel, so
  // the connection is not forced terminal here. (Contrast with
  // `tunnel_client_fin_before_final_response_fails_with_message_error`: a FIN BEFORE
  // the HEADERS is fatal.)
  //
  // A tunnel-lifecycle `PeerClosed` is gated on the tunnel being established
  // (`tunnel_established`), not merely on the FSM reaching `Tunnel` (the HEADERS
  // decoded), so the FIN must land on a genuinely ESTABLISHED tunnel for the
  // IMMEDIATE PeerClosed. `client_open_at_tunnel_boundary` establishes the client
  // (start + open_with + observed response HEADERS) and leaves the request FSM at a
  // Tunnel frame boundary — the realistic shape this boundary case exercises.
  // (The pre-establishment FIN — FSM in Tunnel but tunnel NOT established — is the
  // DEFERRED-PeerClosed case covered by the deferred-emit tests below.)
  let id = StreamId::new(8);
  let mut c = client_open_at_tunnel_boundary(id);
  // A clean FIN now lands at a frame boundary in Tunnel of an established tunnel: a
  // graceful half-close.
  let _ = c.handle_stream_fin(id);
  // Drain any non-PeerClosed events (e.g. Established) first, then assert the
  // PeerClosed and that the connection stays non-terminal.
  let mut saw_peer_closed = false;
  let mut saw_conn_error = false;
  while let Some(ev) = c.poll_event() {
    match ev {
      Event::PeerClosed => saw_peer_closed = true,
      Event::ConnError(_) => saw_conn_error = true,
      _ => {}
    }
  }
  assert!(saw_peer_closed, "a clean FIN in Tunnel is PeerClosed");
  assert!(!saw_conn_error, "a clean half-close is not a ConnError");
  assert!(
    !c.is_terminal(),
    "a clean (graceful) request FIN in Tunnel is a half-close, not a teardown"
  );
}

#[test]
fn client_interim_then_fin_on_tunnel_is_message_error_conn_error() {
  // A client receives ONLY an interim 1xx (103), then the peer FINs. An interim leaves the
  // leading message INCOMPLETE (no final response arrived), so the FIN is an incomplete
  // message, not a clean / deferred half-close; on a client that is `MessageError`
  // (RFC 9114 §8.1 defines `H3_REQUEST_INCOMPLETE` for a client's stream). On the
  // CONNECT tunnel this is connection-fatal: ConnError(MessageError), terminal, NO
  // PeerClosed.
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id); // is_tunnel = true
  let interim = request_headers_frame(&[(":status", "103")][..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(id, &interim, &mut sc)
      .expect("builds iterator");
    match frames.next() {
      Ok(Some(Frame::Response {
        interim: true,
        mut headers,
      })) => while headers.next().expect("interim field").is_some() {},
      other => panic!(
        "expected the interim Frame::Response, got {:?}",
        other.is_ok()
      ),
    }
    assert!(frames.next().expect("drain").is_none());
  }
  assert!(
    !c.is_established(),
    "an interim 1xx does NOT establish the tunnel"
  );
  // The peer FINs after only the interim: the leading message never completed.
  let _ = c.handle_stream_fin(id);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "a FIN after only an interim is MessageError on a client, connection-fatal on the tunnel"
  );
  assert!(
    !matches!(c.poll_event(), Some(Event::PeerClosed)),
    "no silent (deferred) PeerClosed for an incomplete message"
  );
  assert!(
    c.is_terminal(),
    "the incomplete-message FIN makes the tunnel connection terminal"
  );
}

#[test]
fn client_interim_then_fin_on_general_resets_stream() {
  // The SAME 103-then-FIN on a GENERAL client request stream is a STREAM error, not
  // connection-fatal — RFC 9114 §8.1 reserves `H3_REQUEST_INCOMPLETE` for servers, so a
  // General client resets the incomplete response stream with `H3_MESSAGE_ERROR`, frees
  // the stream, and keeps the connection live (RFC 9114 §4.1.2).
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id); // general (non-tunnel) request stream
  let interim = request_headers_frame(&[(":status", "103")][..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = h
      .client
      .handle_stream(id, &interim, &mut sc)
      .expect("builds iterator");
    match frames.next() {
      Ok(Some(Frame::Response { interim: true, .. })) => {}
      other => panic!(
        "expected the interim Frame::Response, got {:?}",
        other.is_ok()
      ),
    }
    assert!(frames.next().expect("drain").is_none());
  }
  let _ = h.client.handle_stream_fin(id);
  assert!(
    !h.client.is_failed(),
    "a FIN after only an interim on a general stream is NOT connection-fatal"
  );
  assert!(
    !matches!(h.client.poll_event(), Some(Event::PeerClosed)),
    "no PeerClosed: this is a stream reset, not a clean half-close"
  );
  let kind = h
    .client
    .poll_transmit()
    .expect("a reset transmit materializes")
    .kind();
  assert!(
    matches!(kind, StreamKind::ResetStream { id: rid, code }
      if rid == id && code == H3Error::MessageError.code()),
    "the incomplete response resets the stream with MessageError, got {kind:?}"
  );
  assert!(h.client.stream_is_gone(id), "the reset stream is freed");
}

// A GENERAL request stream's clean FIN surfaces NO connection-level `Event::PeerClosed`.
// Events are connection-scoped (RFC 9114 §2); a General connection has no connection-wide
// lifecycle, so a stream-id-less `PeerClosed` would read as the whole connection closing —
// contradicting the General no-connection-event model. The half-close is per-stream
// (recorded on the entry), surfaced via `Frames`, never a connection event. The Tunnel
// counterpart (still emitting `PeerClosed`) is `single_clean_fin_emits_peer_closed_*` / the
// deferred-emit tests.
#[test]
fn client_final_then_fin_on_general_emits_no_connection_peer_closed() {
  // No regression: a client receiving the FINAL response (200), then FIN, is a CLEAN
  // half-close — the final completes the leading message (`complete_leading`), so the FSM
  // leaves `Phase::Headers` and `fin()` is Ok. No error, no reset, the connection lives.
  let id = StreamId::new(0);
  let mut h = general_client_after_open(id);
  let final_resp = request_headers_frame(&[(":status", "200")][..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = h
      .client
      .handle_stream(id, &final_resp, &mut sc)
      .expect("builds iterator");
    match frames.next() {
      Ok(Some(Frame::Response { interim: false, .. })) => {}
      other => panic!(
        "expected the final Frame::Response, got {:?}",
        other.is_ok()
      ),
    }
    assert!(frames.next().expect("drain").is_none());
  }
  let _ = h.client.handle_stream_fin(id);
  assert!(
    !h.client.is_failed(),
    "a clean FIN after the final response is not connection-fatal"
  );
  // The crux: a General clean FIN emits NO connection event — specifically NO `PeerClosed`
  // (that is tunnel-only) and nothing else (a General connection has no `Established`).
  assert_eq!(
    h.client.poll_event(),
    None,
    "a General clean FIN must emit NO connection-level Event (no PeerClosed)"
  );
  // No RESET_STREAM either for a clean half-close: the half-close is per-stream, not a reset.
  assert!(
    h.client.poll_transmit().is_none(),
    "a clean half-close after the final response emits no RESET_STREAM"
  );
}

// A fully-closed GENERAL request stream is RETIRED (its `StreamEntry` freed) regardless of
// which half closes last, and pushes NO connection-level event either way (a General
// stream's lifecycle is per-stream — RFC 9114 §2). `handle_stream_fin` retires the entry
// when the PEER FINs AFTER the local `finish` (it observes `send == Closed`). The mirror —
// the peer FINs FIRST, then a later `finish` closes the local half — must retire it too:
// `finish` consults `peer_closed` so the entry does not leak (which would grow the store
// under normal peer-FIN-then-finish churn). A clean full close is NORMAL COMPLETION, not a
// reset, so no abort is recorded.
#[test]
fn general_full_close_retires_stream_in_both_orders() {
  // Order (b): the peer FINs FIRST, then the local side `finish`es. The peer FIN records
  // `peer_closed` and keeps the entry (the local half may still send); `finish` then closes
  // the local half and, seeing `peer_closed`, retires the entry.
  let mut h = Harness::<General>::new();
  let id = StreamId::new(0);
  // The server sent its FINAL 200, so its send half is `FinalSent` (a `finish` is legal) and
  // the request's leading message completed (a clean peer FIN reads `Ok`, not Incomplete).
  h.establish_general_get(id);
  // The PEER (client) cleanly FINs its send half FIRST. Records `peer_closed`; the entry
  // stays resident because the server's local send half is still open.
  let _ = h.server.handle_stream_fin(id);
  assert!(
    !h.server.stream_is_gone(id),
    "a peer FIN alone does not retire a still-locally-open general stream"
  );
  assert_eq!(
    h.server.poll_event(),
    None,
    "a General peer FIN pushes no connection-level event (no PeerClosed)"
  );
  // Now the local side closes its send half. With the peer already FIN'd, BOTH halves are
  // done, so the entry is retired here (the mirror of the `handle_stream_fin` full-close arm).
  h.server
    .finish(id)
    .expect("finish closes the local send half");
  assert!(
    h.server.stream_is_gone(id),
    "peer-FIN-then-local-finish retires the fully-closed general stream"
  );
  assert_eq!(
    h.server.poll_event(),
    None,
    "retiring on local finish pushes no connection-level event"
  );
  // The retirement is normal completion, not a reset: no RESET_STREAM.
  // Drain the queued FIN; assert no RESET_STREAM rode along.
  while let Some(t) = h.server.poll_transmit() {
    assert!(
      !matches!(t.kind(), StreamKind::ResetStream { .. }),
      "a clean full close emits a FIN, never a RESET_STREAM"
    );
  }

  // Order (a) — the EXISTING `handle_stream_fin` branch, asserted here for symmetry / no
  // regression: the local side `finish`es FIRST (entry kept, peer half still open), then the
  // peer FINs and `handle_stream_fin` (seeing `send == Closed`) retires the entry.
  let mut h2 = Harness::<General>::new();
  let id2 = StreamId::new(0);
  h2.establish_general_get(id2);
  h2.server.finish(id2).expect("local finish first");
  assert!(
    !h2.server.stream_is_gone(id2),
    "a local finish alone does not retire a stream the peer has not FIN'd"
  );
  let _ = h2.server.handle_stream_fin(id2);
  assert!(
    h2.server.stream_is_gone(id2),
    "local-finish-then-peer-FIN still retires the fully-closed general stream"
  );
  assert_eq!(
    h2.server.poll_event(),
    None,
    "the local-then-peer order also pushes no connection-level event"
  );
}

#[test]
fn server_request_then_fin_no_body_is_clean_no_regression() {
  // No regression: a server observes the CONNECT request, then the peer FINs BEFORE any
  // body (and before `accept_with`). The request HEADERS complete the leading message
  // (`complete_leading` on the request), so the FSM left `Phase::Headers` and `fin()` is
  // Ok — a clean half-close, NOT `RequestIncomplete`. The tunnel is not yet established, so
  // the half-close is DEFERRED (`peer_fin_pending`), not an error and not terminal.
  // `server_ready_to_accept` decodes the peer SETTINGS and the CONNECT request (so the FSM
  // already left `Phase::Headers` via `complete_leading`) and leaves `accept_with` ready.
  let mut s = server_ready_to_accept();
  let _ = s.handle_stream_fin(StreamId::new(0));
  // No error event and not terminal: the request was complete, so the FIN is clean.
  assert!(
    !s.is_terminal(),
    "a clean FIN after the complete request is not a teardown"
  );
  assert!(
    !matches!(
      s.poll_event(),
      Some(Event::ConnError(H3Error::RequestIncomplete))
    ),
    "a complete request then FIN must NOT be RequestIncomplete"
  );
  // The deferred half-close surfaces AFTER establishment: accept the tunnel, then the
  // Established event precedes the deferred PeerClosed.
  s.accept_with(&RESPONSE[..]).expect("accept the tunnel");
  assert_eq!(s.poll_event(), Some(Event::Established));
  assert_eq!(
    s.poll_event(),
    Some(Event::PeerClosed),
    "the deferred half-close surfaces after Established"
  );
}

// ── every connection-fatal inbound H3Error routes through `fail` ───────

/// Drives a client to the `Open` phase (the tunnel established) by: feeding the
/// peer's SETTINGS, sending the CONNECT request, registering the request stream
/// `req_id`, then decoding the response HEADERS on it (which both drives the FSM
/// into Tunnel and runs the client's establish transition). Leaves the request
/// stream at a frame boundary in Tunnel, the transmit ring drained, and the
/// `Established` event drained — so a follow-on fatal inbound error is observable
/// in isolation.
fn client_open_at_tunnel_boundary(req_id: StreamId) -> Connection<Client> {
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("response HEADERS decode");
    let mut saw = false;
    while let Some(f) = frames.next().expect("response frame") {
      if let Frame::Response { mut headers, .. } = f {
        saw = true;
        while headers.next().expect("resp header").is_some() {}
      }
    }
    assert!(saw, "the client yields the response HEADERS");
  }
  assert!(c.is_established(), "the tunnel is Open after the response");
  assert_eq!(c.poll_event(), Some(Event::Established));
  drain_transmits(&mut c);
  c
}

#[test]
fn lazy_second_headers_routes_through_fail_and_makes_terminal() {
  // A SECOND HEADERS frame on the established CONNECT tunnel is forbidden per
  // RFC 9114 §4.4 → H3_FRAME_UNEXPECTED surfaced LAZILY by `Frames::next`.
  // Routing through centralized `fail` makes the connection terminal, enqueues
  // exactly one ConnError(FrameUnexpected), and makes `send_data` return Closed.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // The tunnel is Open: a send works right up until the fatal frame.
  c.send_data(b"pre").expect("send_data works while Open");
  drain_transmits(&mut c);
  let second = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &second, &mut sc)
      .expect("handle_stream only builds the iterator");
    assert_eq!(
      frames.next().err(),
      Some(H3Error::FrameUnexpected),
      "a HEADERS frame on an open CONNECT tunnel is H3_FRAME_UNEXPECTED"
    );
  }
  // The lazy error routed through `fail` → terminal + one ConnError.
  assert!(
    c.is_terminal(),
    "a lazy fatal error makes the connection terminal"
  );
  assert_eq!(
    c.send_data(b"post"),
    Err(Error::Closed),
    "send_data after a lazy fatal error must be Closed"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "the lazy error is surfaced as exactly one terminal ConnError"
  );
  assert_eq!(c.poll_event(), None, "exactly one ConnError is enqueued");
}

#[test]
fn lazy_qpack_error_routes_through_fail_and_makes_terminal() {
  // QPACK variant: a malformed QPACK field section on the request stream surfaces
  // lazily from `Frames::next` (the FSM validates the whole section on the first
  // pull) and must route through `fail`. The malformed FIRST HEADERS fails before
  // establishing, so the connection was `Handshaking`; the load-bearing assertions
  // are that it is now `Failed` (terminal — NOT merely un-established) with exactly
  // one ConnError(QpackDecompressionFailed), and that `send_data` returns Closed
  // afterwards.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  let req_id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, req_id);
  assert!(!c.is_terminal(), "healthy before the malformed HEADERS");
  // A HEADERS frame whose field section references the dynamic table (0x80, the
  // static (T) bit clear), which this static-only decoder rejects — a lazy QPACK
  // decompression failure surfaced on the first `Frames::next` pull.
  let fs = [0x00u8, 0x00, 0xd9, 0x80];
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(crate::frame::FrameType::Headers, fs.len() as u64, &mut hdr)
    .unwrap();
  let mut frame = std::vec::Vec::new();
  frame.extend_from_slice(&hdr[..hn]);
  frame.extend_from_slice(&fs);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    assert_eq!(
      frames.next().err(),
      Some(H3Error::QpackDecompressionFailed),
      "a dynamic-table reference is a lazy QPACK decompression failure"
    );
  }
  // The lazy QPACK error routed through `fail` → terminal + one ConnError.
  assert!(
    c.is_terminal(),
    "a lazy QPACK error makes the connection terminal (not merely un-established)"
  );
  assert_eq!(
    c.send_data(b"post"),
    Err(Error::Closed),
    "send_data after a lazy QPACK error must be Closed"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert_eq!(c.poll_event(), None, "exactly one ConnError");
}

// ── `Frames::next` is inert once the connection has failed (terminal-priority) ─────

/// A MALFORMED trailing HEADERS frame: a `:status`-bearing section. On an established
/// tunnel the leading message is complete (the connection signalled `complete_leading` on
/// the final response), so a following HEADERS section is the TRAILING section — and a
/// `:status` pseudo-header is forbidden in trailers, so the validator rejects it with
/// `H3Error::MessageError`. Used where a test needs the trailing HEADERS to be fatal (an
/// empty trailers section would now be VALID bodyless trailers).
fn malformed_trailing_headers_frame() -> Vec<u8> {
  request_headers_frame(&RESPONSE[..])
}

#[test]
fn lazy_fatal_then_second_next_yields_no_trailing_data_frames_next_is_fused() {
  // `Frames::next` must be FUSED once a lazy fatal request-FSM error has failed the
  // connection — mirroring `drain_for_errors`' `is_failed()` top guard.
  //
  // The exploit: on an established tunnel, ONE `handle_stream` read carrying
  // `[malformed trailing HEADERS][DATA frame]`. The first `next()` hits the malformed
  // bodyless trailers (a `:status`-bearing section → `MessageError`) and routes through
  // `fail_into` (terminal `ConnError` recorded). Without the fuse the SAME iterator
  // would stay live, so a SECOND `next()` would resume parsing AFTER the bad HEADERS
  // and — because `tunnel_established` is still true — yield the following
  // `Frame::Data`, surfacing application data AFTER the connection was already
  // `Failed`, breaking terminal-priority ordering. With the fuse, the second `next()`
  // returns `Ok(None)` and the only observable event is the single terminal ConnError.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // ONE read: a malformed trailing HEADERS, then a DATA frame that must NOT be resumed into
  // and surfaced as `Frame::Data` after the trailers error.
  let mut input = malformed_trailing_headers_frame();
  input.extend_from_slice(&request_data_frame(b"smuggled"));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator on an Open connection");
    // First pull: the forbidden HEADERS on the open CONNECT tunnel is the lazy error.
    assert_eq!(
      frames.next().err(),
      Some(H3Error::FrameUnexpected),
      "a HEADERS frame on an open CONNECT tunnel is H3_FRAME_UNEXPECTED"
    );
    // Second pull: the iterator is now fused (the connection is Failed). It MUST NOT
    // resume parsing into the trailing DATA frame and surface it as `Frame::Data`.
    assert!(
      frames
        .next()
        .expect("a fused iterator yields Ok(None), never an Err")
        .is_none(),
      "a fused Frames must not surface trailing Frame::Data after the terminal error"
    );
    // A third pull stays fused too.
    assert!(
      frames.next().expect("still fused").is_none(),
      "every subsequent next() on a fused Frames is Ok(None)"
    );
  }
  // The lazy error routed through `fail` → terminal + exactly one ConnError, and the
  // send path is now `Closed`.
  assert!(
    c.is_terminal(),
    "the lazy fatal error makes the connection terminal"
  );
  assert_eq!(
    c.send_data(b"post"),
    Err(Error::Closed),
    "send_data after the fused fatal error must be Closed"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "exactly the terminal ConnError(FrameUnexpected) — no Frame::Data ahead of it"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "exactly one event: the terminal ConnError, nothing from the trailing DATA"
  );
}

#[test]
fn lazy_fatal_then_drop_drain_emits_nothing_new_next_drain_parity() {
  // Drop variant — next/drain parity end-to-end: the SAME
  // `[forbidden HEADERS][DATA]` read, but the driver pulls `next()` ONCE
  // (getting the `Err`) and then DROPS the `Frames`. The drop-drain
  // (`drain_for_errors`) must be a no-op — its own `is_failed()` top guard already
  // short-circuits a connection the yield path just failed — so it yields/emits
  // nothing new and the connection stays `Failed` with the single ConnError. This
  // confirms the yield-path fuse and the drop-path guard agree.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  let mut input = malformed_trailing_headers_frame();
  input.extend_from_slice(&request_data_frame(b"smuggled"));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator");
    assert_eq!(
      frames.next().err(),
      Some(H3Error::FrameUnexpected),
      "the forbidden tunnel HEADERS fails the connection on the first pull"
    );
    // Drop `frames` here WITHOUT pulling again: the drop-drain runs over the
    // remaining (post-error) input but is guarded by `is_failed()`, so it is a no-op.
  }
  assert!(
    c.is_terminal(),
    "the connection stays terminal after the drop"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "the drop-drain added nothing: exactly the single terminal ConnError"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "next/drain parity: no extra event from the dropped iterator"
  );
}

// ── an undrained request `Frames` still validates ALL supplied bytes ─────────

#[test]
fn undrained_request_frames_drop_validates_trailing_forbidden_headers_server() {
  // The OBSERVED-then-dropped path: a peer can coalesce, in ONE `handle_stream`
  // call, a valid CONNECT request HEADERS frame followed by a malformed trailing
  // HEADERS frame (here a `:status`-bearing section — a pseudo-header forbidden in
  // trailers). A server driver that pulls ONLY the first `Frame::Request` (so
  // readiness fires from that next()) and then drops the iterator (without pulling
  // far enough to surface the second section) must STILL get the trailing frame
  // validated: drain-on-drop drives the FSM over the unread bytes. The request
  // completed the leading message (the connection signalled `complete_leading`), so the
  // second section is BODYLESS trailers; the trailers validator rejects its pseudo-header
  // with H3_MESSAGE_ERROR, routed through `fail`. The connection becomes terminal even
  // though `Frames::next` was never pulled to the error.
  // (Distinct from the unobserved-drop case: here the first HEADERS WAS observed
  // via next(), so granting readiness was correct; the trailing-fatal scan is what
  // the drop drain adds.)
  let mut s = server_request_registered_no_peer_settings();
  // Deliver the client's control-stream SETTINGS so the peer-SETTINGS gate is
  // satisfied: after the request is decoded, `accept_with` would otherwise succeed,
  // so its `Closed` below is caused specifically by the drop-drain failing the conn.
  let mut sc = [0u8; 128];
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // One `handle_stream` input = [valid CONNECT request HEADERS][malformed bodyless
  // trailers: a `:status`-bearing section].
  let mut bytes = request_headers_frame(&CONNECT_REQUEST[..]);
  bytes.extend_from_slice(&request_headers_frame(&RESPONSE[..]));
  let mut rsc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(StreamId::new(0), &bytes, &mut rsc)
      .expect("handle_stream only builds the iterator");
    // Pull ONLY the first frame (the CONNECT request), then stop and let `frames`
    // drop WITHOUT pulling the second section that follows it in the same input.
    let first = frames
      .next()
      .expect("first frame ok")
      .expect("a first frame");
    assert!(
      matches!(first, Frame::Request(_)),
      "the first yielded frame is the CONNECT request HEADERS"
    );
    // `frames` drops here: drain-on-drop validates the trailing malformed trailers.
  }
  // The drop-drain failed the connection: it is now terminal, so BOTH send paths
  // report `Closed` (the request was received, so absent the drop-drain validation
  // `accept_with` would succeed here).
  assert!(
    s.is_terminal(),
    "the trailing forbidden HEADERS made the connection terminal on drop"
  );
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::Closed),
    "accept_with after the drop-drain failure must be Closed"
  );
  assert_eq!(
    s.send_data(b"x"),
    Err(Error::Closed),
    "send_data after the drop-drain failure must be Closed"
  );
  // Exactly one ConnError(MessageError) — the malformed bodyless trailers — is observable.
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "the trailing malformed trailers surfaces as exactly one terminal ConnError"
  );
  assert_eq!(s.poll_event(), None, "exactly one ConnError is enqueued");
}

#[test]
fn undrained_request_frames_drop_validates_trailing_forbidden_frame_client() {
  // Client analog — the OBSERVED-then-dropped path: a final response HEADERS frame
  // followed by a malformed trailing section (a `:status`-bearing HEADERS) in ONE
  // `handle_stream` input. The client pulls only the `Frame::Response` (observing it,
  // which establishes the tunnel from that next() AND signals leading-complete) and drops
  // without reaching the trailing section; drain-on-drop must still fail the connection.
  // The second section is BODYLESS trailers, rejected by the validator (pseudo-header in
  // trailers → MessageError). (Distinct from the unobserved-drop case: here the response
  // WAS observed, so establishing was correct; the trailing-fatal scan then supersedes it.)
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  // [valid final response HEADERS][malformed bodyless trailers] in a single feed.
  let mut bytes = request_headers_frame(&RESPONSE[..]);
  bytes.extend_from_slice(&request_headers_frame(&RESPONSE[..]));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &bytes, &mut sc)
      .expect("handle_stream only builds the iterator");
    let first = frames
      .next()
      .expect("first frame ok")
      .expect("a first frame");
    assert!(
      matches!(first, Frame::Response { .. }),
      "the first yielded frame is the response HEADERS"
    );
    // Drop without pulling the trailing malformed trailers.
  }
  // Pulling the response established the tunnel; the drop-drain then failed it on the
  // malformed trailers, so `Failed` supersedes `Open` and the send path is `Closed`.
  assert!(
    c.is_terminal(),
    "the trailing malformed trailers made the connection terminal on drop"
  );
  assert_eq!(
    c.send_data(b"x"),
    Err(Error::Closed),
    "send_data after the drop-drain failure must be Closed"
  );
  // The fail transition clears the pending queue, so the `Established` queued by the
  // pulled response is DISCARDED — the connection is terminal-priority and
  // `poll_event` yields EXACTLY the terminal ConnError(FrameUnexpected), then None
  // (no stale `Established` ahead of it).
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "the trailing forbidden HEADERS on the open tunnel surfaces as one terminal ConnError"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "the stale Established was discarded; exactly one ConnError is delivered"
  );
}

#[test]
fn fully_drained_request_frames_drop_is_not_a_spurious_failure() {
  // The drop-drain must NOT introduce a spurious failure on the normal path. A
  // request HEADERS frame with NO trailing forbidden frame, fully
  // drained, leaves nothing for drop-drain to find — the server stays healthy,
  // `request_received` is set, and `accept_with` still succeeds exactly as before.
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // A single well-formed CONNECT request HEADERS frame, fully drained.
  let bytes = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut rsc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(StreamId::new(0), &bytes, &mut rsc)
      .expect("request HEADERS decode");
    let mut saw = false;
    while let Some(f) = frames.next().expect("request frame") {
      match f {
        Frame::Request(mut hs) => {
          saw = true;
          while hs.next().expect("req header").is_some() {}
        }
        Frame::Response { .. }
        | Frame::Trailers(_)
        | Frame::Data(_)
        | Frame::PushPromise(_)
        | Frame::HeadersTooLarge => {
          panic!("expected only the request HEADERS")
        }
      }
    }
    assert!(saw, "the server yields the CONNECT request HEADERS");
    // `frames` drops here after a FULL drain: drop-drain finds nothing.
  }
  assert!(
    !s.is_terminal(),
    "a fully-drained clean request must not be failed by drop-drain"
  );
  assert_eq!(s.poll_event(), None, "no spurious event from drop-drain");
  // The connection still works: `accept_with` succeeds (request received + SETTINGS).
  s.accept_with(&RESPONSE[..])
    .expect("accept_with after a clean fully-drained request still succeeds");
  assert!(s.is_established(), "the tunnel establishes normally");
}

// ── `fail` cancels a deferred graceful FIN ────────────────────────────

#[test]
fn fail_cancels_a_deferred_close_fin() {
  // A `close()` whose empty FIN was DEFERRED (the transmit ring was full) must NOT
  // later flush a graceful FIN once the connection has `fail`ed. A
  // Failed connection emits no clean close FIN; draining `poll_transmit` after the
  // failure yields the queued payloads but NO fin:true transmit, and exactly one
  // ConnError is observed.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Fill the transmit ring so a subsequent close cannot enqueue its FIN now.
  for _ in 0..super::queue::TX_N {
    c.send_data(b"x").expect("ring not yet full");
  }
  assert_eq!(c.send_data(b"x"), Err(Error::WouldBlock), "ring is full");
  // Close under backpressure: the FIN is deferred (close_pending set).
  c.close();
  assert!(c.is_terminal(), "close enters Closing");
  // A fatal condition now arrives BEFORE the deferred FIN could flush: a mid-frame
  // request FIN (feed one byte of a header to leave the FSM mid-frame, then FIN).
  let mut sc = std::vec![0u8; 64];
  {
    let mut frames = c
      .handle_stream(req_id, &[0x01], &mut sc)
      .expect("partial header ok");
    assert!(frames.next().expect("no frames yet").is_none());
  }
  let _ = c.handle_stream_fin(req_id);
  // The connection is now Failed; draining the ring must yield NO graceful FIN
  // (close_pending was cleared by `fail`, and `try_send_fin` requires Closing).
  let mut saw_fin = false;
  let mut polls = 0usize;
  while let Some(t) = c.poll_transmit() {
    saw_fin |= t.fin();
    polls += 1;
    assert!(polls < 200, "poll_transmit did not terminate");
  }
  assert!(
    !saw_fin,
    "a Failed connection must not flush a deferred graceful FIN"
  );
  // Exactly one ConnError (the fatal mid-frame FIN); the close enqueued none.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameError)),
    "the fatal condition surfaces as exactly one ConnError"
  );
  assert_eq!(c.poll_event(), None, "exactly one ConnError");
}

#[test]
fn fail_via_lazy_error_cancels_a_deferred_close_fin() {
  // When the failure arrives through the LAZY iterator path (`Frames::next` →
  // `Phase::fail_into`), `close_pending` is cleared by `fail_into` itself (it
  // carries `&mut close_pending`). The primary invariant therefore holds on the
  // lazy path, not only via the belt-and-suspenders `Phase::Closing` guard in
  // `try_send_fin`: the fatal transition clears `close_pending`, so a `Failed`
  // connection never flushes a deferred graceful FIN regardless of which path
  // produced the failure.
  // Same scenario as `fail_cancels_a_deferred_close_fin` but the fatal condition is
  // a malformed bodyless trailers section (a lazy `MessageError`), not a mid-frame FIN.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  for _ in 0..super::queue::TX_N {
    c.send_data(b"x").expect("ring not yet full");
  }
  assert_eq!(c.send_data(b"x"), Err(Error::WouldBlock), "ring is full");
  c.close(); // FIN deferred (close_pending set), phase Closing
  assert!(c.is_terminal());
  assert!(
    c.is_close_pending(),
    "the deferred FIN must be pending after close() under a full ring"
  );
  // A lazy fatal error: a HEADERS frame on an open CONNECT tunnel is forbidden.
  let second = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &second, &mut sc)
      .expect("handle_stream only builds the iterator");
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  // The lazy fail path clears close_pending directly (via fail_into's &mut bool
  // parameter), so the primary invariant holds — not just the secondary
  // belt-and-suspenders guard in try_send_fin.
  assert!(
    !c.is_close_pending(),
    "the lazy fatal path must clear close_pending (primary invariant)"
  );
  assert!(
    c.phase.is_failed(),
    "the lazy path must produce the Failed phase"
  );
  // Draining must yield NO FIN: close_pending is clear and the phase is Failed.
  let mut saw_fin = false;
  let mut polls = 0usize;
  while let Some(t) = c.poll_transmit() {
    saw_fin |= t.fin();
    polls += 1;
    assert!(polls < 200, "poll_transmit did not terminate");
  }
  assert!(
    !saw_fin,
    "a Failed connection must not flush a deferred FIN even via the lazy path"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert_eq!(c.poll_event(), None, "exactly one ConnError");
}

// ── start is transactional; setup precedes request/data ──────────────

#[test]
fn start_on_a_near_full_ring_enqueues_no_partial_setup_and_retry_is_single() {
  // `start` is all-or-nothing. With fewer than three free transmit slots it
  // returns WouldBlock having enqueued NOTHING (no partial setup) and leaving
  // `started` false. After the ring drains, a single retry produces EXACTLY ONE
  // control stream — never the duplicate critical streams a partial-then-retry
  // path would create.
  let mut c = Connection::<Client>::new(Limits::new());
  // Fill the ring directly so only two slots remain (< 3 needed by start).
  for _ in 0..(super::queue::TX_N - 2) {
    assert!(
      c.tx
        .enqueue(StreamKind::OpenRequest, false, |_out| Ok::<usize, ()>(0))
        .is_ok(),
      "dummy transmit enqueues while the ring has room"
    );
  }
  assert!(
    c.tx.has_capacity(2) && !c.tx.has_capacity(3),
    "ring has 2 free slots"
  );
  // start cannot fit its three setup transmits: WouldBlock, nothing enqueued.
  assert_eq!(
    c.start(),
    Err(Error::WouldBlock),
    "start on a near-full ring is WouldBlock"
  );
  assert!(!c.is_started(), "a failed start leaves started false");
  // Draining yields ONLY the dummy transmits — start added no setup transmit.
  let mut setup_seen = 0usize;
  let mut total = 0usize;
  while let Some(t) = c.poll_transmit() {
    total += 1;
    if matches!(
      t.kind(),
      StreamKind::OpenUni(
        StreamRole::ControlOut | StreamRole::QpackEncOut | StreamRole::QpackDecOut
      )
    ) {
      setup_seen += 1;
    }
  }
  assert_eq!(
    total,
    super::queue::TX_N - 2,
    "only the dummy transmits were queued"
  );
  assert_eq!(setup_seen, 0, "the failed start enqueued no setup transmit");
  // The ring is now empty; the retry succeeds and emits EXACTLY ONE control stream.
  c.start().expect("retry on the drained ring succeeds");
  assert!(c.is_started());
  let mut control_streams = 0usize;
  let mut setup_total = 0usize;
  while let Some(t) = c.poll_transmit() {
    setup_total += 1;
    if matches!(t.kind(), StreamKind::OpenUni(StreamRole::ControlOut)) {
      control_streams += 1;
    }
  }
  assert_eq!(
    setup_total, 3,
    "the retry enqueues exactly the 3 setup streams"
  );
  assert_eq!(
    control_streams, 1,
    "exactly one control stream — no duplicate from a partial-then-retry"
  );
}

#[test]
fn open_with_before_start_enqueues_no_request_transmit() {
  // Request/data traffic must not precede setup. `open_with` before `start` must
  // NOT enqueue an OpenRequest (which would put the CONNECT request on the
  // wire ahead of our SETTINGS, violating RFC 8441 ordering); it returns Closed.
  let mut c = Connection::<Client>::new(Limits::new());
  assert!(!c.is_started());
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::Closed),
    "open_with before start is a terminal usage error"
  );
  assert!(
    c.poll_transmit().is_none(),
    "no request transmit may be enqueued before start"
  );
  assert!(!c.request_sent, "the request stays unsent");
}

#[test]
fn send_data_before_start_enqueues_no_data_transmit() {
  // `send_data` before `start` must NOT enqueue a DATA frame ahead of our SETTINGS;
  // it returns Closed.
  let mut c = Connection::<Client>::new(Limits::new());
  assert!(!c.is_started());
  assert_eq!(
    c.send_data(b"x"),
    Err(Error::Closed),
    "send_data before start is a terminal usage error"
  );
  assert!(
    c.poll_transmit().is_none(),
    "no DATA transmit may be enqueued before start"
  );
}

#[test]
fn accept_with_before_start_enqueues_no_response_transmit() {
  // Server parity: `accept_with` before `start` must NOT enqueue a response HEADERS
  // frame ahead of our SETTINGS; it returns Closed.
  let mut s = Connection::<Server>::new(Limits::new());
  assert!(!s.is_started());
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::Closed),
    "accept_with before start is a terminal usage error"
  );
  assert!(
    s.poll_transmit().is_none(),
    "no response transmit may be enqueued before start"
  );
  assert!(!s.is_established(), "the tunnel must not be established");
}

// ── Phase machine: explicit transition / guard coverage (refactor) ──────────────

#[test]
fn phase_progresses_created_handshaking_open_then_closing() {
  // The full client lifecycle observed through the Phase-derived predicates:
  // Created (fresh) → Handshaking (after start) → Open (after the response HEADERS
  // are decoded / Established) → Closing (after close). Each predicate is the
  // single Phase read, so this pins the linear progression end to end.
  let mut h = Harness::new();
  // Created: not started, not open, not terminal.
  assert!(!h.client.is_started() && !h.client.is_established() && !h.client.is_terminal());
  h.client.start().expect("client start");
  h.server.start().expect("server start");
  // Handshaking: started, but not yet open and not terminal.
  assert!(h.client.is_started() && !h.client.is_established() && !h.client.is_terminal());
  // Drive both ends to Established the normal way.
  h.run_until_established();
  // Open: established, started, not terminal.
  assert!(h.client.is_established() && h.client.is_started() && !h.client.is_terminal());
  assert!(h.server.is_established() && !h.server.is_terminal());
  // Closing: a local close moves Open → Closing (terminal); still "started".
  h.client.close();
  assert!(h.client.is_terminal() && h.client.is_started());
  // is_established now reports false (the phase is no longer Open).
  assert!(!h.client.is_established(), "Closing is no longer Open");
}

#[test]
fn send_data_in_handshaking_is_closed() {
  // send_data's single guard is `phase == Open`. In Handshaking (started, peer
  // SETTINGS in, request even bound — but the CONNECT exchange not yet complete)
  // it must still be Closed, never enqueuing a DATA frame ahead of establishment.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::Request, StreamId::new(0));
  c.open_with(&CONNECT_REQUEST[..]).expect("request enqueued");
  assert!(c.is_started() && !c.is_established(), "still Handshaking");
  assert_eq!(
    c.send_data(b"x"),
    Err(Error::Closed),
    "send_data before Open must be Closed"
  );
  assert!(
    c.poll_transmit()
      .is_none_or(|t| !matches!(t.kind(), StreamKind::Existing(_))),
    "no DATA transmit may be enqueued in Handshaking"
  );
}

#[test]
fn establish_is_a_noop_after_close_response_decoded_late() {
  // `establish` (Handshaking → Open) is a no-op outside Handshaking. If the client
  // closes while still handshaking and the peer's response HEADERS are decoded
  // AFTER the close, the late response must NOT (re-)establish the tunnel: no
  // Open, no Established event — the phase stays terminal.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id);
  c.open_with(&CONNECT_REQUEST[..]).expect("request enqueued");
  drain_transmits(&mut c);
  // Close while Handshaking: phase → Closing.
  c.close();
  assert!(c.is_terminal() && !c.is_established());
  // Now the peer's response HEADERS arrive and are fully decoded.
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(id, &frame, &mut sc)
      .expect("a late response still decodes");
    // The response frame is still surfaced (the FSM is direction-agnostic) ...
    while frames.next().expect("frame").is_some() {}
  }
  // ... but the connection did NOT (re-)establish: no Open, and no Established
  // event was enqueued by the late response.
  assert!(
    !c.is_established(),
    "a response decoded after close must not establish the tunnel"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "no Established event from a post-close response"
  );
  assert!(c.is_terminal(), "the phase stays terminal");
}

#[test]
fn fail_supersedes_closing_and_still_signals_once() {
  // `fail` transitions from ANY phase but Failed, so a fatal condition after a
  // graceful close still surfaces the terminal ConnError (Failed supersedes
  // Closing). This is the centralized-transition contract: a teardown that turns
  // out fatal is reported, exactly once.
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, id);
  // Leave the request FSM mid-frame (one byte of a header), then gracefully close.
  let mut sc = std::vec![0u8; 64];
  {
    let mut frames = c.handle_stream(id, &[0x01], &mut sc).expect("partial ok");
    assert!(frames.next().expect("no frames yet").is_none());
  }
  c.close(); // phase → Closing (no event)
  assert!(c.is_terminal());
  assert_eq!(c.poll_event(), None, "a graceful close enqueues no event");
  // A mid-frame request FIN is now fatal: it must move Closing → Failed and
  // enqueue ConnError exactly once.
  let _ = c.handle_stream_fin(id);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameError)),
    "a fatal FIN after a graceful close still surfaces the error (Failed > Closing)"
  );
  // A second fatal FIN does not enqueue a duplicate (Failed is idempotent).
  let _ = c.handle_stream_fin(id);
  assert_eq!(c.poll_event(), None, "Failed is idempotent");
}

#[test]
fn reset_moves_to_closing_without_arming_a_fin() {
  // A peer reset enters Closing and signals `Reset`, but must NOT arm a local FIN:
  // the peer already reset the request stream, so emitting our own FIN on it would
  // be spurious. (Distinct from `close()`, which DOES send the local half-close
  // FIN.) Drain transmits first so any spurious FIN would be observable.
  let mut h = Harness::new();
  h.run_until_established();
  let req_id = h.request_id.expect("request id assigned");
  drain_transmits(&mut h.client);
  h.client.handle_stream_reset(req_id, 0x010c);
  assert!(h.client.is_terminal(), "a reset enters Closing");
  assert_eq!(h.client.poll_event(), Some(Event::Reset(0x010c)));
  // No FIN transmit is queued by the reset (close() would have queued one).
  let mut saw_fin = false;
  while let Some(t) = h.client.poll_transmit() {
    saw_fin |= t.fin();
  }
  assert!(!saw_fin, "a peer reset must not arm a local FIN");
}

#[test]
fn start_is_noop_in_open_phase() {
  // `start` is idempotent across the whole post-setup range, not just a second
  // immediate call: once the tunnel is Open, a stray `start` is still a no-op Ok
  // (no duplicate control stream).
  let mut h = Harness::new();
  h.run_until_established();
  assert!(h.client.is_established());
  h.client.start().expect("start while Open is a no-op Ok");
  // No new setup transmit (the ring was drained by run_until_established's pumping).
  let mut setup = 0usize;
  while let Some(t) = h.client.poll_transmit() {
    if matches!(
      t.kind(),
      StreamKind::OpenUni(
        StreamRole::ControlOut | StreamRole::QpackEncOut | StreamRole::QpackDecOut
      )
    ) {
      setup += 1;
    }
  }
  assert_eq!(setup, 0, "start in Open enqueues no duplicate setup");
}

// ── drain-on-drop must validate even in the Closing phase ───────────────────

#[test]
fn drain_on_drop_in_closing_with_forbidden_frame_fails_supersedes_close() {
  // The exploit: open the tunnel, fill the transmit ring so the FIN is deferred,
  // call close() (phase → Closing, close_pending set), then deliver a malformed
  // request-stream frame (a `:status`-bearing trailing section after the final response
  // → malformed bodyless trailers) and drop the returned Frames WITHOUT pulling from it.
  // The drop-drain validates even while Closing, and the fatal path clears close_pending
  // directly (via fail_into's &mut bool parameter) — the primary invariant, not only the
  // belt-and-suspenders phase guard in try_send_fin — so a failed connection cannot flush
  // a deferred FIN.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Fill the transmit ring so the FIN cannot be enqueued immediately.
  for _ in 0..super::queue::TX_N {
    c.send_data(b"x").expect("ring not yet full");
  }
  assert_eq!(c.send_data(b"x"), Err(Error::WouldBlock), "ring is full");
  // Call close(): phase → Closing, close_pending is armed (FIN deferred).
  c.close();
  assert!(
    c.phase.is_closing(),
    "after close() with a full ring the phase must be Closing"
  );
  assert!(c.close_pending, "the deferred FIN is pending");
  assert!(
    c.is_close_pending(),
    "is_close_pending() accessor confirms the deferred FIN is armed"
  );
  // Deliver a malformed trailing request-stream frame and drop the Frames WITHOUT
  // pulling — drain-on-drop must still validate.
  let second = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = c
      .handle_stream(req_id, &second, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop `_frames` here without any `next()` call: drain-on-drop runs.
  }
  // The connection must now be Failed (fatal supersedes Closing).
  assert!(
    c.phase.is_failed(),
    "a malformed trailing frame on drop in Closing must make the connection Failed"
  );
  // The drop-drain fatal path clears close_pending directly via fail_into, so the
  // primary invariant holds — the deferred FIN is cancelled by the fail transition
  // itself, not only by the try_send_fin phase guard.
  assert!(
    !c.is_close_pending(),
    "the drop-drain fatal path must clear close_pending (primary invariant)"
  );
  // Drain poll_transmit: must NOT see any fin:true transmit.
  let mut saw_fin = false;
  let mut polls = 0usize;
  while let Some(t) = c.poll_transmit() {
    saw_fin |= t.fin();
    polls += 1;
    assert!(polls < 200, "poll_transmit did not terminate");
  }
  assert!(
    !saw_fin,
    "a Failed connection must not flush a deferred graceful FIN"
  );
  // Exactly one ConnError(FrameUnexpected) — the forbidden tunnel HEADERS — is observable.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected)),
    "the trailing forbidden frame surfaces as exactly one terminal ConnError"
  );
  assert_eq!(c.poll_event(), None, "exactly one ConnError is enqueued");
}

#[test]
fn drain_on_drop_in_closing_with_no_forbidden_frame_stays_closing() {
  // A drop in Closing with NO trailing forbidden frame must NOT spuriously fail the
  // connection. The phase stays Closing, close_pending stays
  // armed, and no ConnError is enqueued — a clean (empty) drain is a true no-op.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Fill the transmit ring so the FIN is deferred.
  for _ in 0..super::queue::TX_N {
    c.send_data(b"x").expect("ring not yet full");
  }
  assert_eq!(c.send_data(b"x"), Err(Error::WouldBlock), "ring is full");
  c.close();
  assert!(c.phase.is_closing(), "phase is Closing after close()");
  assert!(c.close_pending, "close_pending is armed");
  // Deliver a clean, fully-consumed DATA frame (no protocol violation) and drop the
  // Frames without any pull — drain-on-drop finds no error in the remaining bytes.
  let mut data_frame = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let payload = b"ok";
  let hn = crate::frame::encode_header(
    crate::frame::FrameType::Data,
    payload.len() as u64,
    &mut hdr,
  )
  .expect("DATA frame header encodes");
  data_frame.extend_from_slice(&hdr[..hn]);
  data_frame.extend_from_slice(payload);
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = c
      .handle_stream(req_id, &data_frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop without pulling: drain-on-drop finds a valid DATA chunk, no error.
  }
  // The connection must still be Closing — not spuriously Failed.
  assert!(
    c.phase.is_closing(),
    "a clean drop in Closing must not spuriously fail the connection"
  );
  assert!(
    c.close_pending,
    "close_pending must remain armed after a clean drop"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "no spurious ConnError from a clean drop in Closing"
  );
}

// ── handshake readiness is granted on OBSERVATION (next()), not the drop ──

#[test]
fn drop_request_frames_unobserved_does_not_grant_request_received_server() {
  // Readiness must be gated on the driver OBSERVING the CONNECT request, not merely
  // on the drop-drain decoding its HEADERS. A server
  // `handle_stream` delivering a VALID CONNECT request HEADERS frame, then dropping
  // `Frames` WITHOUT any `next()`, must NOT set `request_received`: the driver never
  // saw the `Frame::Request`, so it must not be able to `accept_with` a request it
  // never observed/validated. The crate contract requires observing the request
  // before responding. (Contrast `..._after_valid_headers_..._observed_then_dropped`
  // below, which pulls `next()` first and legitimately keeps readiness.)
  let mut s = server_request_registered_no_peer_settings();
  // Deliver the client's control-stream SETTINGS so the peer-SETTINGS gate is
  // satisfied; this isolates the request-OBSERVED gate as the only thing that could
  // block `accept_with` below (so its WouldBlock is specifically the unobserved
  // request, not a missing-SETTINGS WouldBlock).
  let mut sc = [0u8; 128];
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(
    !s.request_received(),
    "request_received is false before any HEADERS arrive"
  );
  // A single, well-formed CONNECT request HEADERS frame.
  let bytes = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut rsc = std::vec![0u8; 512];
  {
    let _frames = s
      .handle_stream(StreamId::new(0), &bytes, &mut rsc)
      .expect("handle_stream only builds the iterator");
    // Drop WITHOUT pulling a single frame: the drop-drain decodes + validates the
    // HEADERS (structural) but does NOT grant readiness (the driver never observed
    // the Frame::Request).
  }
  // The HEADERS was decoded by the drop-drain, but it was never OBSERVED, so
  // `request_received` stays false — the driver did not see the CONNECT request.
  assert!(
    !s.request_received(),
    "an unobserved (dropped-before-next) request must NOT set request_received"
  );
  // A valid request is not an error: the connection stays non-terminal, no event.
  assert!(!s.is_terminal(), "a valid request is not a teardown");
  assert_eq!(
    s.poll_event(),
    None,
    "no event from a clean unobserved drop"
  );
  // The core proof: `accept_with` must NOT proceed — the CONNECT was never observed,
  // so it is the retriable WouldBlock (pump/observe and retry), and the tunnel is
  // NOT established.
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::WouldBlock),
    "accept_with must NOT proceed on a request the driver never observed"
  );
  assert!(
    !s.is_established(),
    "the tunnel must not establish on an unobserved request"
  );
  assert!(!s.is_terminal(), "WouldBlock is retriable, not a teardown");
}

#[test]
fn drop_response_frames_unobserved_does_not_establish_client() {
  // A client `handle_stream` delivering a VALID response HEADERS frame, then
  // dropping `Frames` WITHOUT any `next()`, must NOT run the
  // `Handshaking → Open` establish: the driver never observed the `Frame::Response`,
  // so it never validated the response's status and must not become `Established` on
  // it. Readiness fires only on a real `next()` yield. (Contrast
  // `fully_drained_first_headers_path_is_unchanged`, which pulls first.)
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  drain_transmits(&mut c);
  assert!(!c.is_established(), "not established before the response");
  assert!(c.phase.is_handshaking(), "the client is Handshaking");
  // A single, well-formed response HEADERS frame.
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop WITHOUT pulling: the drop-drain decodes + validates the response HEADERS
    // (structural) but does NOT establish (the driver never observed the response).
  }
  // The HEADERS was decoded by the drop-drain, but it was never OBSERVED, so the
  // client must NOT be established and must stay in Handshaking — no Established.
  assert!(
    !c.is_established(),
    "an unobserved (dropped-before-next) response must NOT establish the tunnel"
  );
  assert!(
    c.phase.is_handshaking(),
    "the client stays Handshaking (not Open) on an unobserved response"
  );
  assert!(!c.is_terminal(), "a valid response is not a teardown");
  assert_eq!(
    c.poll_event(),
    None,
    "no Established (and no spurious event) on the unobserved-drop path"
  );
}

#[test]
fn drop_malformed_first_headers_unobserved_is_still_fatal() {
  // The structural half of the split: the drop-drain must STILL decode + validate
  // the FIRST HEADERS section even though it does not grant
  // readiness. A response HEADERS frame whose field section is malformed in a later
  // field line, dropped WITHOUT any `next()`, must make the connection terminal —
  // the structural decode runs on the drop path and a malformed section is fatal —
  // while of course NOT establishing the tunnel.
  let mut c = Connection::<Client>::new(Limits::new());
  let id = StreamId::new(8);
  c.provide_stream(StreamRole::Request, id);
  // Same malformed section as `malformed_response_headers_does_not_establish_*`:
  // 0xd9 = valid `:status 200`, then 0x80 = a dynamic-table reference this
  // static-only decoder rejects.
  let fs = [0x00u8, 0x00, 0xd9, 0x80];
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(crate::frame::FrameType::Headers, fs.len() as u64, &mut hdr)
    .unwrap();
  let mut frame = std::vec::Vec::new();
  frame.extend_from_slice(&hdr[..hn]);
  frame.extend_from_slice(&fs);
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = c
      .handle_stream(id, &frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop WITHOUT any next(): the drop-drain's structural decode hits the bad field.
  }
  assert!(
    !c.is_established(),
    "a malformed response must not establish, observed or not"
  );
  assert!(
    c.is_terminal(),
    "the drop-drain must still fail the connection on a malformed first HEADERS"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed)),
    "the malformed section surfaces as exactly one terminal ConnError on drop"
  );
  assert_eq!(c.poll_event(), None, "exactly one ConnError");
}

#[test]
fn drop_request_frames_unobserved_then_later_data_is_message_error_server() {
  // Server abandoned-stream path: dropping `Frames` before any `next()` over a VALID
  // first HEADERS frame leaves the inbound FSM in its tunnel phase (decoding the
  // first HEADERS commits that phase, and the drop-drain decodes it), marking the
  // stream `request_abandoned`. Abandonment is INERT — the driver never observes the
  // CONNECT request and so never establishes the tunnel — but it is NOT terminal, so
  // a LATER `handle_stream` is still VALIDATED. A peer that then sends DATA on this
  // never-established stream commits a premature-DATA violation (RFC 9114 §4.4): the
  // abandoned-stream validation path must surface NO `Frame::Data` (the tunnel was
  // never established) AND fail the connection with exactly one
  // `ConnError(MessageError)`. An abandoned stream is not terminal, so it must not
  // bypass the DATA gate.
  let mut s = server_request_registered_no_peer_settings();
  // Deliver the client's control-stream SETTINGS so the peer-SETTINGS gate is
  // satisfied; that isolates the request-OBSERVED gate as the only thing that could
  // block `accept_with` (so its WouldBlock is specifically the unobserved request).
  let mut sc = [0u8; 128];
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  // A valid CONNECT request HEADERS frame, dropped WITHOUT any next(): the drop-drain
  // decodes it (advancing the FSM into Tunnel) but marks the stream abandoned.
  let bytes = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut rsc = std::vec![0u8; 512];
  {
    let _frames = s
      .handle_stream(StreamId::new(0), &bytes, &mut rsc)
      .expect("handle_stream only builds the iterator");
    // Drop without pulling: marks `request_abandoned`.
  }
  assert!(
    !s.request_received(),
    "an unobserved (dropped-before-next) request must NOT set request_received"
  );
  assert!(!s.is_terminal(), "abandonment alone is not a teardown");
  // Now deliver a DATA frame on the SAME request stream in a SEPARATE later read. The
  // abandoned-stream validation path drives the FSM (in Tunnel) and hits the
  // establishment gate: the tunnel was never established, so this premature DATA is
  // `H3_MESSAGE_ERROR`. NO `Frame::Data` surfaces, and the connection becomes terminal.
  let data = request_data_frame(b"smuggled");
  let mut dsc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(StreamId::new(0), &data, &mut dsc)
      .expect("handle_stream on an abandoned request stream surfaces an empty iterator");
    assert!(
      frames
        .next()
        .expect("an abandoned stream surfaces no Frame::Data")
        .is_none(),
      "an abandoned (dropped-unobserved) request stream must surface NO Frame::Data"
    );
  }
  assert!(
    s.is_terminal(),
    "premature DATA on a never-established (abandoned) stream is a §4.4 violation: terminal"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "the abandoned-stream validation path fails premature DATA with H3_MESSAGE_ERROR"
  );
  assert_eq!(s.poll_event(), None, "exactly one terminal ConnError");
  // The connection is now `Failed`, so `accept_with` reports `Closed` (not the prior
  // retriable WouldBlock) and the tunnel never establishes.
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::Closed),
    "accept_with on the now-failed connection is Closed, never establishing"
  );
  assert!(
    !s.is_established(),
    "the tunnel must not establish on an abandoned-then-failed request"
  );
}

// ── tunnel DATA is yielded only once the tunnel is established ────────────────

/// A fresh GENERAL server with the peer's (client's) control-stream SETTINGS decoded
/// and request stream id 0 registered, but with no response sent yet. The General twin
/// of [`server_handshaking_with_peer_settings`]: the state in which a peer can send (or
/// coalesce) a request body before the server has responded.
fn general_server_handshaking_with_peer_settings() -> Connection<Server, General> {
  let mut s = Connection::<Server, General>::new(Limits::new());
  s.start().expect("server start");
  drain_transmits(&mut s);
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(s.peer_settings().is_some(), "peer SETTINGS decoded");
  s
}

/// A fresh server in `Handshaking` with the peer's (client's) control-stream
/// SETTINGS decoded and the request stream (id 0) registered, but NOT yet accepted.
/// This is the state in which a peer can coalesce the request HEADERS and a DATA
/// frame before the server has sent its 2xx.
fn server_handshaking_with_peer_settings() -> Connection<Server> {
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  let bytes = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(s.peer_settings().is_some(), "peer SETTINGS decoded");
  assert!(s.phase.is_handshaking(), "the server is Handshaking");
  s
}

#[test]
fn server_coalesced_request_then_data_before_accept_is_message_error() {
  // A peer coalesces the CONNECT request HEADERS and a DATA frame in ONE
  // `handle_stream` read, BEFORE the server has accepted (sent its 2xx). The
  // phase is still `Handshaking` — observing the HEADERS only sets `request_received`,
  // and `accept_with` cannot run while the `Frames` borrow is held — so the tunnel is
  // NOT established. The DATA is therefore premature (RFC 9114 §4.4): `Frames::next`
  // must yield the `Frame::Request` and then FAIL the DATA with `H3_MESSAGE_ERROR`,
  // routing through the centralized fail transition (terminal, one ConnError), so the
  // driver never processes pre-accept tunnel bytes.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  // request HEADERS + DATA coalesced in a single input.
  let mut input = request_headers_frame(&CONNECT_REQUEST[..]);
  input.extend_from_slice(&request_data_frame(b"smuggled"));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator");
    // First yield: the CONNECT request HEADERS.
    match frames.next().expect("the request HEADERS yield") {
      Some(Frame::Request(mut hs)) => while hs.next().expect("req header").is_some() {},
      _ => panic!("expected Frame::Request first"),
    }
    // Second yield: the premature DATA is the message error (not a `Frame::Data`).
    assert_eq!(
      frames.next().err(),
      Some(H3Error::MessageError),
      "DATA before the 2xx is H3_MESSAGE_ERROR"
    );
  }
  // The lazy error routed through `fail`: the connection is terminal with exactly one
  // ConnError(MessageError) and no Established.
  assert!(
    s.is_terminal(),
    "premature tunnel DATA makes the connection terminal"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "exactly one terminal ConnError(MessageError)"
  );
  assert_eq!(s.poll_event(), None, "exactly one event");
  // A later accept is now refused outright (terminal), not WouldBlock.
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::Closed),
    "accept_with on a failed connection returns Closed"
  );
}

#[test]
fn server_accept_then_separate_data_yields_frame_data() {
  // The normal path stays green: the request HEADERS arrive in one `handle_stream`
  // (→ `Frame::Request`), the server `accept_with`s (→ `Open`, sets
  // `tunnel_established`), THEN a SEPARATE `handle_stream` delivers a DATA frame — it
  // must yield `Frame::Data` with no error. This is the `client_server_connect_then_tunnel`
  // shape at the connection level.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  // The request HEADERS alone, observed (sets `request_received`).
  deliver_connect_request(&mut s, req_id);
  // Accept: sends the 2xx and establishes the tunnel.
  s.accept_with(&RESPONSE[..]).expect("accept_with succeeds");
  assert!(s.is_established(), "the tunnel is Open after accept_with");
  assert_eq!(s.poll_event(), Some(Event::Established));
  drain_transmits(&mut s);
  // A separate DATA frame now yields the chunk (the tunnel is established).
  let data = request_data_frame(b"payload");
  let mut sc = std::vec![0u8; 512];
  let mut got = Vec::new();
  {
    let mut frames = s
      .handle_stream(req_id, &data, &mut sc)
      .expect("handle_stream after accept");
    while let Some(f) = frames.next().expect("post-accept frame") {
      match f {
        Frame::Data(chunk) => got.extend_from_slice(chunk.payload()),
        _ => panic!("expected Frame::Data"),
      }
    }
  }
  assert_eq!(got.as_slice(), b"payload", "post-accept tunnel DATA flows");
  assert!(
    !s.is_terminal(),
    "a normal post-accept DATA is not a teardown"
  );
  assert_eq!(s.poll_event(), None, "no error event on the normal path");
}

#[test]
fn half_close_after_open_still_delivers_peer_data() {
  // The gate must NOT break a half-close: once the tunnel is established
  // (`tunnel_established` true), a local `close()` moves the phase to `Closing` but
  // leaves `tunnel_established` true — so subsequent inbound DATA in this post-`Open`
  // half-close STILL yields `Frame::Data`. (Gating on `is_open()` would wrongly drop
  // it; gating on `tunnel_established` is correct.)
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  assert!(c.is_established(), "the client tunnel is Open");
  c.close();
  assert!(c.phase.is_closing(), "close() moved the phase to Closing");
  // Inbound DATA during the half-close still surfaces as Frame::Data.
  let data = request_data_frame(b"after-close");
  let mut sc = std::vec![0u8; 512];
  let mut got = Vec::new();
  {
    let mut frames = c
      .handle_stream(req_id, &data, &mut sc)
      .expect("handle_stream during half-close");
    while let Some(f) = frames.next().expect("half-close frame") {
      match f {
        Frame::Data(chunk) => got.extend_from_slice(chunk.payload()),
        _ => panic!("expected Frame::Data"),
      }
    }
  }
  assert_eq!(
    got.as_slice(),
    b"after-close",
    "a post-Open half-close still delivers peer DATA"
  );
  assert!(
    !c.phase.is_failed(),
    "delivering DATA during a half-close must not fail the connection"
  );
}

#[test]
fn client_establish_then_data_yields_frame_data() {
  // Client positive control: the genuinely-premature client case is UNCONSTRUCTABLE
  // — the client's stream FSM requires HEADERS before DATA, so DATA
  // can never precede the response on a live stream, and observing the response
  // HEADERS runs `establish` (sets `tunnel_established`) BEFORE any same-drain DATA.
  // The only way to reach Tunnel without establishing is to drop the response
  // `Frames` unobserved, which sets `request_abandoned`: the stream surfaces no
  // `Frame::Data`, but later premature DATA is still validated and fails the connection
  // (covered by `drop_response_frames_unobserved_then_later_data_is_message_error_client`).
  // So this test instead asserts the gate does NOT misfire on the client: once the client
  // establishes on the response, `tunnel_established` is true and a subsequent DATA
  // frame still yields `Frame::Data` (no spurious MessageError).
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  drain_transmits(&mut c);
  // A valid response HEADERS, observed via next() so the FSM reaches Tunnel AND the
  // tunnel establishes.
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("response HEADERS decode");
    match frames.next().expect("response frame") {
      Some(Frame::Response { mut headers, .. }) => {
        while headers.next().expect("resp header").is_some() {}
      }
      _ => panic!("expected Frame::Response"),
    }
  }
  assert!(c.is_established(), "the client established on the response");
  drain_transmits(&mut c);
  // Establishment set `tunnel_established`, so subsequent DATA flows (no MessageError).
  let data = request_data_frame(b"client-data");
  let mut dsc = std::vec![0u8; 512];
  let mut got = Vec::new();
  {
    let mut frames = c
      .handle_stream(req_id, &data, &mut dsc)
      .expect("handle_stream after establish");
    while let Some(f) = frames.next().expect("post-establish frame") {
      match f {
        Frame::Data(chunk) => got.extend_from_slice(chunk.payload()),
        _ => panic!("expected Frame::Data"),
      }
    }
  }
  assert_eq!(got.as_slice(), b"client-data");
}

#[test]
fn drop_response_frames_unobserved_then_later_data_is_message_error_client() {
  // Client analog: dropping `Frames` before any `next()` over a VALID response
  // HEADERS frame leaves the FSM in Tunnel without establishing (readiness needs the
  // `next()` yield), marking the stream `request_abandoned`. The client never
  // observed the response, so it never establishes — but abandonment is NOT terminal,
  // so a later DATA read is still VALIDATED. That DATA
  // on a never-established tunnel is premature (RFC 9114 §4.4): NO `Frame::Data` surfaces
  // AND the connection fails with exactly one `ConnError(MessageError)`. The client must
  // not become `Established`.
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  drain_transmits(&mut c);
  assert!(c.phase.is_handshaking(), "the client is Handshaking");
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop without pulling: marks `request_abandoned`, FSM advanced to Tunnel.
  }
  assert!(
    !c.is_established(),
    "an unobserved response must NOT establish the tunnel"
  );
  assert!(c.phase.is_handshaking(), "the client stays Handshaking");
  // Deliver a DATA frame on the same request stream in a SEPARATE later read: the
  // abandoned-stream validation path drives the FSM (in Tunnel) and hits the
  // establishment gate. The tunnel was never established → premature → H3_MESSAGE_ERROR.
  let data = request_data_frame(b"smuggled");
  let mut dsc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &data, &mut dsc)
      .expect("handle_stream on an abandoned request stream surfaces an empty iterator");
    assert!(
      frames
        .next()
        .expect("an abandoned stream surfaces no Frame::Data")
        .is_none(),
      "an abandoned (dropped-unobserved) response stream must surface NO Frame::Data"
    );
  }
  assert!(
    !c.is_established(),
    "premature DATA on an inert stream must not establish the tunnel"
  );
  assert!(
    c.is_terminal(),
    "premature DATA on a never-established (abandoned) stream is a §4.4 violation: terminal"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "the abandoned-stream validation path fails premature DATA with H3_MESSAGE_ERROR"
  );
  assert_eq!(c.poll_event(), None, "exactly one terminal ConnError");
}

#[test]
fn drop_request_frames_unobserved_then_clean_fin_no_peer_closed_server() {
  // A clean FIN after an UNOBSERVED first HEADERS. Dropping `Frames` before any
  // `next()` over a valid CONNECT request HEADERS leaves the FSM
  // in Tunnel, so `Stream::fin()` returns `Ok(())` (clean half-close) and
  // `handle_stream_fin` would enqueue `Event::PeerClosed`. But the tunnel was never
  // observed/established, so the `request_abandoned` guard must make the FIN a no-op:
  // NO `PeerClosed`, and readiness never granted.
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  let bytes = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut rsc = std::vec![0u8; 512];
  {
    let _frames = s
      .handle_stream(StreamId::new(0), &bytes, &mut rsc)
      .expect("handle_stream only builds the iterator");
    // Drop without pulling: marks `request_abandoned`.
  }
  // A clean FIN at a frame boundary: the FSM (in Tunnel) would otherwise make this a
  // PeerClosed half-close, but the `request_abandoned` guard makes it a no-op.
  let _ = s.handle_stream_fin(StreamId::new(0));
  assert!(
    !s.is_terminal(),
    "a clean FIN on an inert stream is not a teardown"
  );
  assert_eq!(
    s.poll_event(),
    None,
    "an abandoned (dropped-unobserved) request stream must surface NO PeerClosed on FIN"
  );
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::WouldBlock),
    "readiness must never be granted on an abandoned request stream"
  );
  assert!(
    !s.is_established(),
    "the tunnel must not establish on an abandoned request"
  );
}

#[test]
fn drop_response_frames_unobserved_then_clean_fin_no_peer_closed_client() {
  // The client analog of the clean-FIN case. Dropping `Frames` before any `next()`
  // over a valid response HEADERS leaves the FSM in
  // Tunnel; a clean FIN must NOT surface `PeerClosed` (the tunnel was never
  // observed/established) and the client must not be `Established`.
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  drain_transmits(&mut c);
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop without pulling: marks `request_abandoned`.
  }
  let _ = c.handle_stream_fin(req_id);
  assert!(
    !c.is_established(),
    "a clean FIN on an inert stream must not establish the tunnel"
  );
  assert!(
    c.phase.is_handshaking(),
    "still Handshaking after the inert FIN"
  );
  assert!(
    !c.is_terminal(),
    "a clean FIN on an inert stream is not a teardown"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "an abandoned (dropped-unobserved) response stream must surface NO PeerClosed on FIN"
  );
}

#[test]
fn observe_request_frame_then_drop_grants_request_received_server() {
  // Server positive twin: when the driver DOES pull `next()` to observe the first
  // `Frame::Request` and only THEN drops the iterator (no trailing forbidden frame),
  // readiness legitimately fires from `next()` — `request_received` is set and
  // `accept_with` proceeds. This is the observed-then-dropped path that MUST keep
  // working, the mirror image of the unobserved-drop case above.
  let mut s = server_request_registered_no_peer_settings();
  let mut sc = [0u8; 128];
  {
    let bytes = peer_control_settings(&[0x08, 0x01]);
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  let bytes = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut rsc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(StreamId::new(0), &bytes, &mut rsc)
      .expect("handle_stream only builds the iterator");
    // OBSERVE the first frame (the CONNECT request) via next(), then drop the rest.
    let first = frames
      .next()
      .expect("first frame ok")
      .expect("a first frame");
    assert!(
      matches!(first, Frame::Request(_)),
      "the first yielded frame is the CONNECT request HEADERS"
    );
    // `frames` drops here AFTER observation — readiness already fired in next().
  }
  assert!(
    s.request_received(),
    "observing the Frame::Request via next() must set request_received"
  );
  assert!(
    !s.is_terminal(),
    "a valid observed request is not a teardown"
  );
  s.accept_with(&RESPONSE[..])
    .expect("accept_with must proceed once the request was observed");
  assert!(
    s.is_established(),
    "the tunnel establishes after observation"
  );
}

#[test]
fn observe_response_frame_then_drop_establishes_client() {
  // Client positive twin: when the driver pulls `next()` to observe the first
  // `Frame::Response` and only THEN drops (no trailing forbidden frame), the
  // `Handshaking → Open` establish legitimately fires from `next()`. The
  // observed-then-dropped path keeps establishing, mirroring the unobserved-drop
  // case above.
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  drain_transmits(&mut c);
  assert!(c.phase.is_handshaking(), "the client is Handshaking");
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("handle_stream only builds the iterator");
    // OBSERVE the response via next(), then drop — establish fires in next().
    let first = frames
      .next()
      .expect("first frame ok")
      .expect("a first frame");
    assert!(
      matches!(first, Frame::Response { .. }),
      "the first yielded frame is the response HEADERS"
    );
    // `frames` drops here AFTER observation — the tunnel is already established.
  }
  assert!(
    c.is_established(),
    "observing the Frame::Response via next() must establish the tunnel"
  );
  assert!(
    !c.is_terminal(),
    "a valid observed response is not a teardown"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::Established),
    "establish enqueues exactly one Established on the observed-then-dropped path"
  );
  assert_eq!(c.poll_event(), None, "no duplicate or spurious event");
}

// ── premature DATA is fatal on EVERY path and for EVERY DATA frame ────────────
//
// Every DATA-frame occurrence — empty or not, on the yield path (`Frames::next`) OR
// the drop path (`drain_for_errors`) — passes the establishment gate: the drop-drain
// fails a coalesced premature DATA item rather than discarding it, and a zero-length
// DATA frame is yielded as one empty occurrence so it reaches the gate too. Premature
// DATA is `H3_MESSAGE_ERROR`, terminal.

#[test]
fn server_coalesced_request_then_data_observed_then_dropped_is_message_error() {
  // Drop-drain path: a peer coalesces the CONNECT request HEADERS and a DATA frame in
  // ONE `handle_stream` read before `accept_with`. The driver pulls ONLY the
  // `Frame::Request` and DROPS the iterator. The drop-drain must apply the SAME gate
  // as the yield path: were the premature DATA discarded (`request_received` already
  // set), a later `accept_with` would establish a tunnel that already smuggled
  // pre-accept bytes. Instead the premature DATA fails the connection with
  // `H3_MESSAGE_ERROR`, terminal, and the later `accept_with` reports `Closed`.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  let mut input = request_headers_frame(&CONNECT_REQUEST[..]);
  input.extend_from_slice(&request_data_frame(b"smuggled"));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Observe ONLY the request HEADERS, then drop (leaving the premature DATA for the
    // drop-drain to detect).
    match frames.next().expect("the request HEADERS yield") {
      Some(Frame::Request(mut hs)) => while hs.next().expect("req header").is_some() {},
      _ => panic!("expected Frame::Request first"),
    }
    // `frames` drops here WITHOUT pulling the DATA: the drop-drain must fail it.
  }
  assert!(
    s.is_terminal(),
    "premature DATA left on the drop path must still make the connection terminal"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "the drop-drain routes premature DATA through fail(MessageError)"
  );
  assert_eq!(s.poll_event(), None, "exactly one terminal event");
  assert_eq!(
    s.accept_with(&RESPONSE[..]),
    Err(Error::Closed),
    "a later accept_with on the failed connection is Closed, never establishing a corrupted tunnel"
  );
}

#[test]
fn server_coalesced_request_then_data_unobserved_drop_is_message_error() {
  // Unobserved drop: the same coalesced HEADERS+DATA, but the driver drops the
  // iterator WITHOUT any next(). The drop-drain decodes the first HEADERS
  // UNOBSERVED (marking `request_abandoned`), then hits the premature DATA item — a
  // real RFC 9114 §4.4 violation by the peer that SUPERSEDES mere abandonment (exactly
  // as a trailing forbidden frame already fails an abandoned-stream drain). So the
  // connection fails with `H3_MESSAGE_ERROR` rather than going quietly inert.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  let mut input = request_headers_frame(&CONNECT_REQUEST[..]);
  input.extend_from_slice(&request_data_frame(b"smuggled"));
  let mut sc = std::vec![0u8; 512];
  {
    let _frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator");
    // Drop WITHOUT any next(): unobserved first HEADERS, then premature DATA.
  }
  assert!(
    s.is_terminal(),
    "a peer §4.4 violation (premature DATA) supersedes abandonment and fails the connection"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "premature DATA on the unobserved-drop path is H3_MESSAGE_ERROR"
  );
  assert_eq!(s.poll_event(), None, "exactly one terminal event");
}

#[test]
fn server_zero_length_data_before_accept_is_message_error() {
  // Zero-length DATA: the FSM yields a length-0 DATA frame as one empty occurrence, so
  // it reaches the gate rather than being silently skipped. An EMPTY premature DATA
  // frame before `accept_with` is `H3_MESSAGE_ERROR` just like a non-empty one (it
  // must not yield Ok(None)). Driven via `Frames::next`.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  // request HEADERS + a length-0 DATA frame coalesced.
  let mut input = request_headers_frame(&CONNECT_REQUEST[..]);
  input.extend_from_slice(&request_data_frame(b""));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator");
    match frames.next().expect("the request HEADERS yield") {
      Some(Frame::Request(mut hs)) => while hs.next().expect("req header").is_some() {},
      _ => panic!("expected Frame::Request first"),
    }
    // The empty DATA before the 2xx is the message error (not Ok(None)).
    assert_eq!(
      frames.next().err(),
      Some(H3Error::MessageError),
      "a zero-length DATA before the 2xx is H3_MESSAGE_ERROR"
    );
  }
  assert!(
    s.is_terminal(),
    "premature empty DATA makes the connection terminal"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "exactly one terminal ConnError(MessageError)"
  );
  assert_eq!(s.poll_event(), None, "exactly one event");
}

#[test]
fn server_zero_length_data_before_accept_drop_drain_is_message_error() {
  // Drop-drain variant: the same coalesced request HEADERS + length-0 DATA, but the
  // driver pulls only `Frame::Request` and drops. The empty DATA must hit the gate on
  // the DROP path too and fail the connection.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  let mut input = request_headers_frame(&CONNECT_REQUEST[..]);
  input.extend_from_slice(&request_data_frame(b""));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &input, &mut sc)
      .expect("handle_stream only builds the iterator");
    match frames.next().expect("the request HEADERS yield") {
      Some(Frame::Request(mut hs)) => while hs.next().expect("req header").is_some() {},
      _ => panic!("expected Frame::Request first"),
    }
    // Drop with the empty DATA unconsumed: the drop-drain must fail it.
  }
  assert!(
    s.is_terminal(),
    "a zero-length premature DATA on the drop path is fatal too"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "the drop-drain routes the empty premature DATA through fail(MessageError)"
  );
  assert_eq!(s.poll_event(), None, "exactly one terminal event");
}

#[test]
fn server_zero_length_data_when_established_surfaces_no_frame_data() {
  // The established case must NOT misfire: once the tunnel is `Open`
  // (`tunnel_established`), a length-0 DATA frame is a legal (if empty) occurrence. It
  // passes the gate, but `Frames::next` must NOT surface an empty `Frame::Data` (the
  // driver is never handed empty chunks) — it skips it and returns Ok(None), with no
  // error and no teardown.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  deliver_connect_request(&mut s, req_id);
  s.accept_with(&RESPONSE[..]).expect("accept_with succeeds");
  assert!(s.is_established(), "the tunnel is Open after accept_with");
  assert_eq!(s.poll_event(), Some(Event::Established));
  drain_transmits(&mut s);
  // A length-0 DATA frame on the established tunnel: consumed, not surfaced.
  let data = request_data_frame(b"");
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &data, &mut sc)
      .expect("handle_stream after accept");
    assert!(
      frames
        .next()
        .expect("no error on an established empty DATA")
        .is_none(),
      "an established zero-length DATA must NOT surface an empty Frame::Data"
    );
  }
  assert!(
    !s.is_terminal(),
    "an established empty DATA frame is not a teardown"
  );
  assert_eq!(
    s.poll_event(),
    None,
    "no event from a consumed empty DATA frame"
  );
}

#[test]
fn server_established_empty_then_nonempty_data_yields_only_nonempty() {
  // Interleaving control: a length-0 DATA frame FOLLOWED by a non-empty DATA frame,
  // coalesced in one read on an established tunnel. `Frames::next` skips the
  // empty occurrence and yields exactly the non-empty chunk — proving the skip loop
  // advances correctly past an empty frame to the next real one.
  let req_id = StreamId::new(0);
  let mut s = server_handshaking_with_peer_settings();
  deliver_connect_request(&mut s, req_id);
  s.accept_with(&RESPONSE[..]).expect("accept_with succeeds");
  assert_eq!(s.poll_event(), Some(Event::Established));
  drain_transmits(&mut s);
  let mut data = request_data_frame(b"");
  data.extend_from_slice(&request_data_frame(b"payload"));
  let mut sc = std::vec![0u8; 512];
  let mut got = Vec::new();
  {
    let mut frames = s
      .handle_stream(req_id, &data, &mut sc)
      .expect("handle_stream after accept");
    while let Some(f) = frames.next().expect("post-accept frame") {
      match f {
        Frame::Data(chunk) => got.extend_from_slice(chunk.payload()),
        _ => panic!("expected only Frame::Data"),
      }
    }
  }
  assert_eq!(
    got.as_slice(),
    b"payload",
    "the empty DATA is skipped; only the non-empty chunk surfaces"
  );
  assert!(
    !s.is_terminal(),
    "normal established DATA is not a teardown"
  );
  assert_eq!(
    s.poll_event(),
    None,
    "no error on the established interleaved path"
  );
}

// ── an abandoned (dropped-unobserved) request stream is validation-only ───────
//
// An abandoned request stream is NOT terminal — only a `Failed` connection bypasses the
// FSM/gate entirely. So the `request_abandoned` short-circuit must NOT blindly ignore
// later bytes/FINs: a peer can send a valid HEADERS (driver drops it unobserved →
// abandoned), then send DATA in a LATER read before `accept_with`, and that premature
// DATA must still reach the gate and fail the connection. An abandoned stream's later
// input runs through the same validation path (the DATA gate + FSM error checks),
// surfacing nothing but failing on the peer's protocol violations.
// (The two-read DATA cases are covered by
// `drop_request_frames_unobserved_then_later_data_is_message_error_{server,client}`.)

#[test]
fn abandoned_request_then_separate_data_before_accept_is_message_error_server() {
  // The server drops an otherwise-VALID request HEADERS iterator UNOBSERVED, then
  // receives a SEPARATE DATA frame on the same request
  // stream in a later `handle_stream`, all BEFORE `accept_with`. The abandoned stream is
  // not terminal, so this premature DATA must still hit the establishment gate (the
  // tunnel was never established) and fail the connection with `H3_MESSAGE_ERROR`. This
  // isolates the abandoned-then-separate-read path WITHOUT first delivering peer SETTINGS
  // (the §4.4 violation is independent of the peer-SETTINGS gate).
  let req_id = StreamId::new(0);
  let mut s = server_request_registered_no_peer_settings();
  // A valid CONNECT request HEADERS, dropped without any next(): abandoned, FSM → Tunnel.
  let headers = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut hsc = std::vec![0u8; 512];
  {
    let _frames = s
      .handle_stream(req_id, &headers, &mut hsc)
      .expect("handle_stream only builds the iterator");
    // Drop unobserved: marks `request_abandoned`.
  }
  assert!(!s.is_terminal(), "abandonment alone is not a teardown");
  assert!(
    !s.request_received(),
    "the unobserved request never granted readiness"
  );
  // A SEPARATE later read carrying a DATA frame: premature (tunnel never established).
  let data = request_data_frame(b"smuggled");
  let mut dsc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(req_id, &data, &mut dsc)
      .expect("the abandoned-stream validation path surfaces an empty iterator");
    assert!(
      frames
        .next()
        .expect("no Frame::Data from an abandoned stream")
        .is_none(),
      "an abandoned request stream surfaces NO Frame::Data"
    );
  }
  assert!(
    s.is_terminal(),
    "premature DATA in a separate read on an abandoned stream fails the connection"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MessageError)),
    "the abandoned-stream DATA gate fires H3_MESSAGE_ERROR"
  );
  assert_eq!(s.poll_event(), None, "exactly one terminal ConnError");
}

#[test]
fn abandoned_request_then_midframe_fin_is_frame_error_server() {
  // FIN-consistency: a FIN on an abandoned request stream must also be VALIDATED, not
  // blindly ignored. The peer first sends a valid HEADERS frame (dropped unobserved →
  // abandoned, FSM in Tunnel), then sends ONE byte of a frame header (leaving the FSM
  // mid-frame), then FINs. A mid-frame FIN is a real framing violation (RFC 9114 §7.1),
  // so it must fail the connection with `H3_FRAME_ERROR` — even on an abandoned stream.
  // (A CLEAN FIN on an abandoned stream stays inert / non-terminal — that is the
  // `drop_request_frames_unobserved_then_clean_fin_no_peer_closed_server` invariant.)
  let req_id = StreamId::new(0);
  let mut s = server_request_registered_no_peer_settings();
  // A valid CONNECT request HEADERS, dropped unobserved: abandoned, FSM → Tunnel.
  let headers = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut hsc = std::vec![0u8; 512];
  {
    let _frames = s
      .handle_stream(req_id, &headers, &mut hsc)
      .expect("handle_stream only builds the iterator");
  }
  assert!(!s.is_terminal(), "abandonment alone is not a teardown");
  // Feed one byte of a DATA frame header, leaving the (abandoned) FSM mid-frame. The
  // abandoned-stream validation path drives the FSM but surfaces nothing; one partial
  // header byte completes no item and is not itself an error.
  let mut psc = std::vec![0u8; 64];
  {
    let mut frames = s
      .handle_stream(req_id, &[0x01], &mut psc)
      .expect("a partial header on an abandoned stream is not an error");
    assert!(
      frames
        .next()
        .expect("no item from a partial header")
        .is_none(),
      "a partial header surfaces nothing"
    );
  }
  assert!(
    !s.is_terminal(),
    "a partial header alone is not yet a violation"
  );
  // Now FIN mid-frame: the abandoned-stream FIN path validates `Stream::fin()`,
  // which reports the mid-frame truncation as a frame error and fails the connection.
  let _ = s.handle_stream_fin(req_id);
  assert!(
    s.is_terminal(),
    "a mid-frame FIN on an abandoned stream is a framing violation: terminal"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::FrameError)),
    "a mid-frame FIN on an abandoned stream is H3_FRAME_ERROR (validated, not ignored)"
  );
  assert_eq!(s.poll_event(), None, "exactly one terminal ConnError");
}

#[test]
fn fully_drained_first_headers_path_is_unchanged() {
  // Positive control: the shared `on_headers_decoded` must leave the normal
  // FULLY-DRAINED path identical — the client still establishes exactly once when
  // it pulls the response, and the drop afterwards (carriers already spent) is a
  // no-op. This guards against the shared helper double-firing or shifting the
  // establish off the pulled path.
  let req_id = StreamId::new(0);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  c.provide_stream(StreamRole::Request, req_id);
  drain_transmits(&mut c);
  let frame = request_headers_frame(&RESPONSE[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &frame, &mut sc)
      .expect("response HEADERS decode");
    let mut saw = false;
    while let Some(f) = frames.next().expect("response frame") {
      if let Frame::Response { mut headers, .. } = f {
        saw = true;
        while headers.next().expect("resp header").is_some() {}
      }
    }
    assert!(
      saw,
      "the client yields the response HEADERS on the drained path"
    );
    // Pulling the response already established; the drop here is a no-op.
  }
  assert!(
    c.is_established(),
    "the drained path establishes the tunnel"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::Established),
    "exactly one Established on the drained path"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "the post-drain drop must not re-fire establish"
  );
}

// ── the terminal ConnError is non-droppable (survives a full queue) ────

/// Fills a connection's event queue with benign `PeerClosed` events, so that a subsequent
/// fatal path cannot find a place there for its `ConnError` — proving the terminal error
/// survives via the dedicated `conn_error` slot. Returns the number pushed.
fn saturate_event_queue<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>) -> usize {
  let mut n = 0usize;
  while !c.events.is_full() {
    c.events.push_lifecycle(Event::PeerClosed);
    n += 1;
  }
  n
}

/// Drains `poll_event`, returning the count of terminal `ConnError`s seen and the
/// first such error. Asserts exactly one `ConnError` is delivered (the terminal
/// code), regardless of how many benign events preceded it in the queue.
fn drain_until_single_conn_error<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>) -> H3Error {
  let mut conn_errors = std::vec::Vec::new();
  while let Some(ev) = c.poll_event() {
    if let Event::ConnError(e) = ev {
      conn_errors.push(e);
    }
  }
  assert_eq!(
    conn_errors.len(),
    1,
    "exactly one terminal ConnError must be delivered despite the full queue"
  );
  conn_errors[0]
}

#[test]
fn terminal_conn_error_survives_saturated_queue_on_duplicate_provide_stream() {
  // `provide_stream`'s duplicate-CRITICAL-role path is a NO-RETURN-VALUE fatal path
  // — without the dedicated `conn_error` slot, a saturated event queue would swallow
  // its terminal ConnError and leave the connection Failed with NO observable error.
  // With the slot, the terminal code is delivered exactly once. (A duplicate REQUEST
  // id is no longer fatal in the multi-stream core, so a critical role is the
  // duplicate-stream trigger.)
  let mut c = Connection::<Client>::new(Limits::new());
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  assert!(!c.is_terminal(), "healthy after the first binding");
  // Saturate the event queue so a queue-only push would be lost.
  saturate_event_queue(&mut c);
  // Trigger the no-return fatal path: a different id for the already-bound critical role.
  c.provide_stream(StreamRole::ControlOut, StreamId::new(6));
  assert!(
    c.is_terminal(),
    "the duplicate critical stream makes the connection Failed even with a full queue"
  );
  // The terminal ConnError is delivered exactly once (after the benign events).
  assert_eq!(
    drain_until_single_conn_error(&mut c),
    H3Error::StreamCreation,
    "the saturated queue must not swallow the duplicate-stream terminal error"
  );
  // After it is delivered, the connection is terminal with an empty queue.
  assert_eq!(c.poll_event(), None, "the terminal error is delivered once");
  // A second fatal condition does not re-deliver or overwrite the terminal error.
  c.provide_stream(StreamRole::ControlOut, StreamId::new(10));
  assert_eq!(
    c.poll_event(),
    None,
    "a second fatal condition must not re-deliver a terminal ConnError"
  );
}

#[test]
fn terminal_conn_error_survives_saturated_queue_on_critical_stream_fin() {
  // `handle_stream_fin` on a critical stream is the other NO-RETURN fatal path. With
  // the event queue saturated, the ClosedCriticalStream terminal error must still
  // surface (via the dedicated slot), exactly once.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // Register the peer's inbound control stream (uni type 0x00) on id 11.
  {
    let _ = c
      .handle_stream(StreamId::new(11), &[0x00], &mut sc)
      .expect("control stream type byte ok");
  }
  assert!(
    !c.is_terminal(),
    "healthy after registering the control stream"
  );
  // Saturate the event queue.
  saturate_event_queue(&mut c);
  // FIN the critical (control) stream: a no-return fatal path.
  let _ = c.handle_stream_fin(StreamId::new(11));
  assert!(
    c.is_terminal(),
    "closing a critical stream is terminal even with a full queue"
  );
  assert_eq!(
    drain_until_single_conn_error(&mut c),
    H3Error::ClosedCriticalStream,
    "the saturated queue must not swallow the closed-critical-stream terminal error"
  );
  assert_eq!(c.poll_event(), None, "the terminal error is delivered once");
  // A second critical-stream FIN must not re-deliver the terminal error.
  let _ = c.handle_stream_fin(StreamId::new(11));
  assert_eq!(
    c.poll_event(),
    None,
    "a repeated critical-stream FIN must not re-deliver a ConnError"
  );
}

#[test]
fn terminal_conn_error_supersedes_queued_events() {
  // Once the connection fails it is terminal-priority. Benign lifecycle events
  // already in the queue when the
  // failure occurs are DISCARDED by the fail transition (`events.clear()`), and
  // `poll_event` yields EXACTLY the terminal ConnError (from the dedicated slot),
  // then None — no stale queued PeerClosed ahead of it.
  let mut c = Connection::<Client>::new(Limits::new());
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  // A couple of benign events (not a saturating flood) precede the failure.
  c.events.push_lifecycle(Event::PeerClosed);
  c.events.push_lifecycle(Event::PeerClosed);
  // No-return fatal path (a duplicate critical stream) with room still in the queue.
  c.provide_stream(StreamRole::ControlOut, StreamId::new(6));
  assert!(c.is_terminal());
  // The terminal ConnError supersedes the stale queued events: it is delivered
  // first and alone, with the previously-queued PeerClosed events suppressed.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation)),
    "the terminal error supersedes the stale queued events"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "the stale queued PeerClosed events were discarded by the fail"
  );
}

// ── the `Failed` terminal state is enforced on the inbound paths ─────────────

/// A request-stream DATA frame (`[DATA header][payload]`), ready to feed via
/// `handle_stream` once the request FSM is in Tunnel.
fn request_data_frame(payload: &[u8]) -> Vec<u8> {
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(
    crate::frame::FrameType::Data,
    payload.len() as u64,
    &mut hdr,
  )
  .expect("DATA frame header encodes");
  let mut v = Vec::new();
  v.extend_from_slice(&hdr[..hn]);
  v.extend_from_slice(payload);
  v
}

#[test]
fn handle_stream_after_fail_yields_no_data_and_stays_failed() {
  // A `Failed` connection must not PROCESS or YIELD inbound request-stream data. The
  // exploit: establish the tunnel (request FSM in Tunnel, so a
  // DATA frame would normally yield `Frame::Data`), then fail the connection via a
  // NO-RETURN fatal path — a critical (inbound control) stream FIN. The request FSM
  // is untouched (still Tunnel), so without the guard a later DATA frame would be
  // decoded and `Frame::Data` yielded AFTER the connection-fatal error and BEFORE
  // the terminal ConnError is polled. With the guard, `handle_stream` returns an
  // empty iterator: no frame, no processing.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Sanity: while Open, a DATA frame on the request stream yields the chunk.
  {
    let data = request_data_frame(b"pre");
    let mut sc = std::vec![0u8; 512];
    let mut frames = c
      .handle_stream(req_id, &data, &mut sc)
      .expect("handle_stream while Open");
    let mut saw = Vec::new();
    while let Some(f) = frames.next().expect("frame") {
      if let Frame::Data(chunk) = f {
        saw.extend_from_slice(chunk.payload());
      }
    }
    assert_eq!(saw.as_slice(), b"pre", "DATA flows while Open");
  }
  // Fail via a no-return fatal path: FIN the peer's inbound control stream (id 3,
  // registered when `client_after_peer_settings` fed the SETTINGS).
  let _ = c.handle_stream_fin(StreamId::new(3));
  assert!(c.phase.is_failed(), "a critical-stream FIN makes it Failed");
  // Now a request-stream DATA frame must NOT be processed or yielded.
  {
    let data = request_data_frame(b"post");
    let mut sc = std::vec![0u8; 512];
    let mut frames = c
      .handle_stream(req_id, &data, &mut sc)
      .expect("handle_stream on a Failed connection is an empty no-op iterator");
    assert!(
      frames
        .next()
        .expect("no frames on a Failed connection")
        .is_none(),
      "a Failed connection must not yield any Frame::Data"
    );
  }
  // The connection is still Failed, and the terminal ConnError is what surfaces.
  assert!(c.phase.is_failed(), "the connection stays Failed");
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "the terminal ConnError is the event delivered (no application data ahead of it)"
  );
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn handle_stream_after_fail_via_duplicate_critical_yields_no_data() {
  // Another no-return path: fail via a duplicate critical stream (a SECOND inbound
  // control stream) and confirm a subsequent request-stream DATA frame is likewise
  // ignored — empty iterator. (A duplicate REQUEST id is no longer fatal in the
  // multi-stream core, so a critical stream is the duplicate-stream trigger.)
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // No-return fatal path: a second inbound control stream (id 3 already classified).
  let mut tc = [0u8; 32];
  {
    let _ = c.handle_stream(StreamId::new(11), &[0x00], &mut tc);
  }
  assert!(c.phase.is_failed(), "a duplicate critical stream fails it");
  let data = request_data_frame(b"post");
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(req_id, &data, &mut sc)
      .expect("Failed handle_stream is an empty no-op");
    assert!(
      frames.next().expect("no frames").is_none(),
      "no Frame::Data after a fatal duplicate critical stream"
    );
  }
  assert!(c.phase.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation)),
    "the terminal ConnError is still the delivered event"
  );
  assert_eq!(c.poll_event(), None);
}

#[test]
fn handle_stream_after_fail_ignores_control_stream_bytes() {
  // The Failed guard covers EVERY stream type, not just the request stream. After a
  // fatal error, even further control-stream bytes are ignored (no processing, no
  // second error) — the connection is terminal.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // Register the peer's inbound control stream on id 11, then fail via its FIN.
  {
    let _ = c
      .handle_stream(StreamId::new(11), &[0x00], &mut sc)
      .expect("control type byte ok");
  }
  let _ = c.handle_stream_fin(StreamId::new(11));
  assert!(c.phase.is_failed(), "the critical-stream FIN failed it");
  // A forbidden control-stream frame (a DATA frame) would normally be
  // FrameUnexpected, but on a Failed connection `handle_stream` is a no-op: it must
  // return Ok(empty), not re-error.
  {
    let frames = c
      .handle_stream(StreamId::new(11), &[0x00, 0x00], &mut sc)
      .expect("a Failed connection ignores further control bytes");
    drop(frames);
  }
  // Only the original terminal error is delivered.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  );
  assert_eq!(c.poll_event(), None);
}

#[test]
fn handle_stream_fin_after_fail_emits_no_peer_closed_before_conn_error() {
  // After a no-return fatal path populated the terminal `conn_error` slot, a later
  // request-stream FIN must NOT enqueue `PeerClosed`. Since
  // `poll_event` drains the bounded queue BEFORE the terminal slot, a post-fatal
  // `PeerClosed` would be delivered ahead of the terminal ConnError — breaking
  // terminal ordering. The `Failed` guard makes the FIN a no-op, so the NEXT event
  // is the original ConnError, with nothing intervening.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Fail via a no-return fatal path: FIN the inbound control stream (id 3). The
  // request FSM stays in Tunnel, so `Stream::fin()` would otherwise be a
  // clean Ok(()) → PeerClosed.
  let _ = c.handle_stream_fin(StreamId::new(3));
  assert!(c.phase.is_failed(), "the critical-stream FIN failed it");
  // A request-stream FIN now: must be a no-op (no PeerClosed, no second ConnError).
  let _ = c.handle_stream_fin(req_id);
  // The NEXT event is the original terminal ConnError — nothing ahead of it.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "the original terminal ConnError, with no intervening PeerClosed"
  );
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn clean_request_fin_twice_emits_at_most_one_peer_closed() {
  // Idempotency: a clean request-stream FIN at a Tunnel frame boundary is
  // `PeerClosed` (a graceful half-close). `Stream::fin()` is a pure read that
  // keeps returning Ok(()) at that boundary, so a SECOND clean FIN would re-push
  // `PeerClosed` without the `peer_closed` de-dup. It must be emitted exactly once.
  // Use the helper that drives a client to Open with the request FSM at a Tunnel
  // frame boundary (it also drains the Established event), so PeerClosed is the only
  // event in play.
  let id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(id);
  // First clean FIN: PeerClosed, connection stays non-terminal (half-close).
  let _ = c.handle_stream_fin(id);
  assert_eq!(
    c.poll_event(),
    Some(Event::PeerClosed),
    "first FIN is PeerClosed"
  );
  assert!(!c.is_terminal(), "a clean half-close is not a teardown");
  // Second clean FIN on the (still Tunnel) request stream: NO duplicate PeerClosed.
  let _ = c.handle_stream_fin(id);
  assert_eq!(
    c.poll_event(),
    None,
    "a second clean request FIN must not enqueue a duplicate PeerClosed"
  );
  assert!(!c.is_terminal(), "still a half-close, not terminal");
}

/// Drives a server to `Handshaking` with the peer's (client's) control-stream
/// SETTINGS decoded AND the CONNECT request HEADERS observed as `Frame::Request`
/// (so `request_received` is set, the gate `accept_with` waits on) — but WITHOUT
/// calling `accept_with`, so the tunnel is NOT yet established. This is the exact
/// pre-establishment window in which a peer can FIN its request stream after its
/// HEADERS but before the server sends the 2xx. Leaves the transmit ring drained.
fn server_request_observed_not_yet_accepted(req_id: StreamId) -> Connection<Server> {
  let mut s = server_request_registered_no_peer_settings();
  // Deliver the client's control-stream SETTINGS so the peer-SETTINGS gate is met.
  let bytes = peer_control_settings(&[0x08, 0x01]);
  let mut sc = [0u8; 128];
  {
    let mut frames = s
      .handle_stream(StreamId::new(2), &bytes, &mut sc)
      .expect("control bytes ok");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(s.peer_settings().is_some(), "peer SETTINGS decoded");
  // Observe the CONNECT request HEADERS as `Frame::Request` (sets `request_received`).
  deliver_connect_request(&mut s, req_id);
  drain_transmits(&mut s);
  assert!(
    !s.is_established(),
    "the tunnel must not be established before accept_with"
  );
  s
}

#[test]
fn pre_establishment_clean_request_fin_defers_peer_closed_until_after_established() {
  // A tunnel-lifecycle `PeerClosed` must NEVER precede `Established`. On the SERVER a
  // peer can cleanly FIN its request stream AFTER its CONNECT HEADERS but
  // BEFORE `accept_with` sends the 2xx (the establish point): the request FSM has
  // reached `Tunnel`, but the tunnel is not yet established (`tunnel_established` is
  // still false). `Stream::fin()` returns Ok(()) here, but emitting
  // `PeerClosed` now would surface a tunnel-lifecycle event before `Established`. So
  // the FIN is DEFERRED (`peer_fin_pending` set, nothing emitted), and `establish`
  // (which `accept_with` calls) flushes it RIGHT AFTER pushing `Established` — so the
  // observable order is `Established` then `PeerClosed`, each exactly once.
  let req_id = StreamId::new(0);
  let mut s = server_request_observed_not_yet_accepted(req_id);
  // A clean FIN at the Tunnel frame boundary, BEFORE accept_with: defer, emit nothing.
  let _ = s.handle_stream_fin(req_id);
  assert!(
    !s.is_terminal(),
    "a clean pre-establishment half-close is not a teardown"
  );
  assert_eq!(
    s.poll_event(),
    None,
    "a pre-establishment clean FIN must surface NEITHER Established NOR PeerClosed yet"
  );
  assert!(
    !s.is_established(),
    "still not established before accept_with"
  );
  // Now accept the CONNECT: this establishes the tunnel and flushes the deferred FIN.
  s.accept_with(&RESPONSE[..])
    .expect("accept_with after the request was observed succeeds");
  assert!(s.is_established(), "the tunnel is now established");
  // `Established` is enqueued strictly BEFORE the deferred `PeerClosed`.
  assert_eq!(
    s.poll_event(),
    Some(Event::Established),
    "Established must be delivered FIRST"
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::PeerClosed),
    "the deferred PeerClosed must follow Established"
  );
  assert_eq!(
    s.poll_event(),
    None,
    "Established and PeerClosed are each delivered exactly once"
  );
  assert!(
    !s.is_terminal(),
    "the deferred half-close is still not a teardown"
  );
}

#[test]
fn second_fin_after_deferred_peer_closed_emits_no_duplicate() {
  // Idempotency: after a deferred pre-establishment FIN has been flushed as a single
  // `PeerClosed` (post-`accept_with`), a SECOND clean FIN on the (still
  // `Tunnel`) request stream must NOT enqueue a duplicate. `Stream::fin()` is
  // a pure read that keeps returning Ok(()) at the Tunnel frame boundary, but the
  // `peer_closed` flag — set by the deferred flush — de-dups it: the peer FINs its
  // send side at most once.
  let req_id = StreamId::new(0);
  let mut s = server_request_observed_not_yet_accepted(req_id);
  // Pre-establishment FIN (deferred), then accept_with flushes Established + PeerClosed.
  let _ = s.handle_stream_fin(req_id);
  s.accept_with(&RESPONSE[..]).expect("accept_with succeeds");
  assert_eq!(s.poll_event(), Some(Event::Established));
  assert_eq!(s.poll_event(), Some(Event::PeerClosed));
  assert_eq!(s.poll_event(), None);
  // A second clean FIN on the still-Tunnel request stream: no duplicate PeerClosed.
  let _ = s.handle_stream_fin(req_id);
  assert_eq!(
    s.poll_event(),
    None,
    "a second clean request FIN must not enqueue a duplicate PeerClosed"
  );
  assert!(!s.is_terminal(), "still a half-close, not terminal");
}

#[test]
fn provide_stream_after_fail_is_a_noop() {
  // `provide_stream` on a `Failed` connection is a no-op — it must not bind a new id
  // after the terminal ConnError. The exploit would be the driver opening the
  // request stream LATE on a connection that has already failed via a
  // critical-stream FIN: the late registration must not resurrect bookkeeping on a
  // terminal core.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // Register + FIN the inbound control stream (id 11): a no-return fatal path. No
  // request stream has been bound yet, so `request_id` is still None.
  {
    let _ = c
      .handle_stream(StreamId::new(11), &[0x00], &mut sc)
      .expect("control type byte ok");
  }
  let _ = c.handle_stream_fin(StreamId::new(11));
  assert!(c.phase.is_failed(), "the critical-stream FIN failed it");
  // Now the driver provides the request stream LATE. On a Failed connection this is
  // a no-op: no id bound, no FSM created.
  c.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(c.tunnel_id, None, "a Failed connection binds no request id");
  // The connection stays Failed and only the original terminal error is delivered.
  assert!(c.phase.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  );
  assert_eq!(c.poll_event(), None);
}

#[test]
fn handle_stream_reset_after_fail_emits_no_reset_event() {
  // A stream reset arriving AFTER a fatal error must NOT enqueue a `Reset` event
  // ahead of (or in addition to) the terminal ConnError. The `!is_terminal()` guard
  // covers `Failed` (Failed is terminal); this pins that behavior so a regression is
  // caught.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Fail via a no-return fatal path.
  let _ = c.handle_stream_fin(StreamId::new(3));
  assert!(c.phase.is_failed());
  // A reset on the request stream now: a no-op (no Reset event).
  c.handle_stream_reset(req_id, 0x010c);
  // Only the original terminal ConnError surfaces — no Reset ahead of it.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "no Reset event is enqueued after a fatal ConnError"
  );
  assert_eq!(c.poll_event(), None);
}

// ── the terminal ConnError supersedes a previously-queued graceful event ─

#[test]
fn terminal_conn_error_supersedes_a_previously_queued_reset() {
  // Real API paths: a graceful `Reset` queued by a peer request-stream reset (which
  // enters `Closing`) must be SUPPRESSED when a later no-return fatal path fails the
  // connection — the fail transition clears the pending queue, so `poll_event` yields
  // EXACTLY the terminal ConnError, with no intervening `Reset`. Were the queue
  // drained first, the stale `Reset` would precede the terminal error.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Queue a graceful Reset via the real reset path (enters Closing).
  c.handle_stream_reset(req_id, 0x010c);
  assert!(c.phase.is_closing(), "a peer reset enters Closing");
  // Trigger a no-return fatal path BEFORE polling: FIN the peer's inbound control
  // stream (id 3, registered by the SETTINGS feed). Failed supersedes Closing.
  let _ = c.handle_stream_fin(StreamId::new(3));
  assert!(
    c.phase.is_failed(),
    "the critical-stream FIN supersedes Closing"
  );
  // The next event is the terminal ConnError, with NO intervening Reset.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "the terminal ConnError supersedes the stale queued Reset"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "the stale Reset was discarded by the fail; exactly one event"
  );
}

#[test]
fn terminal_conn_error_supersedes_a_previously_queued_peer_closed() {
  // PeerClosed + duplicate-critical variant: a graceful `PeerClosed` queued by a clean
  // request-stream FIN (a half-close that leaves the
  // tunnel Open) must be SUPPRESSED when a later no-return fatal path — a duplicate
  // critical stream (a SECOND inbound control stream) — fails the connection. The next
  // event is EXACTLY the terminal ConnError, with no intervening PeerClosed. (A
  // duplicate REQUEST id is no longer fatal in the multi-stream core.)
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // A clean request FIN at the Tunnel boundary queues PeerClosed (stays Open).
  let _ = c.handle_stream_fin(req_id);
  assert!(!c.is_terminal(), "a clean half-close is not a teardown");
  // No-return fatal path BEFORE polling: a second inbound control stream (the peer's
  // control stream id 3 was already classified) is a duplicate critical stream.
  let mut sc = [0u8; 32];
  {
    let _ = c.handle_stream(StreamId::new(11), &[0x00], &mut sc);
  }
  assert!(c.phase.is_failed(), "a duplicate critical stream fails it");
  // EXACTLY the terminal ConnError, with NO intervening PeerClosed.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation)),
    "the terminal ConnError supersedes the stale queued PeerClosed"
  );
  assert_eq!(
    c.poll_event(),
    None,
    "the stale PeerClosed was discarded by the fail; exactly one event"
  );
}

// ── poll_transmit is inert once Failed (no stale outbound bytes) ────────

#[test]
fn poll_transmit_is_inert_once_failed_and_drops_queued_data() {
  // A DATA transmit queued while Open must NOT be written after a no-return fatal
  // path makes the connection terminal. Establish the tunnel, `send_data` to queue a
  // DATA transmit (do NOT poll it), then FIN the peer's inbound control stream (a
  // no-return fatal path). `poll_transmit` must now yield None — the stale DATA is
  // suppressed — and `poll_event` yields the terminal ConnError; the queued DATA must
  // not drain from the tx ring on a terminal connection.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // Queue a DATA transmit while Open, but do NOT poll it yet.
  c.send_data(b"stale").expect("send_data works while Open");
  // Fail via a no-return fatal path: FIN the inbound control stream (id 3).
  let _ = c.handle_stream_fin(StreamId::new(3));
  assert!(
    c.phase.is_failed(),
    "the critical-stream FIN makes it Failed"
  );
  // poll_transmit is inert on a Failed connection: the queued DATA is NOT written.
  assert!(
    c.poll_transmit().is_none(),
    "a Failed connection emits no transmit (the stale DATA is suppressed)"
  );
  // The terminal ConnError is the connection's last observable signal.
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "the terminal ConnError surfaces on a Failed connection"
  );
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

// ── RESET_STREAM handling mirrors the FIN matrix ──────────────────────────────
//
// `handle_stream_reset` resolves through the same matrix as `handle_stream_fin`:
// a RESET_STREAM on a peer-opened critical stream is H3_CLOSED_CRITICAL_STREAM (RFC
// 9114 §6.2.1), and a RESET_STREAM on an Ignored / Pending inbound uni stream releases
// its slot (otherwise a peer could reset UNI_CAP GREASE streams to wedge the table and
// starve a real control stream). These tests are the reset analogs of the FIN tests
// above.

#[test]
fn reset_on_inbound_control_stream_is_closed_critical() {
  // The reset analog of `control_stream_fin_is_closed_critical`: a RESET_STREAM on the
  // peer's inbound control stream (type 0x00) is H3_CLOSED_CRITICAL_STREAM, terminal.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let _ = c.handle_stream(StreamId::new(11), &[0x00], &mut sc); // register control stream
  c.handle_stream_reset(StreamId::new(11), 0x010c);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "resetting the inbound control stream is H3_CLOSED_CRITICAL_STREAM"
  );
  assert!(c.is_terminal(), "a critical-stream reset is terminal");
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn reset_on_inbound_qpack_encoder_stream_is_closed_critical() {
  // The reset analog for the peer's QPACK ENCODER stream (type 0x02): resetting a
  // classified critical inbound uni stream is H3_CLOSED_CRITICAL_STREAM, terminal.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let _ = c.handle_stream(StreamId::new(11), &[0x02], &mut sc); // classify QpackEncIn
  c.handle_stream_reset(StreamId::new(11), 0x010c);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "resetting the inbound QPACK encoder stream is H3_CLOSED_CRITICAL_STREAM"
  );
  assert!(c.is_terminal());
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn reset_on_inbound_qpack_decoder_stream_is_closed_critical() {
  // The reset analog for the peer's QPACK DECODER stream (type 0x03).
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  let _ = c.handle_stream(StreamId::new(15), &[0x03], &mut sc); // classify QpackDecIn
  c.handle_stream_reset(StreamId::new(15), 0x010c);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "resetting the inbound QPACK decoder stream is H3_CLOSED_CRITICAL_STREAM"
  );
  assert!(c.is_terminal());
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn reset_on_outbound_critical_stream_is_closed_critical() {
  // The reset analog of the outbound-critical FIN branch (resolved via `role_of`): a
  // RESET_STREAM on a critical stream WE opened (the outbound control stream) is
  // H3_CLOSED_CRITICAL_STREAM, terminal.
  let mut c = Connection::<Client>::new(Limits::new());
  let ctrl_id = StreamId::new(2);
  c.provide_stream(StreamRole::ControlOut, ctrl_id);
  assert!(!c.is_terminal(), "healthy before the reset");
  c.handle_stream_reset(ctrl_id, 0x010c);
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "resetting an outbound critical stream is H3_CLOSED_CRITICAL_STREAM"
  );
  assert!(c.is_terminal(), "an outbound-critical reset is terminal");
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn reset_on_classified_ignored_uni_stream_frees_its_slot() {
  // The reset analog of `fin_on_classified_ignored_uni_stream_frees_its_slot`: a
  // RESET_STREAM on a classified Ignored (GREASE) uni stream must free its tracking
  // slot. Otherwise a peer could open + RESET UNI_CAP GREASE streams to wedge the
  // bounded table and have the real inbound control stream rejected with
  // H3_EXCESSIVE_LOAD — a connection kill-switch. Proof: fill the table with
  // classified-Ignored GREASE streams, reset all of them, then the peer's real
  // control stream must classify and have its SETTINGS processed (no ExcessiveLoad).
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  let mut sc = std::vec![0u8; 128];
  // Fill the whole table with classified-Ignored GREASE streams (1-byte type 0x21).
  for i in 0..(super::UNI_CAP as u64) {
    let id = StreamId::new(3003 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x21, 0xaa, 0xbb], &mut sc)
      .expect("grease uni stream under cap must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Reset every GREASE stream: each closed extension stream must free its slot, and
  // resetting an Ignored stream is NOT a closed-critical-stream error.
  for i in 0..(super::UNI_CAP as u64) {
    c.handle_stream_reset(StreamId::new(3003 + 4 * i), 0x010c);
  }
  assert_eq!(
    c.poll_event(),
    None,
    "resetting Ignored streams produces no events"
  );
  assert!(
    !c.is_terminal(),
    "resetting Ignored streams (no overflow tripped) keeps the connection healthy"
  );
  // With the slots freed, the peer's REAL control stream (type 0x00 + SETTINGS
  // enabling Extended CONNECT) must now classify and have its SETTINGS processed.
  let ctrl = peer_control_settings(&[0x08, 0x01]);
  {
    let mut frames = c
      .handle_stream(StreamId::new(3), &ctrl, &mut sc)
      .expect("control stream must classify after RESET GREASE streams freed slots");
    assert!(frames.next().expect("no frames").is_none());
  }
  let peer = c.peer_settings().expect("peer settings decoded");
  assert!(peer.enable_connect_protocol());
  c.open_with(&CONNECT_REQUEST[..])
    .expect("open_with after opt-in");
  let t = c
    .poll_transmit()
    .expect("request enqueued after control SETTINGS");
  assert!(matches!(t.kind(), StreamKind::OpenRequest));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn reset_on_partial_type_varint_stream_frees_its_slot() {
  // The reset analog of `fin_on_partial_type_varint_stream_frees_its_slot`: a
  // RESET_STREAM on a stream that only ever sent a partial type varint frees its slot
  // (the stream closed before declaring its type), so a later new stream can still be
  // tracked. Fill the table with partials, reset one, then a fresh stream is accepted.
  let mut c = Connection::<Client>::new(Limits::new());
  let mut sc = [0u8; 64];
  // Reserve all UNI_CAP slots as Pending (each sends one byte of a 2-byte varint).
  for i in 0..(super::UNI_CAP as u64) {
    let id = StreamId::new(703 + 4 * i);
    let mut frames = c
      .handle_stream(id, &[0x40], &mut sc)
      .expect("partial type varint under cap must not error");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Reset the first partial stream: closing before declaring a type frees its slot and
  // must NOT be treated as a closed critical stream (no ConnError event).
  c.handle_stream_reset(StreamId::new(703), 0x010c);
  assert_eq!(c.poll_event(), None, "pending-stream reset is not critical");
  assert!(!c.is_terminal(), "a pending-stream reset keeps it healthy");
  // With a slot freed, a fresh inbound uni stream is accepted again.
  let mut frames = c
    .handle_stream(StreamId::new(9003), &[0x21, 0xaa], &mut sc)
    .expect("a freed slot lets a new stream be tracked");
  assert!(frames.next().expect("no frames").is_none());
}

#[test]
fn reset_on_unknown_id_is_a_noop() {
  // The "unknown / untracked id" branch: a RESET_STREAM on an id that is neither the
  // request stream, an outbound role, nor a tracked inbound uni stream is ignored (no
  // panic, no event, not terminal). Mirrors the FIN unknown-id no-op.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  // A server-initiated unidirectional id the peer never opened.
  c.handle_stream_reset(StreamId::new(447), 0x010c);
  assert_eq!(
    c.poll_event(),
    None,
    "an unknown-id reset enqueues no event"
  );
  assert!(!c.is_terminal(), "an unknown-id reset is not terminal");
}

#[test]
fn reset_on_unregistered_request_id_is_a_noop() {
  // The bidirectional twin of `reset_on_unknown_id_is_a_noop`: a RESET_STREAM on a
  // client-initiated bidirectional id that no request stream was registered on is
  // ignored the same way (no panic, no event, no transmit, not terminal).
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().unwrap();
  drain_transmits(&mut c);
  c.handle_stream_reset(StreamId::new(444), 0x010c);
  assert_eq!(
    c.poll_event(),
    None,
    "an unregistered request-id reset enqueues no event"
  );
  assert!(
    c.poll_transmit().is_none(),
    "an unregistered request-id reset enqueues no transmit"
  );
  assert!(
    !c.is_terminal(),
    "an unregistered request-id reset is not terminal"
  );
}

#[test]
fn reset_on_critical_stream_while_closing_supersedes_the_close() {
  // A critical-stream reset must fail with ClosedCriticalStream EVEN when the
  // connection is already gracefully `Closing` (a local `close()`): the closed-
  // critical error supersedes the graceful close (it fires from `Closing`, not only
  // from a healthy phase). Mirror of the FIN behavior — `resolve_non_request_close`
  // routes through `fail`, which promotes `Closing → Failed`.
  let req_id = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(req_id);
  // The inbound control stream (id 3) was registered by the SETTINGS feed inside
  // `client_after_peer_settings`. Begin a graceful local close first.
  c.close();
  assert!(c.phase.is_closing(), "close() enters Closing");
  // A reset of the inbound control stream now: ClosedCriticalStream supersedes Closing.
  c.handle_stream_reset(StreamId::new(3), 0x010c);
  assert!(
    c.phase.is_failed(),
    "a critical-stream reset supersedes the graceful Closing"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream)),
    "the terminal ConnError supersedes the graceful close"
  );
  assert_eq!(c.poll_event(), None, "exactly one terminal event");
}

#[test]
fn two_request_streams_coexist_in_store() {
  // Server side: register two inbound request streams; both get independent
  // store slots and independent recv FSMs.
  let mut s = Connection::<Server>::new(Limits::new());
  s.start().expect("start");
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  s.provide_stream(StreamRole::Request, StreamId::new(4));
  // Both ids are tracked; feeding a partial HEADERS to one does not disturb the
  // other (no panic, independent FSMs).
  let mut scratch = std::vec![0u8; 1024];
  let _ = s.handle_stream(StreamId::new(0), &[0x01, 0x03], &mut scratch);
  let _ = s.handle_stream(StreamId::new(4), &[0x01, 0x03], &mut scratch);
  // No connection-fatal error from independent partial reads.
  assert!(s.poll_event().is_none());
}

// ── GOAWAY, the receiving side (RFC 9114 §5.2 / §7.2.6) ────────────────────────
//
// A peer's GOAWAY is parsed on its control stream, checked, kept as `peer_goaway`
// and raised as `Event::GoAway`; from then on the client opens no new request. The
// frame is never skipped unread: its identifier is kept, an event is raised, and a bad
// payload or identifier is an error.

/// A plain GET, for opening general request streams.
const GET_REQUEST: [(&str, &str); 4] = [
  (":method", "GET"),
  (":scheme", "https"),
  (":path", "/"),
  (":authority", "example.com"),
];

/// A GOAWAY frame carrying `id` — `[type 0x07][length][id varint]` — as a peer
/// writes it on its control stream.
fn goaway_frame(id: u64) -> Vec<u8> {
  let mut payload = [0u8; 8];
  let n = crate::varint::encode(id, &mut payload).expect("a GOAWAY id fits a varint");
  let mut v = std::vec![
    0x07u8,
    u8::try_from(n).expect("a varint is at most 8 bytes")
  ];
  v.extend_from_slice(&payload[..n]);
  v
}

/// Feeds `bytes` on the peer control stream — the server's id 3 on a client, the
/// client's id 2 on a server, where every helper here delivers the peer's SETTINGS —
/// returning the `handle_stream` result.
fn feed_control<Ro: Role, Mo: Mode>(
  c: &mut Connection<Ro, Mo>,
  bytes: &[u8],
) -> Result<(), H3Error> {
  let id = if Ro::IS_CLIENT { 3 } else { 2 };
  let mut sc = [0u8; 64];
  c.handle_stream(StreamId::new(id), bytes, &mut sc)
    .map(|_| ())
    .map_err(|e| match e {
      Error::Protocol(h3) => h3,
      other => panic!("unexpected non-protocol handle_stream error: {other:?}"),
    })
}

/// A fresh GENERAL client whose peer control stream (id 3) has delivered its
/// SETTINGS, with the setup transmits drained: ready to `open_request`.
fn general_client_after_peer_settings() -> Connection<Client, General> {
  let mut c = Connection::<Client, General>::new(Limits::new());
  c.start().expect("client start");
  drain_transmits(&mut c);
  assert_eq!(feed_control(&mut c, &peer_control_settings(&[])), Ok(()));
  assert!(c.peer_settings().is_some(), "peer SETTINGS decoded");
  c
}

#[test]
fn client_receives_goaway_as_event_and_state() {
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  assert_eq!(c.peer_goaway(), None, "no GOAWAY yet");
  assert_eq!(feed_control(&mut c, &goaway_frame(8)), Ok(()));
  assert_eq!(c.peer_goaway(), Some(8));
  assert_eq!(c.poll_event(), Some(Event::GoAway(8)));
  assert_eq!(c.poll_event(), None, "one GOAWAY, one event");
  assert!(
    !c.is_terminal(),
    "GOAWAY by itself does not close a connection"
  );
  assert!(c.phase.is_handshaking(), "and it moves no phase");
}

#[test]
fn server_receives_client_goaway_push_id_and_still_answers() {
  // A client's GOAWAY carries a push ID, which has no stream-ID form: 3 would be an
  // H3_ID_ERROR from a server, but from a client it is only a push ID.
  let mut s = server_handshaking_with_peer_settings();
  assert_eq!(feed_control(&mut s, &goaway_frame(3)), Ok(()));
  assert_eq!(s.peer_goaway(), Some(3));
  assert_eq!(s.poll_event(), Some(Event::GoAway(3)));
  // The server has no pushes to stop and keeps serving: the request already on
  // stream 0 is still observed and accepted.
  deliver_connect_request(&mut s, StreamId::new(0));
  s.accept_with(&RESPONSE[..])
    .expect("a request already in flight is still answered");
  assert!(s.is_established());
  assert_eq!(s.poll_event(), Some(Event::Established));
}

#[test]
fn client_rejects_goaway_that_is_not_a_request_stream_id() {
  // A server's GOAWAY must carry a client-initiated bidirectional stream ID, low bits
  // 0b00 (RFC 9114 §7.2.6). 1, 2 and 3 are the other three stream types; 63 is one
  // of them too.
  for id in [1u64, 2, 3, 63] {
    let mut c = client_after_peer_settings(&[0x08, 0x01]);
    assert_eq!(
      feed_control(&mut c, &goaway_frame(id)),
      Err(H3Error::IdError),
      "GOAWAY({id})"
    );
    assert!(c.is_failed(), "GOAWAY({id}) is connection-fatal");
    assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::IdError)));
    assert_eq!(
      c.poll_event(),
      None,
      "GOAWAY({id}) raises only the terminal error"
    );
    assert_eq!(c.peer_goaway(), None, "a rejected identifier is not kept");
  }
}

#[test]
fn repeated_goaway_with_lower_id_narrows_the_limit() {
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  assert_eq!(feed_control(&mut c, &goaway_frame(8)), Ok(()));
  assert_eq!(c.poll_event(), Some(Event::GoAway(8)));
  // The same identifier again is allowed and changes nothing, so it raises nothing.
  assert_eq!(feed_control(&mut c, &goaway_frame(8)), Ok(()));
  assert_eq!(c.poll_event(), None, "a repeat raises no event");
  // A lower one narrows the limit and is raised.
  assert_eq!(feed_control(&mut c, &goaway_frame(4)), Ok(()));
  assert_eq!(c.peer_goaway(), Some(4));
  assert_eq!(c.poll_event(), Some(Event::GoAway(4)));
  // Down to zero: no request on this connection will be processed.
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert_eq!(c.peer_goaway(), Some(0));
  assert_eq!(c.poll_event(), Some(Event::GoAway(0)));
  assert!(!c.is_terminal());
}

#[test]
fn server_accepts_the_same_or_lower_client_goaway_push_ids() {
  // The ordering rule holds for push IDs too: a server takes the same or a lower one.
  let mut s = server_handshaking_with_peer_settings();
  for id in [9u64, 9, 5, 0] {
    assert_eq!(
      feed_control(&mut s, &goaway_frame(id)),
      Ok(()),
      "push ID {id}"
    );
  }
  assert_eq!(s.peer_goaway(), Some(0));
  assert_eq!(
    s.poll_event(),
    Some(Event::GoAway(0)),
    "one event, carrying the lowest"
  );
  assert_eq!(s.poll_event(), None);
}

#[test]
fn goaways_before_a_poll_hold_one_event_slot() {
  // Sixteen lowering GOAWAYs, all before the driver polls — ten in one read, six in
  // reads of their own — leave ONE queued event carrying the lowest identifier, so a
  // peer cannot fill the bounded queue with them.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  let mut burst = Vec::new();
  for id in [64u64, 60, 56, 52, 48, 44, 40, 36, 32, 28] {
    burst.extend_from_slice(&goaway_frame(id));
  }
  assert_eq!(feed_control(&mut c, &burst), Ok(()));
  for id in [24u64, 20, 16, 12, 8, 4] {
    assert_eq!(feed_control(&mut c, &goaway_frame(id)), Ok(()));
  }
  assert_eq!(c.peer_goaway(), Some(4));
  assert_eq!(c.poll_event(), Some(Event::GoAway(4)));
  assert_eq!(c.poll_event(), None, "sixteen GOAWAYs, one event");
}

#[test]
fn goaway_flood_does_not_crowd_out_lifecycle_events() {
  // More GOAWAYs than the event queue has slots, then the peer resets the tunnel: the
  // GOAWAY notice takes no queue slot, so the `Reset` is queued and comes out first,
  // and the one coalesced `GoAway` follows it.
  let tunnel = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(tunnel);
  for id in (4..=44u64).rev().step_by(4) {
    assert_eq!(feed_control(&mut c, &goaway_frame(id)), Ok(()));
  }
  c.handle_stream_reset(tunnel, 0x010c);
  assert_eq!(
    c.poll_event(),
    Some(Event::Reset(0x010c)),
    "the lifecycle event is not lost to the GOAWAYs"
  );
  assert_eq!(c.poll_event(), Some(Event::GoAway(4)));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn increasing_goaway_is_id_error() {
  // RFC 9114 §5.2: a larger identifier than previously received is H3_ID_ERROR.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  assert_eq!(feed_control(&mut c, &goaway_frame(4)), Ok(()));
  assert_eq!(c.poll_event(), Some(Event::GoAway(4)));
  assert_eq!(
    feed_control(&mut c, &goaway_frame(8)),
    Err(H3Error::IdError)
  );
  assert!(c.is_failed());
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::IdError)));
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.peer_goaway(),
    Some(4),
    "the rejected identifier is not kept"
  );
  // A server holds a client's push IDs to the same rule.
  let mut s = server_handshaking_with_peer_settings();
  assert_eq!(feed_control(&mut s, &goaway_frame(0)), Ok(()));
  assert_eq!(
    feed_control(&mut s, &goaway_frame(1)),
    Err(H3Error::IdError)
  );
  assert!(s.is_failed());
}

#[test]
fn increasing_goaway_within_one_read_is_id_error() {
  // Both frames in one read: the second is still compared with the first, and the
  // failure leaves only the terminal error — not the `GoAway` the first set up.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  let mut bytes = goaway_frame(4);
  bytes.extend_from_slice(&goaway_frame(8));
  assert_eq!(feed_control(&mut c, &bytes), Err(H3Error::IdError));
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::IdError)));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn malformed_goaway_payload_is_frame_error() {
  // RFC 9114 §7.1: a payload must hold exactly its frame's fields — for GOAWAY one
  // varint — or it is H3_FRAME_ERROR, on either role.
  let cases: [(&str, &[u8]); 5] = [
    ("an empty payload", &[0x07, 0x00]),
    ("a byte after the varint", &[0x07, 0x02, 0x04, 0x00]),
    ("a 2-byte varint cut to 1 byte", &[0x07, 0x01, 0x40]),
    ("a 4-byte varint cut to 2 bytes", &[0x07, 0x02, 0xaa, 0xbb]),
    (
      "a payload longer than any varint",
      &[0x07, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ),
  ];
  for (what, bytes) in cases {
    assert_eq!(
      feed_after_settings(bytes),
      Err(H3Error::FrameError),
      "server: {what}"
    );
    assert_eq!(
      client_feed_after_settings(bytes),
      Err(H3Error::FrameError),
      "client: {what}"
    );
  }
}

#[test]
fn goaway_split_across_reads_reassembles() {
  // The widest identifier a server can send, 2^62-4, is an 8-byte varint. Fed one
  // byte per read, every partial read is fine and the frame applies once, whole.
  let id = crate::varint::MAX - 3;
  let frame = goaway_frame(id);
  assert_eq!(frame.len(), 10, "type, length, then an 8-byte varint");
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  for byte in &frame {
    assert_eq!(feed_control(&mut c, core::slice::from_ref(byte)), Ok(()));
  }
  assert_eq!(c.peer_goaway(), Some(id));
  assert_eq!(c.poll_event(), Some(Event::GoAway(id)));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn client_opens_no_request_after_goaway_even_below_its_id() {
  // RFC 9114 §5.2: no new request after the peer's GOAWAY, at any stream ID — not
  // only at or above the GOAWAY's identifier.
  let mut c = general_client_after_peer_settings();
  assert_eq!(feed_control(&mut c, &goaway_frame(8)), Ok(()));
  for id in [0u64, 4, 8, 12] {
    assert_eq!(
      c.open_request(StreamId::new(id), &GET_REQUEST[..]),
      Err(Error::GoingAway),
      "stream {id}"
    );
    assert!(
      c.stream_is_gone(StreamId::new(id)),
      "stream {id} was not registered"
    );
  }
  assert!(
    c.poll_transmit().is_none(),
    "no request HEADERS were enqueued"
  );
  assert!(!c.is_terminal(), "refusing a request is not a teardown");
}

#[test]
fn open_with_after_goaway_is_going_away() {
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));
  assert!(!c.request_sent, "the CONNECT request stays unsent");
  assert!(c.poll_transmit().is_none(), "no OpenRequest was enqueued");
}

#[test]
fn goaway_withdraws_a_connect_request_not_yet_handed_to_the_driver() {
  // `open_with` queued the CONNECT request, and the GOAWAY arrives before the driver
  // polled it. Yielding the `OpenRequest` now would tell the driver to open a request
  // stream after receipt, which RFC 9114 §5.2 forbids, so it is withdrawn and
  // `open_with` refuses from then on.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  let mut kinds = Vec::new();
  while let Some(t) = c.poll_transmit() {
    kinds.push(t.kind());
  }
  assert!(
    !kinds.contains(&StreamKind::OpenRequest),
    "the unsent CONNECT request is withdrawn, got {kinds:?}"
  );
  assert!(!c.request_sent, "it counts as never sent");
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));
}

#[test]
fn goaway_leaves_a_handed_over_connect_request_to_finish() {
  // A CONNECT request the driver already holds — here partly written — was initiated
  // before the GOAWAY arrived: it is not withdrawn, its remainder is re-yielded, and
  // the repeat `open_with` stays the idempotent no-op.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  let total = {
    let t = c.poll_transmit().expect("the CONNECT request");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    t.len()
  };
  c.consume_transmit(1);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  {
    let t = c.poll_transmit().expect("the rest of the CONNECT request");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    assert_eq!(t.len(), total - 1, "resumed after the written byte");
  }
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Ok(()));
  assert!(c.poll_transmit().is_none(), "sent once, not resent");
}

#[test]
fn client_requests_racing_a_goaway() {
  // Requests opened before the GOAWAY arrived are in transit (RFC 9114 §5.2). The
  // one below its identifier keeps working; the one at it is not withdrawn by the
  // core — the server rejects it, which arrives as an ordinary stream reset — and
  // nothing new is opened.
  let mut c = general_client_after_peer_settings();
  let below = StreamId::new(4);
  let at = StreamId::new(8);
  c.open_request(below, &GET_REQUEST[..]).expect("open below");
  c.open_request(at, &GET_REQUEST[..]).expect("open at");
  assert_eq!(feed_control(&mut c, &goaway_frame(8)), Ok(()));
  assert_eq!(c.poll_event(), Some(Event::GoAway(8)));
  let mut headers = Vec::new();
  while let Some(t) = c.poll_transmit() {
    if let StreamKind::Existing(id) = t.kind() {
      headers.push(id);
    }
  }
  assert_eq!(
    headers,
    std::vec![below, at],
    "the GOAWAY purges no request already committed"
  );
  c.send_data_on(below, bytes::Bytes::from_static(b"body"))
    .expect("below the limit, the request continues");
  c.handle_stream_reset(at, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(at), "the rejected request is freed");
  assert!(!c.stream_is_gone(below), "the one below is untouched");
  assert!(!c.is_terminal());
  assert_eq!(
    c.open_request(StreamId::new(12), &GET_REQUEST[..]),
    Err(Error::GoingAway)
  );
}

#[test]
fn goaway_on_an_open_tunnel_keeps_it_open_and_close_unchanged() {
  // An accepted request completes: a GOAWAY above the tunnel's stream leaves the
  // tunnel open and DATA flowing, and `close()` behaves exactly as before — one FIN,
  // `Closing`, the send paths `Closed`.
  let tunnel = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(tunnel);
  assert_eq!(feed_control(&mut c, &goaway_frame(4)), Ok(()));
  assert_eq!(c.poll_event(), Some(Event::GoAway(4)));
  assert!(
    c.is_established(),
    "GOAWAY by itself does not close a connection"
  );
  c.send_data(b"still flowing")
    .expect("the accepted tunnel keeps sending");
  let mut data = 0usize;
  while let Some(t) = c.poll_transmit() {
    if t.kind() == StreamKind::Existing(tunnel) && !t.fin() {
      data += 1;
    }
  }
  assert_eq!(data, 1, "the DATA went out on the tunnel");
  c.close();
  assert!(c.is_terminal(), "close() enters Closing as before");
  let mut fins = 0usize;
  while let Some(t) = c.poll_transmit() {
    if t.kind() == StreamKind::Existing(tunnel) && t.fin() {
      fins += 1;
    }
  }
  assert_eq!(fins, 1, "close() sends exactly one FIN");
  c.close();
  assert!(c.poll_transmit().is_none(), "a second close() is a no-op");
  assert_eq!(c.send_data(b"late"), Err(Error::Closed));
  // A lower GOAWAY arriving while Closing is still parsed.
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert_eq!(c.peer_goaway(), Some(0));
}

// ── GOAWAY, the sending side (RFC 9114 §5.2 / §7.2.6) ──────────────────────────
//
// `goaway()` sends our own GOAWAY on our control stream: a server's carries the
// stream ID just above every request it accepted and rejects later arrivals at or
// above it; a client's carries push ID 0 and stops its own new requests.

/// Starts `c` and drains its setup transmits the way a driver does — opening each
/// uni stream it asks for and reporting the id it got — numbering them from
/// `first_id` in steps of 4, QUIC's spacing between one endpoint's uni streams.
/// Returns the id our control stream got.
fn start_and_open_setup<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>, first_id: u64) -> StreamId {
  c.start().expect("start");
  let mut opened = Vec::new();
  while let Some(t) = c.poll_transmit() {
    if let StreamKind::OpenUni(role) = t.kind() {
      opened.push(role);
    }
  }
  let mut control = None;
  for (role, n) in opened.into_iter().zip(0u64..) {
    let id = StreamId::new(first_id + 4 * n);
    c.provide_stream(role, id);
    if role == StreamRole::ControlOut {
      control = Some(id);
    }
  }
  control.expect("start opens a control stream")
}

#[test]
fn client_goaway_carries_push_id_zero_on_its_control_stream() {
  let mut c = Connection::<Client>::new(Limits::new());
  let control = start_and_open_setup(&mut c, 2);
  assert_eq!(c.goaway(), Ok(Some(0)));
  {
    let t = c.poll_transmit().expect("the GOAWAY is enqueued at once");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00], "GOAWAY carrying push ID 0");
    assert!(!t.fin(), "the control stream is never closed");
  }
  assert!(c.poll_transmit().is_none());
  // The identifier is fixed by the first call: a repeat returns it, sends nothing.
  assert_eq!(c.goaway(), Ok(Some(0)));
  assert!(c.poll_transmit().is_none(), "one GOAWAY, sent once");
  assert!(
    !c.is_terminal(),
    "GOAWAY by itself does not close a connection"
  );
}

#[test]
fn server_goaway_is_the_stream_id_above_every_accepted_request() {
  // Nothing accepted yet: GOAWAY(0) — no request will be processed.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  assert_eq!(s.goaway(), Ok(Some(0)));
  // Requests 0, 8 and 4 accepted, in that order (QUIC streams arrive in any order):
  // GOAWAY(12), the next request stream after 8.
  let mut s = Connection::<Server, General>::new(Limits::new());
  let control = start_and_open_setup(&mut s, 7);
  for id in [0u64, 8, 4] {
    s.provide_stream(StreamRole::Request, StreamId::new(id));
  }
  assert_eq!(s.goaway(), Ok(Some(12)));
  let t = s.poll_transmit().expect("the GOAWAY is enqueued at once");
  assert_eq!(t.kind(), StreamKind::Existing(control));
  assert_eq!(
    t.bytes(),
    &[0x07, 0x01, 0x0c],
    "GOAWAY carrying stream ID 12"
  );
  assert!(!t.fin(), "the control stream is never closed");
}

#[test]
fn server_rejects_requests_at_or_above_its_goaway_and_serves_those_below() {
  // Requests racing the shutdown. 0 and 8 were accepted, so GOAWAY(12). Then the
  // client's in-flight requests arrive: 4 is below, a request the GOAWAY said might
  // be processed, so it is accepted; 12 and 16 are at or above it, so each is reset
  // with H3_REQUEST_REJECTED (RFC 9114 §4.1.1) and never registered.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  assert_eq!(feed_control(&mut s, &peer_control_settings(&[])), Ok(()));
  for id in [0u64, 8] {
    s.provide_stream(StreamRole::Request, StreamId::new(id));
  }
  assert_eq!(s.goaway(), Ok(Some(12)));
  assert_eq!(drain_transmits(&mut s), 1, "the GOAWAY");
  for id in [4u64, 12, 16] {
    s.provide_stream(StreamRole::Request, StreamId::new(id));
  }
  let mut resets = Vec::new();
  while let Some(t) = s.poll_transmit() {
    if let StreamKind::ResetStream { id, code } = t.kind() {
      resets.push((id.get(), code));
    }
  }
  let rejected = H3Error::RequestRejected.code();
  assert_eq!(resets, std::vec![(12, rejected), (16, rejected)]);
  assert!(s.stream_is_gone(StreamId::new(12)) && s.stream_is_gone(StreamId::new(16)));
  assert!(
    !s.stream_is_gone(StreamId::new(4)),
    "a request below the GOAWAY is accepted"
  );
  // The rejected request's HEADERS, already in flight, are absorbed: not misread as
  // a new uni stream, and not an error.
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(StreamId::new(12), &get, &mut sc)
      .expect("late bytes on a rejected stream are absorbed");
    assert!(frames.next().expect("no frames").is_none());
  }
  // The request below the GOAWAY, and those accepted before it, are all served.
  for id in [0u64, 4, 8] {
    let id = StreamId::new(id);
    {
      let mut frames = s.handle_stream(id, &get, &mut sc).expect("request HEADERS");
      let mut saw = false;
      while let Some(f) = frames.next().expect("request frame") {
        if let Frame::Request(mut hs) = f {
          saw = true;
          while hs.next().expect("request header").is_some() {}
        }
      }
      assert!(saw, "stream {} yields its request", id.get());
    }
    s.send_response(id, &RESPONSE[..], true)
      .expect("an accepted request is answered");
  }
  assert!(!s.is_terminal(), "the shutdown is graceful");
}

#[test]
fn a_burst_of_requests_after_goaway_does_not_fail_the_connection() {
  // More in-flight requests at or above the GOAWAY than the reset channel holds, all
  // before the driver polls. The explicit resets are best effort (RFC 9114 §5.2 asks
  // for them with a SHOULD), so the overflow skips its reset instead of failing the
  // graceful shutdown with H3_EXCESSIVE_LOAD; every stream is still rejected.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  assert_eq!(s.goaway(), Ok(Some(0)));
  drain_transmits(&mut s);
  for n in 0..8u64 {
    s.provide_stream(StreamRole::Request, StreamId::new(4 * n));
  }
  assert!(!s.is_failed(), "a burst at shutdown is not excessive load");
  for n in 0..8u64 {
    assert!(
      s.stream_is_gone(StreamId::new(4 * n)),
      "stream {} is rejected",
      4 * n
    );
  }
  let mut resets = 0usize;
  while let Some(t) = s.poll_transmit() {
    if t.kind().is_reset_stream() {
      resets += 1;
    }
  }
  assert_eq!(
    resets,
    Limits::new().max_aborts(),
    "as many explicit resets as the channel holds"
  );
}

#[test]
fn server_goaway_keeps_the_accepted_tunnel_and_its_close() {
  // A CONNECT tunnel server. The tunnel (stream 0) was accepted before the GOAWAY, so
  // GOAWAY(4) leaves it to establish, carry DATA and close exactly as before — one
  // FIN, `Closing`, the send paths `Closed` — while a second request stream at 4 is
  // rejected.
  let mut s = Connection::<Server>::new(Limits::new());
  let control = start_and_open_setup(&mut s, 7);
  assert_eq!(
    feed_control(&mut s, &peer_control_settings(&[0x08, 0x01])),
    Ok(())
  );
  let tunnel = StreamId::new(0);
  s.provide_stream(StreamRole::Request, tunnel);
  assert_eq!(s.goaway(), Ok(Some(4)));
  s.provide_stream(StreamRole::Request, StreamId::new(4));
  deliver_connect_request(&mut s, tunnel);
  s.accept_with(&RESPONSE[..])
    .expect("the tunnel accepted before the GOAWAY establishes");
  assert!(s.is_established());
  s.send_data(b"tunnel").expect("DATA flows on the tunnel");
  s.close();
  let mut resets = Vec::new();
  let mut goaways = 0usize;
  let mut tunnel_fins = 0usize;
  while let Some(t) = s.poll_transmit() {
    match t.kind() {
      StreamKind::ResetStream { id, code } => resets.push((id, code)),
      StreamKind::Existing(id) if id == control => {
        assert_eq!(
          t.bytes(),
          &[0x07, 0x01, 0x04],
          "GOAWAY carrying stream ID 4"
        );
        goaways += 1;
      }
      StreamKind::Existing(id) if id == tunnel && t.fin() => tunnel_fins += 1,
      _ => {}
    }
  }
  assert_eq!(
    resets,
    std::vec![(StreamId::new(4), H3Error::RequestRejected.code())]
  );
  assert_eq!(goaways, 1);
  assert_eq!(tunnel_fins, 1, "close() sends exactly one FIN, as before");
  assert!(s.is_terminal(), "close() enters Closing, as before");
  assert_eq!(s.send_data(b"late"), Err(Error::Closed));
  assert_eq!(s.poll_event(), Some(Event::Established));
  assert_eq!(s.poll_event(), None, "a rejection raises no event");
}

#[test]
fn client_opens_no_request_after_its_own_goaway() {
  let mut c = general_client_after_peer_settings();
  c.open_request(StreamId::new(0), &GET_REQUEST[..])
    .expect("open before the GOAWAY");
  assert_eq!(c.goaway(), Ok(Some(0)));
  assert_eq!(
    c.open_request(StreamId::new(4), &GET_REQUEST[..]),
    Err(Error::GoingAway)
  );
  assert!(c.stream_is_gone(StreamId::new(4)), "nothing was registered");
  c.send_data_on(StreamId::new(0), bytes::Bytes::from_static(b"body"))
    .expect("the request opened before the GOAWAY continues");
}

#[test]
fn client_goaway_rejects_none_of_its_own_requests() {
  // A client's GOAWAY carries a push ID, so the server's rule — reject new request
  // streams at or above the identifier — must not apply to it: the CONNECT request it
  // sent before is still registered when the driver reports the stream.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(c.goaway(), Ok(Some(0)));
  let tunnel = StreamId::new(0);
  c.provide_stream(StreamRole::Request, tunnel);
  assert_eq!(c.tunnel_id, Some(tunnel), "registered as the tunnel");
  assert!(!c.stream_is_gone(tunnel));
  let mut resets = 0usize;
  while let Some(t) = c.poll_transmit() {
    if t.kind().is_reset_stream() {
      resets += 1;
    }
  }
  assert_eq!(resets, 0, "nothing was rejected");
}

#[test]
fn goaway_waits_for_the_control_stream_then_goes_out_once() {
  // Called before the driver provided our control stream's id, the GOAWAY has no
  // stream to go on yet: the shutdown takes effect at once, and the frame follows as
  // soon as the id is known — after the SETTINGS that open that stream.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("start");
  assert_eq!(c.goaway(), Ok(Some(0)));
  let mut setup = Vec::new();
  while let Some(t) = c.poll_transmit() {
    setup.push(t.kind());
  }
  assert_eq!(setup.len(), 3, "only the setup transmits, no GOAWAY yet");
  assert!(setup.iter().all(|k| k.is_open_uni()));
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  {
    let t = c
      .poll_transmit()
      .expect("the GOAWAY follows once the control stream is known");
    assert_eq!(t.kind(), StreamKind::Existing(StreamId::new(2)));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  assert!(c.poll_transmit().is_none(), "sent once");
}

#[test]
fn goaway_under_a_full_ring_is_not_lost() {
  // Requests fill the ring to its last place. The GOAWAY needs none: it goes out once,
  // and every request that was opened before it goes out too.
  let mut c = general_client_after_peer_settings();
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  let mut opened = 0u64;
  while c.tx.has_capacity(1) {
    c.open_request(StreamId::new(4 * opened), &GET_REQUEST[..])
      .expect("a place is free");
    opened += 1;
  }
  assert_eq!(
    c.goaway(),
    Ok(Some(0)),
    "the shutdown begins even with no room in the ring"
  );
  let mut goaways = 0;
  let mut requests = 0;
  while let Some(t) = c.poll_transmit() {
    match t.kind() {
      StreamKind::Existing(id) if id == StreamId::new(2) => {
        assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
        goaways += 1;
      }
      StreamKind::Existing(id) => {
        assert!(id.get() < 4 * opened);
        requests += 1;
      }
      other => panic!("neither a GOAWAY nor a request: {other:?}"),
    }
  }
  assert_eq!((goaways, requests), (1, opened));
}

#[test]
fn goaway_before_start_or_after_failure_is_closed() {
  let mut c = Connection::<Client>::new(Limits::new());
  assert_eq!(
    c.goaway(),
    Err(Error::Closed),
    "no SETTINGS have gone out for it to follow"
  );
  // A GOAWAY still waiting for its control stream when the connection fails is never
  // sent: a failed connection emits nothing.
  c.start().expect("start");
  assert_eq!(c.goaway(), Ok(Some(0)));
  drain_transmits(&mut c);
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  c.provide_stream(StreamRole::ControlOut, StreamId::new(6));
  assert!(c.is_failed(), "a second control stream is fatal");
  assert!(c.poll_transmit().is_none(), "no GOAWAY after the failure");
  assert_eq!(c.goaway(), Err(Error::Closed));
}

#[test]
fn goaway_after_close_still_goes_out_and_the_close_is_unchanged() {
  // The control stream outlives a closed tunnel, so a GOAWAY may follow close(); the
  // close's single FIN is unaffected.
  let tunnel = StreamId::new(0);
  let mut c = client_open_at_tunnel_boundary(tunnel);
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  c.close();
  assert_eq!(c.goaway(), Ok(Some(0)));
  let mut fins = 0usize;
  let mut goaways = 0usize;
  while let Some(t) = c.poll_transmit() {
    match t.kind() {
      StreamKind::Existing(id) if id == tunnel && t.fin() => fins += 1,
      StreamKind::Existing(id) if id == StreamId::new(2) => goaways += 1,
      _ => {}
    }
  }
  assert_eq!((fins, goaways), (1, 1));
  assert!(c.is_terminal(), "still Closing");
}

#[test]
fn server_goaway_reaches_the_client_end_to_end() {
  // Through the harness: the server's GOAWAY travels its control stream to the
  // client, which raises it and opens no new request, while the request accepted
  // before it completes.
  let mut h: Harness<General> = Harness::new();
  h.exchange_settings();
  let accepted = StreamId::new(8);
  h.client
    .open_request(accepted, &GET_REQUEST[..])
    .expect("open");
  h.pump();
  assert_eq!(h.server_request_ids, std::vec![accepted]);
  assert_eq!(h.server.goaway(), Ok(Some(12)));
  h.pump();
  assert_eq!(h.client_goaway, Some(12));
  assert_eq!(h.client.peer_goaway(), Some(12));
  assert_eq!(
    h.client.open_request(StreamId::new(12), &GET_REQUEST[..]),
    Err(Error::GoingAway)
  );
  h.server
    .send_response(accepted, &RESPONSE[..], true)
    .expect("the accepted request is answered");
  h.server
    .send_data_on(accepted, bytes::Bytes::from_static(b"done"))
    .expect("its body flows");
  h.pump();
  assert_eq!(h.client_rx_for(accepted), b"done");
  assert!(!h.client.is_terminal() && !h.server.is_terminal());
}

#[test]
fn client_goaway_reaches_the_server_end_to_end() {
  let mut h: Harness<General> = Harness::new();
  h.exchange_settings();
  assert_eq!(h.client.goaway(), Ok(Some(0)));
  h.pump();
  assert_eq!(h.server_goaway, Some(0));
  assert_eq!(h.server.peer_goaway(), Some(0));
  assert!(!h.server.is_terminal());
}

// ── GOAWAY's interactions with stream IDs, the rings and the event queue ───────────

#[test]
fn server_sends_no_goaway_once_request_stream_ids_are_spent() {
  // A request accepted on the last client-initiated bidirectional stream ID, 2^62-4,
  // leaves no larger one for a GOAWAY to carry. Saturating onto that same ID would
  // tell the client a request the server processed was rejected, inviting a retry of
  // a request that may have run. RFC 9114 §5.2 lets the server send none instead: the
  // client can open no further request.
  let last = crate::varint::MAX - 3;
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  s.provide_stream(StreamRole::Request, StreamId::new(last));
  assert_eq!(s.goaway(), Ok(None), "no ID above the last request stream");
  assert!(s.poll_transmit().is_none(), "and no GOAWAY frame");
  assert_eq!(s.goaway(), Ok(None), "the same on a repeat");
  // An id past the QUIC range spends them too: the largest `u64` that is a
  // client-initiated bidirectional ID.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  s.provide_stream(StreamRole::Request, StreamId::new(u64::MAX - 3));
  assert_eq!(s.goaway(), Ok(None));
  // One request stream before the last: the last is still free, so it is the bound.
  let mut s = Connection::<Server, General>::new(Limits::new());
  let control = start_and_open_setup(&mut s, 7);
  s.provide_stream(StreamRole::Request, StreamId::new(last - 4));
  assert_eq!(s.goaway(), Ok(Some(last)));
  let t = s.poll_transmit().expect("the GOAWAY");
  assert_eq!(t.kind(), StreamKind::Existing(control));
}

#[test]
fn a_pending_goaway_goes_out_once_purged_slots_free_the_ring() {
  // The ring is full of one accepted stream's response, so `goaway()` defers its
  // frame; the stream is then reset, which purges every slot. Those slots still count
  // until the head passes them, so the retry must reclaim them first: otherwise it
  // finds no room, the poll after it empties the ring, and `poll_transmit` reports
  // nothing to send while the GOAWAY is ready.
  let mut s = Connection::<Server, General>::new(Limits::new());
  let control = start_and_open_setup(&mut s, 7);
  assert_eq!(feed_control(&mut s, &peer_control_settings(&[])), Ok(()));
  let id = StreamId::new(0);
  s.provide_stream(StreamRole::Request, id);
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s.handle_stream(id, &get, &mut sc).expect("request HEADERS");
    while frames.next().expect("request frame").is_some() {}
  }
  s.send_response(id, &RESPONSE[..], true)
    .expect("final response");
  while s
    .send_data_on(id, bytes::Bytes::from_static(b"body"))
    .is_ok()
  {}
  assert_eq!(
    s.send_data_on(id, bytes::Bytes::from_static(b"body")),
    Err(Error::WouldBlock),
    "the ring is full"
  );
  assert_eq!(s.goaway(), Ok(Some(4)), "deferred: no room for the frame");
  s.reset_stream(id, 0x010c);
  let first = s.poll_transmit().map(|t| t.kind());
  assert_eq!(first, Some(StreamKind::ResetStream { id, code: 0x010c }));
  let stop = s.poll_transmit().map(|t| t.kind());
  assert_eq!(stop, Some(StreamKind::StopSending { id, code: 0x010c }));
  let next = s.poll_transmit().map(|t| (t.kind(), t.bytes().to_vec()));
  assert_eq!(
    next,
    Some((StreamKind::Existing(control), std::vec![0x07, 0x01, 0x04])),
    "the GOAWAY, not an idle ring"
  );
  assert!(s.poll_transmit().is_none());
}

#[test]
fn rejected_streams_closed_before_their_abort_is_polled_never_fail() {
  // Each rejected stream's FIN arrives before its abort is polled, six times over. A
  // rejection keeps no per-stream state — the fixed GOAWAY cutoff decides it, and the
  // rejected id is never registered — so nothing accumulates, and the stream's late
  // bytes and close are absorbed as a spent request id.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  assert_eq!(feed_control(&mut s, &peer_control_settings(&[])), Ok(()));
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(s.goaway(), Ok(Some(4)));
  drain_transmits(&mut s);
  for n in 1..=6u64 {
    let id = StreamId::new(4 * n);
    s.provide_stream(StreamRole::Request, id);
    let _ = s.handle_stream_fin(id);
    drain_transmits(&mut s);
  }
  assert!(!s.is_failed());
  // Late bytes on a rejected stream are still absorbed. These would read as a second
  // control stream — an H3_STREAM_CREATION_ERROR — if misrouted as a new uni stream.
  let mut sc = [0u8; 64];
  {
    let mut frames = s
      .handle_stream(StreamId::new(4), &[0x00, 0x04, 0x00], &mut sc)
      .expect("absorbed");
    assert!(frames.next().expect("no frames").is_none());
  }
  s.handle_stream_reset(StreamId::new(4), 0x010c);
  assert!(!s.is_failed(), "nothing on a rejected stream is misrouted");
  assert_eq!(s.poll_event(), None);
}

#[test]
fn a_required_reset_displaces_a_best_effort_rejection() {
  // Four rejections after the GOAWAY fill the reset channel with best-effort aborts.
  // A required reset of an accepted stream must still go out: it takes one of their
  // places instead of failing the connection with H3_EXCESSIVE_LOAD.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  let accepted = StreamId::new(0);
  s.provide_stream(StreamRole::Request, accepted);
  assert_eq!(s.goaway(), Ok(Some(4)));
  drain_transmits(&mut s);
  for n in 1..=4u64 {
    s.provide_stream(StreamRole::Request, StreamId::new(4 * n));
  }
  s.reset_stream(accepted, 0x010c);
  assert!(!s.is_failed(), "a required reset is not excessive load");
  let mut resets = Vec::new();
  while let Some(t) = s.poll_transmit() {
    if let StreamKind::ResetStream { id, code } = t.kind() {
      resets.push((id.get(), code));
    }
  }
  assert!(
    resets.contains(&(0, 0x010c)),
    "the required reset goes out: {resets:?}"
  );
  assert_eq!(resets.len(), 4, "in one rejection's place: {resets:?}");
}

#[test]
fn goaway_notice_and_lifecycle_events_never_displace_each_other() {
  // An event queue of ONE place. The GOAWAY notice is kept apart from it:
  // `Established` filling the place cannot lose the notice, and an undelivered notice
  // cannot take the place a later `PeerClosed` needs.
  let mut c = Connection::<Client>::new(Limits::new().with_max_events(1));
  c.start().expect("start");
  while c.poll_transmit().is_some() {}
  let control = StreamId::new(3);
  let settings = peer_control_settings(&[0x08, 0x01]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = c
      .handle_stream(control, &settings, &mut sc)
      .expect("peer SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  while c.poll_transmit().is_some() {}
  let tunnel = StreamId::new(0);
  c.provide_stream(StreamRole::Request, tunnel);
  let response = request_headers_frame(&RESPONSE[..]);
  {
    let mut frames = c
      .handle_stream(tunnel, &response, &mut sc)
      .expect("response");
    while frames.next().expect("response frame").is_some() {}
  }
  // `Established` fills the one place, and a GOAWAY arrives before it is polled.
  let goaway = goaway_frame(4);
  {
    let mut frames = c.handle_stream(control, &goaway, &mut sc).expect("GOAWAY");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert_eq!(c.poll_event(), Some(Event::Established));
  assert_eq!(
    c.poll_event(),
    Some(Event::GoAway(4)),
    "not lost behind Established"
  );
  assert_eq!(c.poll_event(), None);
  // A lower GOAWAY, left unpolled, then the peer's clean FIN on the tunnel.
  let lower = goaway_frame(0);
  {
    let mut frames = c.handle_stream(control, &lower, &mut sc).expect("GOAWAY");
    assert!(frames.next().expect("no frames").is_none());
  }
  let _ = c.handle_stream_fin(tunnel);
  assert_eq!(
    c.poll_event(),
    Some(Event::PeerClosed),
    "not blocked by the pending notice"
  );
  assert_eq!(c.poll_event(), Some(Event::GoAway(0)));
  assert_eq!(c.poll_event(), None);
}

#[test]
fn goaway_after_a_close_before_start_is_closed() {
  // Closed before `start`, the connection never opens its control stream — `start`
  // refuses once `Closing` — so a GOAWAY could never be sent: it is refused rather
  // than promised.
  let mut c = Connection::<Client>::new(Limits::new());
  c.close();
  assert_eq!(c.goaway(), Err(Error::Closed));
  assert_eq!(c.start(), Err(Error::Closed));
  // Closed after `start`, the control stream exists, so the GOAWAY is still allowed.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("start");
  c.close();
  assert_eq!(c.goaway(), Ok(Some(0)));
}

#[test]
fn a_rejected_request_is_aborted_in_both_directions() {
  // RFC 9114 §4.1.1: a cancelled request is ended in every direction still open, so a
  // rejected request that may still be sending its body gets STOP_SENDING after the
  // RESET_STREAM, both H3_REQUEST_REJECTED.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(s.goaway(), Ok(Some(4)));
  drain_transmits(&mut s);
  let rejected = StreamId::new(8);
  s.provide_stream(StreamRole::Request, rejected);
  let code = H3Error::RequestRejected.code();
  let first = s.poll_transmit().map(|t| t.kind());
  let second = s.poll_transmit().map(|t| t.kind());
  assert_eq!(first, Some(StreamKind::ResetStream { id: rejected, code }));
  assert_eq!(second, Some(StreamKind::StopSending { id: rejected, code }));
  assert!(s.poll_transmit().is_none());
}

// ── GOAWAY scheduling, withdrawal and signal-cleanup tests ──────────────────────

fn transmit_all_bytes(t: &Transmit<'_>) -> Vec<u8> {
  let mut out = Vec::new();
  for seg in t.segments() {
    out.extend_from_slice(seg);
  }
  out
}

/// A General-mode server past setup and peer SETTINGS, with request stream 0
/// accepted, its GET request observed, and its 200 response HEADERS already drained.
/// Returns `(server, control_out_id, accepted_stream_id)`.
fn server_ready_for_response_data() -> (Connection<Server, General>, StreamId, StreamId) {
  let mut s = Connection::<Server, General>::new(Limits::new());
  let control = start_and_open_setup(&mut s, 7);
  assert_eq!(feed_control(&mut s, &peer_control_settings(&[])), Ok(()));
  let accepted = StreamId::new(0);
  s.provide_stream(StreamRole::Request, accepted);
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(accepted, &get, &mut sc)
      .expect("request HEADERS");
    while frames.next().expect("request frame").is_some() {}
  }
  s.send_response(accepted, &RESPONSE[..], true)
    .expect("final response");
  assert_eq!(drain_transmits(&mut s), 1, "response HEADERS drained");
  (s, control, accepted)
}

#[test]
fn goaway_withdraws_a_zero_progress_polled_connect_request() {
  // After `open_with`, the driver polls `OpenRequest` while QUIC has no bidi stream
  // credit, reports `consume_transmit(0)` without registering a stream, and GOAWAY
  // arrives. The unstarted `OpenRequest` must be withdrawn so the next poll does not
  // tell the driver to open a stream after GOAWAY (RFC 9114 §5.2).
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
  }
  c.consume_transmit(0);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert!(
    c.poll_transmit().is_none(),
    "zero-progress unallocated OpenRequest is withdrawn"
  );
  assert!(!c.request_sent, "request counts as unsent once withdrawn");
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));

  // Sibling ordering: GOAWAY arrives while `OpenRequest` is lent, before the driver
  // reports `consume_transmit(0)` with no stream allocated.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
  }
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  c.consume_transmit(0);
  assert!(
    c.poll_transmit().is_none(),
    "zero-progress consume after GOAWAY withdraws unallocated OpenRequest"
  );
  assert!(!c.request_sent);
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));
}

#[test]
fn goaway_preserves_a_zero_progress_connect_request_once_stream_is_allocated() {
  // Once the driver has opened the QUIC stream and registered it via `provide_stream`,
  // a zero-byte write (`consume_transmit(0)` from stream flow control) must still be
  // preserved after GOAWAY so the allocated stream receives its HEADERS.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  let total = {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    t.len()
  };
  let req_id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, req_id);
  c.consume_transmit(0);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  {
    let t = c
      .poll_transmit()
      .expect("allocated stream still receives its HEADERS");
    assert_eq!(t.kind(), StreamKind::Existing(req_id));
    assert_eq!(t.len(), total);
  }
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Ok(()));
  assert!(c.poll_transmit().is_none());
}

#[test]
fn rejection_signal_with_zero_consume_does_not_duplicate_written_data() {
  // Fully write a response DATA frame using implicit acknowledgment, then
  // reject a late request, poll its `ResetStream` and `StopSending`, and report
  // `consume_transmit(0)` for the empty signal. The DATA frame must already have been
  // reclaimed before the rejection signal returned, so it is never re-emitted.
  let (mut s, _control, accepted) = server_ready_for_response_data();
  assert_eq!(s.goaway(), Ok(Some(4)));
  assert_eq!(drain_transmits(&mut s), 1, "GOAWAY drained");
  s.send_data_on(accepted, bytes::Bytes::from_static(b"payload"))
    .expect("queue response DATA");
  {
    let t = s.poll_transmit().expect("response DATA");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
  }
  // Implicit acknowledgment: driver wrote all bytes without calling consume_transmit.
  let late = StreamId::new(4);
  s.provide_stream(StreamRole::Request, late);
  let rejected = H3Error::RequestRejected.code();
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: late,
      code: rejected
    })
  );
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: late,
      code: rejected
    })
  );
  s.consume_transmit(0);
  assert!(
    s.poll_transmit().is_none(),
    "zero-byte consume on StopSending must not re-yield already-written DATA"
  );

  // Sibling: a partially written DATA frame stays intact across rejection signals whose
  // driver calls `consume_transmit(0)`.
  s.send_data_on(accepted, bytes::Bytes::from_static(b"hello world"))
    .expect("queue second DATA");
  let total = {
    let t = s.poll_transmit().expect("second DATA");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
    t.len()
  };
  s.consume_transmit(3);
  let late2 = StreamId::new(8);
  s.provide_stream(StreamRole::Request, late2);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: late2,
      code: rejected
    })
  );
  s.consume_transmit(0);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: late2,
      code: rejected
    })
  );
  s.consume_transmit(0);
  {
    let t = s.poll_transmit().expect("remaining DATA resumes");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
    assert_eq!(t.len(), total - 3, "exact unwritten remainder");
  }
  assert!(s.poll_transmit().is_none());

  // Sibling: implicit-ack DATA followed by a stalled GOAWAY (`consume_transmit(0)` on
  // GOAWAY) must not rewind the already-written DATA frame either.
  let (mut s, control, accepted) = server_ready_for_response_data();
  s.send_data_on(accepted, bytes::Bytes::from_static(b"once"))
    .expect("queue DATA");
  {
    let t = s.poll_transmit().expect("DATA");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
  }
  assert_eq!(s.goaway(), Ok(Some(4)));
  {
    let t = s.poll_transmit().expect("GOAWAY");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x04]);
  }
  s.consume_transmit(0);
  {
    let t = s.poll_transmit().expect("GOAWAY retried, not DATA");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x04]);
  }
  assert!(s.poll_transmit().is_none(), "DATA was never duplicated");
}

#[test]
fn flow_controlled_response_does_not_delay_goaway() {
  // An accepted response exhausts its QUIC stream credit (`consume_transmit(0)`),
  // keeping its DATA at the head of the byte ring. `goaway()` must still reach the
  // control stream on the next poll, and the blocked DATA resumes afterwards.
  let (mut s, control, accepted) = server_ready_for_response_data();
  s.send_data_on(accepted, bytes::Bytes::from_static(b"blocked response"))
    .expect("queue DATA");
  let expected_data = {
    let t = s.poll_transmit().expect("initial DATA offer");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
    transmit_all_bytes(&t)
  };
  s.consume_transmit(0);
  assert_eq!(s.goaway(), Ok(Some(4)));
  {
    let t = s
      .poll_transmit()
      .expect("GOAWAY scheduled independently of blocked DATA");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x04]);
    assert!(!t.fin());
  }
  {
    let t = s
      .poll_transmit()
      .expect("blocked DATA resumes after GOAWAY");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
    assert_eq!(transmit_all_bytes(&t), expected_data);
  }
  assert!(s.poll_transmit().is_none());
}

#[test]
fn flow_controlled_client_request_does_not_delay_goaway() {
  // Client-role counterpart of `flow_controlled_response_does_not_delay_goaway`: a
  // flow-controlled request body on stream 0 cannot delay the client's GOAWAY(0) on its
  // control stream.
  let mut c = Connection::<Client, General>::new(Limits::new());
  let control = start_and_open_setup(&mut c, 2);
  assert_eq!(feed_control(&mut c, &peer_control_settings(&[])), Ok(()));
  let req = StreamId::new(0);
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1, "request HEADERS drained");
  c.send_data_on(req, bytes::Bytes::from_static(b"blocked upload"))
    .expect("queue request DATA");
  let expected_data = {
    let t = c.poll_transmit().expect("request DATA");
    assert_eq!(t.kind(), StreamKind::Existing(req));
    transmit_all_bytes(&t)
  };
  c.consume_transmit(0);
  assert_eq!(c.goaway(), Ok(Some(0)));
  {
    let t = c
      .poll_transmit()
      .expect("client GOAWAY goes out immediately");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  {
    let t = c.poll_transmit().expect("blocked request DATA resumes");
    assert_eq!(t.kind(), StreamKind::Existing(req));
    assert_eq!(transmit_all_bytes(&t), expected_data);
  }
  assert!(c.poll_transmit().is_none());
}

#[test]
fn goaway_preserves_settings_order_partial_writes_and_yields_when_stalled() {
  // Part A: after `provide_stream(ControlOut, control)`, a partial SETTINGS write
  // resumes on `Existing(control)` (never `OpenUni(ControlOut)`) and finishes BEFORE
  // GOAWAY is scheduled.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("start");
  let settings_len = {
    let t = c.poll_transmit().expect("control stream SETTINGS");
    assert_eq!(t.kind(), StreamKind::OpenUni(StreamRole::ControlOut));
    t.len()
  };
  let control = StreamId::new(2);
  c.provide_stream(StreamRole::ControlOut, control);
  c.consume_transmit(1);
  assert_eq!(c.goaway(), Ok(Some(0)));
  {
    let t = c
      .poll_transmit()
      .expect("SETTINGS remainder finishes on Existing(control) before GOAWAY");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.len(), settings_len - 1);
  }
  let mut rest = Vec::new();
  while let Some(t) = c.poll_transmit() {
    rest.push((t.kind(), t.bytes().to_vec()));
  }
  assert!(
    rest
      .iter()
      .any(|(k, b)| *k == StreamKind::Existing(control) && b.as_slice() == [0x07, 0x01, 0x00]),
    "GOAWAY follows once SETTINGS completes: {rest:?}"
  );

  // Server sibling + QPACK outbound uni binding: partial SETTINGS and stalled QPACK
  // setup both resume on their registered `Existing(id)` rather than reopening uni
  // streams.
  let mut s = Connection::<Server>::new(Limits::new());
  s.start().expect("start");
  let settings_len = {
    let t = s.poll_transmit().expect("server SETTINGS");
    assert_eq!(t.kind(), StreamKind::OpenUni(StreamRole::ControlOut));
    t.len()
  };
  let s_ctrl = StreamId::new(3);
  s.provide_stream(StreamRole::ControlOut, s_ctrl);
  s.consume_transmit(1);
  assert_eq!(s.goaway(), Ok(Some(0)));
  {
    let t = s
      .poll_transmit()
      .expect("server SETTINGS remainder on Existing(control)");
    assert_eq!(t.kind(), StreamKind::Existing(s_ctrl));
    assert_eq!(t.len(), settings_len - 1);
  }
  let qpack_enc = StreamId::new(7);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenUni(StreamRole::QpackEncOut))
  );
  s.provide_stream(StreamRole::QpackEncOut, qpack_enc);
  s.consume_transmit(0);
  {
    let t = s
      .poll_transmit()
      .expect("GOAWAY preempts stalled QPACK setup");
    assert_eq!(t.kind(), StreamKind::Existing(s_ctrl));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(qpack_enc)),
    "registered QPACK encoder stream resumes on Existing(id)"
  );
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenUni(StreamRole::QpackDecOut))
  );
  assert!(s.poll_transmit().is_none());

  // Part B: partial writes on GOAWAY itself resume cleanly without resending written bytes.
  let (mut s, control, accepted) = server_ready_for_response_data();
  s.send_data_on(accepted, bytes::Bytes::from_static(b"after"))
    .expect("queue DATA");
  assert_eq!(s.goaway(), Ok(Some(4)));
  {
    let t = s.poll_transmit().expect("GOAWAY first offer");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x04]);
  }
  s.consume_transmit(1);
  {
    let t = s.poll_transmit().expect("GOAWAY remainder");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x01, 0x04]);
  }
  {
    let t = s.poll_transmit().expect("DATA follows completed GOAWAY");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
  }
  assert!(s.poll_transmit().is_none());

  // Part C: if the control stream itself stalls (`consume_transmit(0)` on GOAWAY),
  // a writable response stream still gets a turn, then GOAWAY retries.
  let (mut s, control, accepted) = server_ready_for_response_data();
  s.send_data_on(accepted, bytes::Bytes::from_static(b"writable"))
    .expect("queue DATA");
  assert_eq!(s.goaway(), Ok(Some(4)));
  {
    let t = s.poll_transmit().expect("GOAWAY first offer");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x04]);
  }
  s.consume_transmit(0);
  {
    let t = s
      .poll_transmit()
      .expect("writable response gets a turn while GOAWAY is stalled");
    assert_eq!(t.kind(), StreamKind::Existing(accepted));
  }
  {
    let t = s.poll_transmit().expect("GOAWAY retries after ring turn");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x04]);
  }
  assert!(s.poll_transmit().is_none());
}

#[test]
fn best_effort_rejections_do_not_starve_goaway_or_accepted_data() {
  // With GOAWAY and an accepted response queued, a continuous arrival of
  // late requests (each adding ResetStream + StopSending) must not starve GOAWAY or
  // the accepted response.
  let (mut s, control, accepted) = server_ready_for_response_data();
  s.send_data_on(accepted, bytes::Bytes::from_static(b"must progress"))
    .expect("queue accepted DATA");
  assert_eq!(s.goaway(), Ok(Some(4)));
  let mut next_late = 4u64;
  s.provide_stream(StreamRole::Request, StreamId::new(next_late));
  next_late += 4;

  let mut saw_goaway_at = None;
  let mut saw_data_at = None;
  for step in 1..=8usize {
    let kind = s.poll_transmit().expect("work remains").kind();
    if kind == StreamKind::Existing(control) && saw_goaway_at.is_none() {
      saw_goaway_at = Some(step);
    } else if kind == StreamKind::Existing(accepted) && saw_data_at.is_none() {
      saw_data_at = Some(step);
    }
    if step.is_multiple_of(2) {
      // Feed another late request as each rejection pair drains.
      s.provide_stream(StreamRole::Request, StreamId::new(next_late));
      next_late += 4;
    }
  }
  assert_eq!(
    saw_goaway_at,
    Some(3),
    "GOAWAY gets a turn right after the first rejection pair"
  );
  assert_eq!(
    saw_data_at,
    Some(6),
    "accepted response DATA gets a turn despite ongoing late requests"
  );
}

#[test]
fn required_reset_retains_priority_over_best_effort_rejections() {
  // Required resets always preempt queued best-effort GOAWAY rejections, even when
  // best-effort entries arrived earlier in `PendingResets`.
  let (mut s, _control, accepted) = server_ready_for_response_data();
  assert_eq!(s.goaway(), Ok(Some(4)));
  assert_eq!(drain_transmits(&mut s), 1, "GOAWAY drained");
  s.provide_stream(StreamRole::Request, StreamId::new(4));
  s.provide_stream(StreamRole::Request, StreamId::new(8));
  s.reset_stream(accepted, 0x010c);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: accepted,
      code: 0x010c
    }),
    "required reset preempts earlier best-effort rejections"
  );
}

#[test]
fn peer_reset_or_fin_clears_pending_stop_sending_on_rejected_request() {
  // Once the peer terminates its sending half on a rejected request
  // (RESET_STREAM or FIN), any pending `STOP_SENDING` is cleared while an unpolled
  // response-side `RESET_STREAM` is retained (RFC 9000 §3.5).
  let (mut s, _control, _accepted) = server_ready_for_response_data();
  assert_eq!(s.goaway(), Ok(Some(4)));
  assert_eq!(drain_transmits(&mut s), 1, "GOAWAY drained");
  let rejected = H3Error::RequestRejected.code();

  // Case 1: peer RESET_STREAM arrives after `ResetStream` was polled.
  let r1 = StreamId::new(8);
  s.provide_stream(StreamRole::Request, r1);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r1,
      code: rejected
    })
  );
  s.handle_stream_reset(r1, 0x010c);
  assert!(
    s.poll_transmit().is_none(),
    "no StopSending after peer already reset its sending half"
  );

  // Case 2: peer RESET_STREAM arrives BEFORE `ResetStream` is polled — keep our
  // response-side `ResetStream`, drop `StopSending`.
  let r2 = StreamId::new(12);
  s.provide_stream(StreamRole::Request, r2);
  s.handle_stream_reset(r2, 0x010c);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r2,
      code: rejected
    }),
    "response-side reset is retained"
  );
  assert!(
    s.poll_transmit().is_none(),
    "no StopSending follows after peer reset"
  );

  // Case 3: peer FIN arrives after `ResetStream` was polled.
  let r3 = StreamId::new(16);
  s.provide_stream(StreamRole::Request, r3);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r3,
      code: rejected
    })
  );
  let _ = s.handle_stream_fin(r3);
  assert!(
    s.poll_transmit().is_none(),
    "no StopSending after peer already FINed its sending half"
  );

  // Case 4: peer FIN arrives BEFORE `ResetStream` is polled — keep `ResetStream`,
  // drop `StopSending`.
  let r4 = StreamId::new(20);
  s.provide_stream(StreamRole::Request, r4);
  let _ = s.handle_stream_fin(r4);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: r4,
      code: rejected
    })
  );
  assert!(s.poll_transmit().is_none());
}

#[test]
fn cancelled_partially_written_connect_emits_no_headers_after_reset() {
  // Once `provide_stream` registers an allocated CONNECT stream, the outstanding
  // `OpenRequest` transmit is bound to `Existing(id)`. A partial write followed by
  // peer GOAWAY and `reset_stream(id, ..)` must purge the remaining HEADERS suffix so
  // nothing is emitted after `RESET_STREAM`.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  let total = {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    t.len()
  };
  assert!(total > 2);
  let req_id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, req_id);
  c.consume_transmit(1);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  c.reset_stream(req_id, 0x010c);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: req_id,
      code: 0x010c
    }),
    "cancellation emits RESET_STREAM"
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: req_id,
      code: 0x010c
    }),
    "cancellation also emits STOP_SENDING while peer send half is open"
  );
  assert!(
    c.poll_transmit().is_none(),
    "purged CONNECT HEADERS suffix must not follow the stream abort"
  );

  // Sibling: when not cancelled, the partial write resumes on `Existing(id)` with the
  // exact unwritten byte offset preserved.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
  }
  c.consume_transmit(2);
  c.provide_stream(StreamRole::Request, req_id);
  {
    let t = c
      .poll_transmit()
      .expect("partial write resumes on Existing(id)");
    assert_eq!(t.kind(), StreamKind::Existing(req_id));
    assert_eq!(t.len(), total - 2);
  }
  assert!(c.poll_transmit().is_none());
}

#[test]
fn local_client_goaway_withdraws_unstarted_connect_and_preserves_started() {
  let control = StreamId::new(2);

  // Case 1: unpolled `OpenRequest` queued before local `goaway()` is withdrawn so
  // `poll_transmit` emits GOAWAY and never opens a CONNECT stream after it.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlOut, control);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(c.goaway(), Ok(Some(0)));
  {
    let t = c.poll_transmit().expect("GOAWAY emitted");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  assert!(
    c.poll_transmit().is_none(),
    "unpolled OpenRequest must not follow local GOAWAY"
  );
  assert!(!c.request_sent);
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));

  // Case 2: polled `OpenRequest` with `consume_transmit(0)` before local `goaway()`.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlOut, control);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenRequest)
  );
  c.consume_transmit(0);
  assert_eq!(c.goaway(), Ok(Some(0)));
  {
    let t = c.poll_transmit().expect("GOAWAY emitted");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  assert!(
    c.poll_transmit().is_none(),
    "zero-progress unallocated OpenRequest withdrawn on local GOAWAY"
  );
  assert!(!c.request_sent);
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));

  // Case 3: local `goaway()` called while `OpenRequest` is lent, followed by
  // `consume_transmit(0)` confirming zero progress with no stream allocated.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlOut, control);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenRequest)
  );
  assert_eq!(c.goaway(), Ok(Some(0)));
  c.consume_transmit(0);
  {
    let t = c.poll_transmit().expect("GOAWAY emitted");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  assert!(
    c.poll_transmit().is_none(),
    "late zero-progress consume withdraws OpenRequest under local GOAWAY"
  );
  assert!(!c.request_sent);
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));

  // Case 4: partially written `OpenRequest` is preserved across local `goaway()`.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlOut, control);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  let total = {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    t.len()
  };
  c.consume_transmit(1);
  assert_eq!(c.goaway(), Ok(Some(0)));
  {
    let t = c.poll_transmit().expect("GOAWAY emitted first");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  {
    let t = c
      .poll_transmit()
      .expect("partially written CONNECT resumes after local GOAWAY");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    assert_eq!(t.len(), total - 1);
  }
  assert!(c.poll_transmit().is_none());
}

#[test]
fn misplaced_goaway_on_general_request_stream_fails_connection() {
  // RFC 9114 §7.2.6: GOAWAY on a stream other than the control stream is a connection
  // error of type H3_FRAME_UNEXPECTED in General mode as well as Tunnel mode, both on
  // explicit iteration (`next`) and on iterator drop (`drain_for_errors`).
  let goaway = goaway_frame(0);
  let mut scratch = std::vec![0u8; 256];

  // Client General — explicit `next()`.
  let mut c = general_client_after_peer_settings();
  let req = StreamId::new(0);
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let mut frames = c
      .handle_stream(req, &goaway, &mut scratch)
      .expect("iterator built");
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  assert!(c.is_failed(), "General client must fail the connection");
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert!(c.poll_transmit().is_none(), "no stream reset on Failed");
  assert_eq!(
    c.open_request(StreamId::new(4), &GET_REQUEST[..]),
    Err(Error::Closed),
    "failed client cannot open more requests"
  );

  // Client General — dropped iterator without calling `next()`.
  let mut c = general_client_after_peer_settings();
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let _frames = c
      .handle_stream(req, &goaway, &mut scratch)
      .expect("iterator built");
  }
  assert!(c.is_failed(), "drop path must fail the connection");
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert!(c.poll_transmit().is_none());
  assert_eq!(
    c.open_request(StreamId::new(4), &GET_REQUEST[..]),
    Err(Error::Closed)
  );

  // Server General sibling — explicit `next()` and dropped iterator.
  let (mut s, _control, accepted) = server_ready_for_response_data();
  {
    let mut frames = s
      .handle_stream(accepted, &goaway, &mut scratch)
      .expect("iterator built");
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  assert!(s.is_failed());
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert!(s.poll_transmit().is_none());

  let (mut s, _control, accepted) = server_ready_for_response_data();
  {
    let _frames = s
      .handle_stream(accepted, &goaway, &mut scratch)
      .expect("iterator built");
  }
  assert!(s.is_failed());
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert!(s.poll_transmit().is_none());
}

#[test]
fn mid_frame_fin_on_general_stream_fails_connection() {
  // RFC 9114 §7.1: a clean FIN that truncates a frame requires a connection-level
  // H3_FRAME_ERROR in General mode on both roles (live and abandoned iterators), while
  // a frame-boundary FIN before any HEADERS remains a stream-scoped reset
  // (`H3_REQUEST_INCOMPLETE` on servers, `H3_MESSAGE_ERROR` on clients).
  let mut scratch = std::vec![0u8; 512];

  // General client — mid-frame FIN inside a response HEADERS frame.
  let mut c = general_client_after_peer_settings();
  let req = StreamId::new(0);
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let mut frames = c
      .handle_stream(req, &[0x01, 0x05, 0x00], &mut scratch)
      .expect("partial frame ok");
    assert!(frames.next().expect("no full frame yet").is_none());
  }
  let _ = c.handle_stream_fin(req);
  assert!(c.is_failed(), "mid-frame FIN fails General client");
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::FrameError)));
  assert_eq!(c.poll_event(), None, "exactly one terminal ConnError");
  assert!(c.poll_transmit().is_none());

  // General server — mid-frame FIN inside a request DATA frame.
  let (mut s, _control, accepted) = server_ready_for_response_data();
  {
    let mut frames = s
      .handle_stream(accepted, &[0x00, 0x05, b'a'], &mut scratch)
      .expect("partial DATA ok");
    let _ = frames.next().expect("partial DATA chunk");
  }
  let _ = s.handle_stream_fin(accepted);
  assert!(s.is_failed(), "mid-frame FIN fails General server");
  assert_eq!(s.poll_event(), Some(Event::ConnError(H3Error::FrameError)));
  assert_eq!(s.poll_event(), None);
  assert!(s.poll_transmit().is_none());

  // Abandoned-iterator sibling on General client: valid 200 HEADERS followed by a
  // truncated trailing HEADERS frame, iterator dropped without polling (marking
  // `abandoned`), then clean FIN.
  let mut c = general_client_after_peer_settings();
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1);
  let mut truncated = request_headers_frame(&RESPONSE[..]);
  truncated.extend_from_slice(&[0x01, 0x05, 0x00]);
  {
    let _frames = c
      .handle_stream(req, &truncated, &mut scratch)
      .expect("iterator built");
  }
  assert!(!c.is_failed(), "abandoned stream has not failed yet");
  let _ = c.handle_stream_fin(req);
  assert!(c.is_failed(), "abandoned mid-frame FIN fails connection");
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::FrameError)));
  assert_eq!(c.poll_event(), None);
  assert!(c.poll_transmit().is_none());
}

/// A HEADERS frame of `len` octets, more than a connection takes unless its [`Limits`] say
/// otherwise, with all of its payload.
fn oversized_head(len: usize) -> Vec<u8> {
  let mut hdr = [0u8; 16];
  let n = crate::frame::encode_header(FrameType::Headers, len as u64, &mut hdr)
    .expect("HEADERS frame header");
  let mut frame = hdr[..n].to_vec();
  frame.resize(n + len, 0);
  frame
}

#[test]
fn a_head_over_the_limits_is_stream_scoped_in_general_mode() {
  // RFC 9114 §4.2.2: a head that is larger than this connection takes concerns only its
  // stream in General mode. A driver that reads the frames is told; for one that drops
  // them the stream is reset (H3_EXCESSIVE_LOAD).
  let oversized = oversized_head(65_537);
  let mut scratch = std::vec![0u8; 512];

  // Live `next()` path.
  let mut c = general_client_after_peer_settings();
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let mut frames = c
      .handle_stream(s4, &oversized, &mut scratch)
      .expect("iterator built");
    assert!(matches!(frames.next(), Ok(Some(Frame::HeadersTooLarge))));
    assert!(matches!(frames.next(), Ok(None)));
    assert_eq!(frames.taken(), oversized.len());
  }
  assert!(
    !c.is_failed(),
    "a head over the limits must not fail a General connection"
  );
  assert_eq!(c.poll_event(), None);
  assert!(c.poll_transmit().is_none(), "the driver ends the stream");
  assert!(!c.stream_is_gone(s0), "sibling stream s0 stays live");

  // Dropped-iterator path.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let _frames = c
      .handle_stream(s4, &oversized, &mut scratch)
      .expect("iterator built");
  }
  assert!(!c.is_failed(), "drop path keeps General connection live");
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: s4,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert!(c.poll_transmit().is_none());
  assert!(!c.stream_is_gone(s0), "sibling stream s0 stays live");
}

#[test]
fn late_provide_stream_before_next_poll_preserves_connect_across_goaway() {
  // Stream allocation (`provide_stream`) and write progress (`consume_transmit(0)`)
  // are reported separately. If a driver polls `OpenRequest`, opens the stream, sees
  // GOAWAY, reports `consume_transmit(0)`, and THEN registers the stream ID before the
  // next `poll_transmit`, the HEADERS must bind to `Existing(id)` and be delivered.
  let req_id = StreamId::new(0);

  // Order 1: peer GOAWAY -> consume_transmit(0) -> provide_stream -> poll_transmit.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  let total = {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
    t.len()
  };
  assert_eq!(feed_control(&mut c, &goaway_frame(4)), Ok(()));
  c.consume_transmit(0);
  c.provide_stream(StreamRole::Request, req_id);
  {
    let t = c
      .poll_transmit()
      .expect("late-registered stream still receives its HEADERS");
    assert_eq!(t.kind(), StreamKind::Existing(req_id));
    assert_eq!(t.len(), total);
  }
  assert!(c.poll_transmit().is_none());

  // Order 2: consume_transmit(0) -> peer GOAWAY -> provide_stream -> poll_transmit.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
  }
  c.consume_transmit(0);
  assert_eq!(feed_control(&mut c, &goaway_frame(4)), Ok(()));
  c.provide_stream(StreamRole::Request, req_id);
  {
    let t = c
      .poll_transmit()
      .expect("late-registered stream still receives its HEADERS");
    assert_eq!(t.kind(), StreamKind::Existing(req_id));
    assert_eq!(t.len(), total);
  }
  assert!(c.poll_transmit().is_none());

  // Order 3: consume_transmit(0) -> local goaway() -> provide_stream -> poll_transmit.
  let control = StreamId::new(2);
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlOut, control);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  {
    let t = c.poll_transmit().expect("OpenRequest offered");
    assert_eq!(t.kind(), StreamKind::OpenRequest);
  }
  c.consume_transmit(0);
  assert_eq!(c.goaway(), Ok(Some(0)));
  c.provide_stream(StreamRole::Request, req_id);
  {
    let t = c.poll_transmit().expect("GOAWAY emitted");
    assert_eq!(t.kind(), StreamKind::Existing(control));
    assert_eq!(t.bytes(), &[0x07, 0x01, 0x00]);
  }
  {
    let t = c
      .poll_transmit()
      .expect("allocated stream resumes on Existing(id) after local GOAWAY");
    assert_eq!(t.kind(), StreamKind::Existing(req_id));
    assert_eq!(t.len(), total);
  }
  assert!(c.poll_transmit().is_none());
}

#[test]
fn duplicate_peer_control_stream_fails_across_explicit_and_auto_registration() {
  // RFC 9114 §6.2.1: critical-role ownership must be unified across explicit
  // `provide_stream` and automatic uni-stream classification in either order, so a
  // second peer control stream fails with H3_STREAM_CREATION_ERROR instead of
  // injecting GOAWAY.
  let mut scratch = std::vec![0u8; 256];

  // Order A: explicit `provide_stream(ControlIn, 3)`, then auto-classified stream 7.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("start");
  drain_transmits(&mut c);
  c.provide_stream(StreamRole::ControlIn, StreamId::new(3));
  assert!(
    c.handle_stream(StreamId::new(3), &[0x04, 0x02, 0x08, 0x01], &mut scratch)
      .is_ok()
  );
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  // Second peer control stream carrying type byte 0x00 + GOAWAY(0) must be rejected.
  let err = c
    .handle_stream(StreamId::new(7), &[0x00, 0x07, 0x01, 0x00], &mut scratch)
    .err();
  assert_eq!(err, Some(Error::Protocol(H3Error::StreamCreation)));
  assert!(c.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation))
  );
  assert_eq!(c.peer_goaway(), None, "duplicate control stream ignored");

  // Order B: auto-classified stream 3, then idempotent same-id provide_stream, then
  // conflicting provide_stream on stream 7.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlIn, StreamId::new(3));
  assert!(
    !c.is_failed(),
    "same-id ControlIn registration is idempotent"
  );
  c.provide_stream(StreamRole::ControlIn, StreamId::new(7));
  assert!(
    c.is_failed(),
    "distinct ControlIn id fails with StreamCreation"
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation))
  );

  // QPACK inbound sibling: explicit QpackEncIn then auto-classified second encoder stream.
  let mut c = Connection::<Client>::new(Limits::new());
  c.start().expect("start");
  drain_transmits(&mut c);
  c.provide_stream(StreamRole::QpackEncIn, StreamId::new(7));
  assert_eq!(
    c.handle_stream(StreamId::new(11), &[0x02], &mut scratch)
      .err(),
    Some(Error::Protocol(H3Error::StreamCreation))
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation))
  );
}

#[test]
fn deferred_reset_closed_by_peer_before_poll_emits_once_without_stop_sending() {
  // If a deferred required reset is recorded (e.g. for a head over the limits that nobody
  // reads) and peer FIN or peer RESET arrives BEFORE `poll_transmit`, reconciliation runs
  // once: the queued `RESET_STREAM` is emitted exactly once with its original code, and the
  // peer-closed stream's `STOP_SENDING` is dropped — six times over.
  let oversized = oversized_head(65_537);
  let mut scratch = std::vec![0u8; 512];

  let mut c = general_client_after_peer_settings();
  for i in 0..6u64 {
    let id = StreamId::new(i * 4);
    c.open_request(id, &GET_REQUEST[..]).expect("open");
    assert_eq!(drain_transmits(&mut c), 1);
    drop(
      c.handle_stream(id, &oversized, &mut scratch)
        .expect("iterator built"),
    );
    if i.is_multiple_of(2) {
      let _ = c.handle_stream_fin(id);
    } else {
      c.handle_stream_reset(id, 0x010c);
    }
    assert_eq!(
      c.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id,
        code: H3Error::ExcessiveLoad.code()
      })
    );
    assert!(c.poll_transmit().is_none());
  }
}

#[test]
fn invalid_qpack_static_index_fails_connection_while_small_scratch_does_not() {
  // RFC 9204 §3.1 / §7.4: an out-of-range static index (index 99: 0x00 0x00 0xff 0x24)
  // fails the connection with QPACK_DECOMPRESSION_FAILED on both `next()` and `Drop`,
  // whereas caller Huffman scratch exhaustion (`QpackError::Buffer`) stays stream-scoped so
  // sibling streams survive: the head is too large, and the stream is reset
  // (H3_EXCESSIVE_LOAD) if nobody reads that.
  let bad_static = headers_frame_from_qpack(&[0x00, 0x00, 0xff, 0x24]);
  let mut scratch = std::vec![0u8; 512];

  // Bad static index — explicit `next()`.
  let mut c = general_client_after_peer_settings();
  let s0 = StreamId::new(0);
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let mut frames = c
      .handle_stream(s0, &bad_static, &mut scratch)
      .expect("iterator built");
    assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
  }
  assert!(c.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(c.poll_transmit().is_none());

  // Bad static index — dropped iterator.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let _frames = c
      .handle_stream(s0, &bad_static, &mut scratch)
      .expect("iterator built");
  }
  assert!(c.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
  assert!(c.poll_transmit().is_none());

  // Local Huffman scratch exhaustion (`QpackError::Buffer`) stays stream-scoped.
  let mut huff_qpack = std::vec![0x00u8, 0x00]; // prefix: RIC=0, Base=0
  huff_qpack.push(0xd9); // :status: 200
  huff_qpack.push(0x26); // literal name, N=0, H=0, len=6
  huff_qpack.extend_from_slice(b"x-long");
  huff_qpack.push(0x84); // H=1, len=4
  huff_qpack.extend_from_slice(&[0x18, 0xc6, 0x31, 0x8f]); // 6 'a's + 11 padding
  let valid_huff_frame = headers_frame_from_qpack(&huff_qpack);
  let mut tiny_scratch = [0u8; 1];

  // Live `next()` path with tiny scratch.
  let mut c = general_client_after_peer_settings();
  let s4 = StreamId::new(4);
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let mut frames = c
      .handle_stream(s4, &valid_huff_frame, &mut tiny_scratch)
      .expect("iterator built");
    assert!(matches!(frames.next(), Ok(Some(Frame::HeadersTooLarge))));
  }
  assert!(!c.is_failed(), "tiny scratch stays stream-scoped");
  assert_eq!(c.poll_event(), None);
  assert!(c.poll_transmit().is_none());
  assert!(!c.stream_is_gone(s0));

  // Dropped-iterator path with tiny scratch.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let _frames = c
      .handle_stream(s4, &valid_huff_frame, &mut tiny_scratch)
      .expect("iterator built");
  }
  assert!(!c.is_failed(), "drop path keeps tiny scratch stream-scoped");
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: s4,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert!(c.poll_transmit().is_none());
  assert!(!c.stream_is_gone(s0));
}

#[test]
fn push_promise_on_request_stream_is_frame_unexpected_for_server_and_id_error_for_client() {
  // RFC 9114 §7.2.5: PUSH_PROMISE (type 0x05) on a request stream is H3_FRAME_UNEXPECTED
  // for a server and H3_ID_ERROR for a client that never enabled server push, on both
  // `next()` and iterator drop.
  let push_promise: &[u8] = &[0x05, 0x01, 0x00];
  let mut scratch = std::vec![0u8; 256];

  // Server General — explicit `next()` and drop.
  let (mut s, _control, accepted) = server_ready_for_response_data();
  {
    let mut frames = s
      .handle_stream(accepted, push_promise, &mut scratch)
      .expect("iterator built");
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  assert!(s.is_failed());
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert!(s.poll_transmit().is_none());

  let (mut s, _control, accepted) = server_ready_for_response_data();
  {
    let _frames = s
      .handle_stream(accepted, push_promise, &mut scratch)
      .expect("iterator built");
  }
  assert!(s.is_failed());
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  assert!(s.poll_transmit().is_none());

  // Client General — explicit `next()` and drop.
  let mut c = general_client_after_peer_settings();
  let req = StreamId::new(0);
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let mut frames = c
      .handle_stream(req, push_promise, &mut scratch)
      .expect("iterator built");
    assert_eq!(frames.next().err(), Some(H3Error::IdError));
  }
  assert!(c.is_failed());
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::IdError)));
  assert!(c.poll_transmit().is_none());

  let mut c = general_client_after_peer_settings();
  c.open_request(req, &GET_REQUEST[..]).expect("open request");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let _frames = c
      .handle_stream(req, push_promise, &mut scratch)
      .expect("iterator built");
  }
  assert!(c.is_failed());
  assert_eq!(c.poll_event(), Some(Event::ConnError(H3Error::IdError)));
  assert!(c.poll_transmit().is_none());
}

#[test]
fn fin_triggered_and_post_fin_resets_emit_one_reset_without_stop_sending() {
  // Peer FIN ends the peer's sending half permanently, so neither a FIN-triggered
  // `RequestIncomplete` reset nor an application `reset_stream` after a clean peer FIN
  // (observed or abandoned) asks for `STOP_SENDING`: each emits exactly one
  // `RESET_STREAM`, six times over.
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut scratch = std::vec![0u8; 512];

  // Case A: FIN on incomplete requests (`H3_REQUEST_INCOMPLETE`).
  let mut s = general_server_handshaking_with_peer_settings();
  for i in 0..6u64 {
    let id = StreamId::new(i * 4);
    s.provide_stream(StreamRole::Request, id);
    let _ = s.handle_stream_fin(id);
    assert_eq!(
      s.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id,
        code: H3Error::RequestIncomplete.code()
      })
    );
    assert!(s.poll_transmit().is_none());
  }

  // Case B: application `reset_stream` after a clean peer FIN (observed request).
  let mut s = general_server_handshaking_with_peer_settings();
  for i in 0..6u64 {
    let id = StreamId::new(i * 4);
    s.provide_stream(StreamRole::Request, id);
    {
      let mut frames = s.handle_stream(id, &get, &mut scratch).expect("iterator");
      while frames.next().expect("frame").is_some() {}
    }
    let _ = s.handle_stream_fin(id);
    s.reset_stream(id, H3Error::RequestCancelled.code());
    assert_eq!(
      s.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert!(s.poll_transmit().is_none());
  }

  // Case C: abandoned unobserved server stream clean FIN already rejects with
  // `H3_REQUEST_REJECTED` (first code wins); a follow-up `reset_stream` is a no-op.
  let mut s = general_server_handshaking_with_peer_settings();
  let id = StreamId::new(0);
  s.provide_stream(StreamRole::Request, id);
  {
    let _frames = s.handle_stream(id, &get, &mut scratch).expect("iterator");
  }
  let _ = s.handle_stream_fin(id);
  s.reset_stream(id, H3Error::RequestCancelled.code());
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id,
      code: H3Error::RequestRejected.code()
    })
  );
  assert!(s.poll_transmit().is_none());
}

#[test]
fn non_utf8_field_name_resets_only_stream_while_obs_text_value_succeeds_and_later_qpack_error_fails_connection()
 {
  // RFC 9110 §5.5: field values may carry obs-text octets (0x80..=0xFF) as
  // opaque data without resetting the stream. Field names, however, MUST be
  // lowercase ASCII tokens (RFC 9114 §4.2): a non-UTF-8 field name resets ONLY
  // that stream (`H3_MESSAGE_ERROR`) in `General` mode while any later peer
  // QPACK wire error in the same section still takes precedence and fails the
  // connection (`QPACK_DECOMPRESSION_FAILED`).
  let obs_val_qpack: &[u8] = &[
    0x00, 0x00, // prefix: RIC=0, Base=0
    0xd9, // :status: 200
    0x24, b'e', b't', b'a', b'g', 0x02, 0x80, 0xff, // etag: <obs-text>
  ];
  let obs_val_frame = headers_frame_from_qpack(obs_val_qpack);
  let non_utf8_name_qpack: &[u8] = &[
    0x00, 0x00, // prefix: RIC=0, Base=0
    0xd9, // :status: 200
    0x22, 0x80, 0xff, 0x01, b'1', // <non-UTF-8 name>: 1
  ];
  let non_utf8_frame = headers_frame_from_qpack(non_utf8_name_qpack);
  let mut scratch = std::vec![0u8; 512];
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);

  // Obs-text field value succeeds cleanly and delivers raw bytes [0x80, 0xff].
  let mut c_obs = general_client_after_peer_settings();
  c_obs.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c_obs), 1);
  {
    let mut frames = c_obs
      .handle_stream(s0, &obs_val_frame, &mut scratch)
      .expect("iterator");
    let Some(Frame::Response {
      interim: false,
      mut headers,
    }) = frames.next().expect("obs-text response ok")
    else {
      panic!("expected Response");
    };
    let p0 = headers.next().unwrap().unwrap();
    assert_eq!((p0.name(), p0.value()), (":status", b"200".as_slice()));
    let p1 = headers.next().unwrap().unwrap();
    assert_eq!((p1.name(), p1.value()), ("etag", [0x80u8, 0xff].as_slice()));
    assert!(headers.next().unwrap().is_none());
  }
  assert!(!c_obs.is_failed());
  assert!(c_obs.poll_transmit().is_none());

  // Live `next()` path: non-UTF-8 field name resets only `s4`, sibling `s0` unaffected.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let mut frames = c
      .handle_stream(s4, &non_utf8_frame, &mut scratch)
      .expect("iterator");
    assert_eq!(frames.next().err(), Some(H3Error::MessageError));
  }
  assert!(
    !c.is_failed(),
    "non-UTF-8 field name must stay stream-scoped"
  );
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::MessageError.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: s4,
      code: H3Error::MessageError.code()
    })
  );
  assert!(c.poll_transmit().is_none());
  assert!(!c.stream_is_gone(s0));

  // Dropped-iterator path: identical stream-scoped reset on `s4`.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let _frames = c
      .handle_stream(s4, &non_utf8_frame, &mut scratch)
      .expect("iterator");
  }
  assert!(!c.is_failed());
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::MessageError.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: s4,
      code: H3Error::MessageError.code()
    })
  );
  assert!(c.poll_transmit().is_none());
  assert!(!c.stream_is_gone(s0));

  // Same non-UTF-8 name line followed by out-of-range static index 99 (`0xff, 0x24`):
  // peer QPACK wire error takes precedence on both `next()` and drop.
  let mut non_utf8_then_bad_idx = non_utf8_name_qpack.to_vec();
  non_utf8_then_bad_idx.extend_from_slice(&[0xff, 0x24]);
  let bad_frame = headers_frame_from_qpack(&non_utf8_then_bad_idx);

  for drop_only in [false, true] {
    let mut c = general_client_after_peer_settings();
    c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
    assert_eq!(drain_transmits(&mut c), 1);
    {
      let mut frames = c
        .handle_stream(s0, &bad_frame, &mut scratch)
        .expect("iterator");
      if !drop_only {
        assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
      }
    }
    assert!(c.is_failed());
    assert_eq!(
      c.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecompressionFailed))
    );
    assert!(c.poll_transmit().is_none());
  }
}

#[test]
fn http_semantic_error_in_later_section_does_not_mask_trailing_qpack_error() {
  // RFC 9204 §3.1: in non-first HEADERS sections (trailers or a response after interim
  // 1xx), an earlier HTTP field error (`MessageError`) or local limit (`InvalidString`)
  // must not mask a later peer QPACK decompression failure in the same field section.
  let id = StreamId::new(0);
  let mut scratch = std::vec![0u8; 2048];

  // Case 1: trailers with uppercase field name (`X-Bad: 1`) then static index 99.
  let bad_trailers = headers_frame_from_qpack(&[
    0x00, 0x00, // prefix
    0x25, b'X', b'-', b'B', b'a', b'd', 0x01, b'1', // HTTP MessageError
    0xff, 0x24, // QPACK BadStaticIndex
  ]);
  for drop_only in [false, true] {
    let (mut h, bytes) = general_client_with_trailing(id, &bad_trailers);
    {
      let mut frames = h
        .client
        .handle_stream(id, &bytes, &mut scratch)
        .expect("iterator");
      if !drop_only {
        assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
        assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
      }
    }
    assert!(h.client.is_failed());
    assert_eq!(
      h.client.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecompressionFailed))
    );
    assert!(h.client.poll_transmit().is_none());
  }

  // Case 2: final response after 100 interim with `:status: 200`, `X-Bad: 1`, then
  // static index 99.
  let bad_after_interim = interim_then_malformed_interim(&[
    0x00, 0x00, // prefix
    0xd9, // :status: 200
    0x25, b'X', b'-', b'B', b'a', b'd', 0x01, b'1', // HTTP MessageError
    0xff, 0x24, // QPACK BadStaticIndex
  ]);
  for drop_only in [false, true] {
    let mut h = general_client_after_open(id);
    {
      let mut frames = h
        .client
        .handle_stream(id, &bad_after_interim, &mut scratch)
        .expect("iterator");
      if !drop_only {
        assert!(matches!(
          frames.next(),
          Ok(Some(Frame::Response { interim: true, .. }))
        ));
        assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
      }
    }
    assert!(h.client.is_failed());
    assert_eq!(
      h.client.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecompressionFailed))
    );
    assert!(h.client.poll_transmit().is_none());
  }

  // Case 3: second leading section after 100 interim with non-UTF-8 field name BEFORE
  // `:status: 200` and static index 99 (exercises `response_is_interim_connection`).
  let non_utf8_then_bad_after_interim = interim_then_malformed_interim(&[
    0x00, 0x00, // prefix
    0x22, 0x80, 0xff, 0x01, b'1', // InvalidString (non-UTF-8 field name)
    0xd9, // :status: 200
    0xff, 0x24, // QPACK BadStaticIndex
  ]);
  for drop_only in [false, true] {
    let mut h = general_client_after_open(id);
    {
      let mut frames = h
        .client
        .handle_stream(id, &non_utf8_then_bad_after_interim, &mut scratch)
        .expect("iterator");
      if !drop_only {
        assert!(matches!(
          frames.next(),
          Ok(Some(Frame::Response { interim: true, .. }))
        ));
        assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
      }
    }
    assert!(h.client.is_failed());
    assert_eq!(
      h.client.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecompressionFailed))
    );
    assert!(h.client.poll_transmit().is_none());
  }
}

#[test]
fn small_scratch_never_hides_huffman_wire_error_in_same_field() {
  // Even with a 1-byte or 0-byte Huffman scratch buffer, a Huffman wire error
  // (bad padding after output space runs out, or bad padding in the Huffman value after
  // a valid Huffman name overflows scratch) must still fail the connection with
  // `QPACK_DECOMPRESSION_FAILED` across initial headers, later responses, and trailers.
  let s0 = StreamId::new(0);
  // 6 'a's + bad trailing padding `10` (`0x8e` instead of `0x8f`).
  let bad_pad_val_qpack: &[u8] = &[
    0x00, 0x00, // prefix
    0xd9, // :status: 200
    0x25, b'x', b'-', b'b', b'a', b'd', // literal raw name
    0x84, 0x18, 0xc6, 0x31, 0x8e, // Huffman value with bad padding
  ];
  // Valid Huffman name (6 'a's, overflows 1-byte scratch) + Huffman value with bad padding.
  let huff_name_bad_val_qpack: &[u8] = &[
    0x00, 0x00, // prefix
    0xd9, // :status: 200
    0x2c, 0x18, 0xc6, 0x31, 0x8f, // Huffman name (H=1, len=4)
    0x84, 0x18, 0xc6, 0x31, 0x8e, // Huffman value with bad padding
  ];

  for qpack in [bad_pad_val_qpack, huff_name_bad_val_qpack] {
    let frame = headers_frame_from_qpack(qpack);
    for drop_only in [false, true] {
      for scratch_len in [0usize, 1usize] {
        let mut scratch = std::vec![0u8; scratch_len];
        let mut c = general_client_after_peer_settings();
        c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
        assert_eq!(drain_transmits(&mut c), 1);
        {
          let mut frames = c.handle_stream(s0, &frame, &mut scratch).expect("iterator");
          if !drop_only {
            assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
          }
        }
        assert!(c.is_failed());
        assert_eq!(
          c.poll_event(),
          Some(Event::ConnError(H3Error::QpackDecompressionFailed))
        );
        assert!(c.poll_transmit().is_none());
      }
    }
  }

  // Same check in a non-first trailing HEADERS section (deferred QPACK validation).
  let bad_trailers = headers_frame_from_qpack(&[
    0x00, 0x00, // prefix
    0x2c, 0x18, 0xc6, 0x31, 0x8f, // Huffman name overflows 1-byte scratch
    0x84, 0x18, 0xc6, 0x31, 0x8e, // Huffman value with bad padding
  ]);
  for drop_only in [false, true] {
    let mut scratch = [0u8; 1];
    let (mut h, bytes) = general_client_with_trailing(s0, &bad_trailers);
    {
      let mut frames = h
        .client
        .handle_stream(s0, &bytes, &mut scratch)
        .expect("iterator");
      if !drop_only {
        assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
        assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
      }
    }
    assert!(h.client.is_failed());
    assert_eq!(
      h.client.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecompressionFailed))
    );
    assert!(h.client.poll_transmit().is_none());
  }
}

#[test]
fn overflowing_qpack_index_after_scratch_exhaustion_fails_the_connection() {
  // On a General server, in the first HEADERS section a valid Huffman value overruns a
  // 1-byte scratch, a local limit, so the scan goes on; then an indexed field line's
  // static index overflows u64. Read correctly, that is an invalid
  // static index, a connection error of type QPACK_DECOMPRESSION_FAILED (RFC 9204 §3.1),
  // and an integer past the implementation's limit is a decoding error (RFC 7541 §5.1).
  // A lossy shift read it as index 63 instead, a valid entry, which left only the local
  // limit: a stream-scoped H3_EXCESSIVE_LOAD reset, with the connection still open.
  let qpack: &[u8] = &[
    0x00, 0x00, // prefix: Required Insert Count 0, Delta Base 0
    0x26, b'x', b'-', b'l', b'o', b'n', b'g', // literal name "x-long", raw
    0x84, 0x18, 0xc6, 0x31, 0x8f, // Huffman value: six 'a's, overruns a 1-byte scratch
    0xff, // indexed field line, static, index prefix all ones (63)
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, // zero chunks, shifts 0 to 56
    0x7e, // the chunk at shift 63: only its bit 0 fits u64, and that bit is clear
  ];
  let frame = headers_frame_from_qpack(qpack);
  let id = StreamId::new(0);
  for drop_only in [false, true] {
    let mut s = general_server_handshaking_with_peer_settings();
    let mut scratch = [0u8; 1];
    {
      let mut frames = s.handle_stream(id, &frame, &mut scratch).expect("iterator");
      if !drop_only {
        assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
      }
    }
    assert!(s.is_failed(), "drop_only={drop_only}");
    let error = match s.poll_event() {
      Some(Event::ConnError(error)) => error,
      other => panic!("expected a connection error, got {other:?} (drop_only={drop_only})"),
    };
    assert_eq!(error, H3Error::QpackDecompressionFailed);
    assert_eq!(
      error.code(),
      0x0200,
      "QPACK_DECOMPRESSION_FAILED, not H3_EXCESSIVE_LOAD (0x0107)"
    );
    assert!(
      s.poll_transmit().is_none(),
      "no stream-scoped reset (drop_only={drop_only})"
    );
  }
}

#[test]
fn abandoned_general_stream_retires_on_clean_fin_when_send_closed() {
  // Dropping `Frames` containing a valid bodyless final response marks a General stream
  // abandoned; when local `finish` already closed the send half, clean peer FIN must
  // retire the entry from the store without emitting any connection event.
  let mut c = general_client_after_peer_settings();
  let s0 = StreamId::new(0);
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.finish(s0).expect("finish s0");
  assert_eq!(drain_transmits(&mut c), 2);
  let resp = request_headers_frame(&RESPONSE[..]);
  let mut scratch = std::vec![0u8; 512];
  {
    let _frames = c.handle_stream(s0, &resp, &mut scratch).expect("iterator");
  }
  let _ = c.handle_stream_fin(s0);
  assert!(!c.is_failed());
  assert_eq!(c.poll_event(), None);
  assert!(c.poll_transmit().is_none());
  assert!(
    c.stream_is_gone(s0),
    "abandoned General stream must retire once both halves are cleanly closed"
  );
}

#[test]
fn repeated_open_request_rejected_while_pending_reset_is_queued() {
  // After a FIN-triggered incomplete-response reset (which asks for no `STOP_SENDING`
  // because peer FIN already arrived, and uses `H3_MESSAGE_ERROR` on a General client per
  // RFC 9114 §8.1), repeating `open_request` on the same ID before polling the queued
  // `RESET_STREAM` must be rejected with `StreamCreation` so fresh HEADERS are never
  // enqueued behind the pending abort.
  let mut c = general_client_after_peer_settings();
  let s0 = StreamId::new(0);
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  let _ = c.handle_stream_fin(s0);
  assert_eq!(
    c.open_request(s0, &GET_REQUEST[..]),
    Err(Error::Protocol(H3Error::StreamCreation))
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::MessageError.code()
    })
  );
  assert!(
    c.poll_transmit().is_none(),
    "no fresh HEADERS may follow the queued reset"
  );
}

#[test]
fn client_decoder_limit_after_finish_emits_reset_and_stop_sending() {
  // When a General client has already finished its request and a response hits a local
  // decoder limit during drop-drain, aborting both directions (`RESET_STREAM` then
  // `STOP_SENDING`) stops the server's open response stream (RFC 9114 §4.1.1); a peer
  // FIN before polling suppresses `STOP_SENDING`.
  // Huffman-coded `etag: "000000"` (6 decoded bytes: 6 * 5-bit `00000` + `11`
  // padding) exceeds the 4-byte decode scratch (`QpackError::Buffer` ->
  // `H3Error::ExcessiveLoad`), exercising a local decoder limit after client FIN.
  let oversized_huff_resp = headers_frame_from_qpack(&[
    0x00, 0x00, 0xd9, 0x24, b'e', b't', b'a', b'g', 0x84, 0x00, 0x00, 0x00, 0x03,
  ]);
  let mut scratch = std::vec![0u8; 4];
  let s0 = StreamId::new(0);

  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.finish(s0).expect("finish s0");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let _frames = c
      .handle_stream(s0, &oversized_huff_resp, &mut scratch)
      .expect("iterator");
  }
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: s0,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert!(c.poll_transmit().is_none());

  // Sibling: peer FIN before polling suppresses `StopSending`.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.finish(s0).expect("finish s0");
  assert_eq!(drain_transmits(&mut c), 2);
  {
    let _frames = c
      .handle_stream(s0, &oversized_huff_resp, &mut scratch)
      .expect("iterator");
  }
  let _ = c.handle_stream_fin(s0);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::ExcessiveLoad.code()
    })
  );
  assert!(c.poll_transmit().is_none());
}

#[test]
fn qpack_stream_cancellation_survives_goaway_and_rejects_invalid_decoder_instructions() {
  // RFC 9204 §2.2.2.2 / §4.4.2: a peer that resets a request (e.g. after receiving our
  // GOAWAY rejection) may legitimately send `Stream Cancellation` (`01xxxxxx` + 6-bit
  // prefixed stream ID) on its QPACK decoder stream even with dynamic table capacity 0.
  // Accepted lower-ID requests must complete normally while non-cancellation decoder
  // instructions and invalid stream IDs remain `QPACK_DECODER_STREAM_ERROR`.
  let (mut s, _control, accepted) = server_ready_for_response_data();
  assert_eq!(s.goaway(), Ok(Some(4)));
  assert_eq!(drain_transmits(&mut s), 1, "GOAWAY drained");
  let rejected = StreamId::new(4);
  s.provide_stream(StreamRole::Request, rejected);
  assert_eq!(
    drain_transmits(&mut s),
    2,
    "ResetStream + StopSending drained"
  );

  let dec_id = StreamId::new(10);
  let mut sc = [0u8; 64];
  // Classify QpackDecIn (`0x03`), single-byte Stream Cancellation(4) (`0x44`), and the
  // leading byte of a multi-byte Stream Cancellation(64) (`0x7f`).
  {
    let mut frames = s
      .handle_stream(dec_id, &[0x03, 0x44, 0x7f], &mut sc)
      .expect("valid Stream Cancellation must not fail connection");
    assert!(frames.next().expect("no frames").is_none());
  }
  // Finish split Stream Cancellation(64) (`0x01`), then max 62-bit stream ID (2^62 - 1).
  let max_id_cancel: &[u8] = &[
    0x01, 0x7f, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
  ];
  {
    let mut frames = s
      .handle_stream(dec_id, max_id_cancel, &mut sc)
      .expect("split and max-62-bit Stream Cancellation must succeed");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(!s.is_failed());
  assert_eq!(s.poll_event(), None);
  // Accepted lower-ID stream 0 continues and finishes cleanly.
  s.send_data_on(accepted, bytes::Bytes::from_static(b"ok"))
    .expect("accepted stream still writable");
  s.finish(accepted).expect("finish accepted stream");
  assert_eq!(drain_transmits(&mut s), 2);

  // Invalid decoder-stream instructions remain QPACK_DECODER_STREAM_ERROR.
  let invalid_inputs: &[&[u8]] = &[
    &[0x03, 0x80], // Section Acknowledgment
    &[0x03, 0x00], // Insert Count Increment(0)
    &[0x03, 0x01], // Insert Count Increment(1)
    &[
      0x03, 0x7f, 0xc1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
    ], // stream ID == 2^62 (overflows 62-bit QUIC stream ID)
    &[
      0x03, 0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
    ], // nonzero chunk at shift 63 (overflows u64 / 62-bit stream ID)
    &[
      0x03, 0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
    ], // overlong continuation
  ];
  for &wire in invalid_inputs {
    let mut c = Connection::<Client>::new(Limits::new());
    assert_eq!(
      c.handle_stream(StreamId::new(11), wire, &mut sc).err(),
      Some(Error::Protocol(H3Error::QpackDecoderStreamError))
    );
    assert!(c.is_failed());
    assert_eq!(
      c.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecoderStreamError))
    );
  }
}

#[test]
fn dropped_general_final_response_skips_legal_data_and_catches_malformed_trailers() {
  // On a General client, dropping `Frames` over `[200 OK][DATA][malformed QPACK trailers]`
  // must recognize legal body DATA via `final_response_seen` (not misclassify it as
  // `H3_MESSAGE_ERROR` and halt the drain) so the trailing QPACK error still fails the
  // connection identically to live iteration.
  let s0 = StreamId::new(0);
  let mut wire = request_headers_frame(&RESPONSE[..]);
  wire.extend_from_slice(&data_frame(b"body"));
  wire.extend_from_slice(&headers_frame_from_qpack(&[0x00, 0x00, 0xff, 0x24]));
  let mut scratch = std::vec![0u8; 512];

  // Live iteration path.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let mut frames = c.handle_stream(s0, &wire, &mut scratch).expect("iterator");
    assert!(matches!(
      frames.next(),
      Ok(Some(Frame::Response { interim: false, .. }))
    ));
    assert!(matches!(frames.next(), Ok(Some(Frame::Data(d))) if d.payload() == b"body"));
    assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
  }
  assert!(c.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );

  // Drop-drain path: must match live iteration exactly.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let _frames = c.handle_stream(s0, &wire, &mut scratch).expect("iterator");
  }
  assert!(c.is_failed());
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );

  // Valid `[200 OK][DATA]` dropped stays healthy (no spurious `H3_MESSAGE_ERROR` reset).
  let mut valid_wire = request_headers_frame(&RESPONSE[..]);
  valid_wire.extend_from_slice(&data_frame(b"body"));
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  {
    let _frames = c
      .handle_stream(s0, &valid_wire, &mut scratch)
      .expect("iterator");
  }
  assert!(!c.is_failed());
  assert_eq!(c.poll_event(), None);
  assert!(c.poll_transmit().is_none());
}

#[test]
fn explicit_general_reset_emits_stop_sending_when_peer_open_and_suppresses_on_close() {
  // RFC 9114 §4.1.1: cancelling a stream whose peer send half is still open emits
  // `RESET_STREAM` followed by `STOP_SENDING`; a peer FIN arriving before `STOP_SENDING`
  // is polled suppresses it.
  let s0 = StreamId::new(0);
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.finish(s0).expect("finish s0");
  assert_eq!(drain_transmits(&mut c), 2);
  c.reset_stream(s0, H3Error::RequestCancelled.code());
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: s0,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert!(c.poll_transmit().is_none());

  // Sibling: peer FIN after `ResetStream` suppresses `StopSending`.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  c.reset_stream(s0, H3Error::RequestCancelled.code());
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::RequestCancelled.code()
    })
  );
  let _ = c.handle_stream_fin(s0);
  assert!(c.poll_transmit().is_none());
}

#[test]
fn abandoned_unobserved_general_server_request_retires_on_clean_fin() {
  // Dropping request HEADERS before observation leaves a General server stream in
  // `Idle` and unobserved (never delivered to the application). Clean peer FIN must
  // reject the response half with `H3_REQUEST_REJECTED` (safe retry per RFC 9114
  // §4.1.1) and release the slot, with no `STOP_SENDING`.
  let mut s = general_server_handshaking_with_peer_settings();
  let s0 = StreamId::new(0);
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut scratch = std::vec![0u8; 512];
  s.provide_stream(StreamRole::Request, s0);
  {
    let _frames = s.handle_stream(s0, &get, &mut scratch).expect("iterator");
  }
  let _ = s.handle_stream_fin(s0);
  assert!(!s.is_failed());
  assert_eq!(s.poll_event(), None);
  assert!(
    s.stream_is_gone(s0),
    "unobserved abandoned General server request must release its slot on clean FIN"
  );
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::RequestRejected.code()
    })
  );
  assert!(s.poll_transmit().is_none());
}

#[test]
fn tunnel_reset_after_peer_reset_emits_only_reset_stream() {
  // After peer `RESET_STREAM` on a Tunnel stream (both live and abandoned), the peer's
  // sending half is already closed (RFC 9000 §3.5). A later explicit `reset_stream`
  // must emit only the local `RESET_STREAM` — no obsolete `STOP_SENDING`.
  let req_id = StreamId::new(0);
  let get_connect = request_headers_frame(&CONNECT_REQUEST[..]);
  let mut scratch = std::vec![0u8; 512];

  // Case 1: live observed tunnel stream receives peer RESET_STREAM, then local reset.
  let mut s = server_handshaking_with_peer_settings();
  s.provide_stream(StreamRole::Request, req_id);
  {
    let mut frames = s
      .handle_stream(req_id, &get_connect, &mut scratch)
      .expect("iterator");
    while frames.next().expect("frame").is_some() {}
  }
  s.handle_stream_reset(req_id, H3Error::RequestCancelled.code());
  assert_eq!(
    s.poll_event(),
    Some(Event::Reset(H3Error::RequestCancelled.code()))
  );
  s.reset_stream(req_id, H3Error::RequestCancelled.code());
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: req_id,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert!(
    s.poll_transmit().is_none(),
    "no obsolete STOP_SENDING after peer RESET_STREAM on live tunnel"
  );

  // Case 2: abandoned unobserved tunnel stream receives peer RESET_STREAM, then local reset.
  let mut s = server_handshaking_with_peer_settings();
  s.provide_stream(StreamRole::Request, req_id);
  {
    let _frames = s
      .handle_stream(req_id, &get_connect, &mut scratch)
      .expect("iterator");
  }
  s.handle_stream_reset(req_id, H3Error::RequestCancelled.code());
  assert_eq!(s.poll_event(), None);
  s.reset_stream(req_id, H3Error::RequestCancelled.code());
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: req_id,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert!(
    s.poll_transmit().is_none(),
    "no obsolete STOP_SENDING after peer RESET_STREAM on abandoned tunnel"
  );
}

#[test]
fn general_client_peer_reset_purges_upload_and_resets_unfinished_send_half() {
  // When a General client's upload is still open (or has queued upload DATA/FIN) and the
  // server resets the response stream with `H3_REQUEST_REJECTED` (e.g. during GOAWAY
  // when a required abort displaced `STOP_SENDING`), the client must purge queued upload
  // DATA and emit `RESET_STREAM(H3_REQUEST_CANCELLED)` without `STOP_SENDING` so the
  // upload terminates cleanly without blocking sibling streams.
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);

  // Case 1: unfinished upload with queued DATA + sibling stream DATA queued behind it.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  c.send_data_on(s4, bytes::Bytes::from_static(b"rejected-upload"))
    .expect("queue s4 upload");
  c.send_data_on(s0, bytes::Bytes::from_static(b"sibling-upload"))
    .expect("queue s0 upload");
  c.handle_stream_reset(s4, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(s4));
  assert!(!c.stream_is_gone(s0));
  assert_eq!(
    c.open_request(s4, &GET_REQUEST[..]),
    Err(Error::Protocol(H3Error::StreamCreation)),
    "parked cancel id stays fenced against reuse until its reset drains"
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(s0)),
    "purged s4 upload DATA must not transmit or block sibling s0"
  );
  assert!(c.poll_transmit().is_none());

  // Case 2: `finish(s4)` was already sent on the wire -> no spurious reset.
  let mut c = general_client_after_peer_settings();
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  c.finish(s4).expect("finish s4");
  assert_eq!(drain_transmits(&mut c), 2);
  c.handle_stream_reset(s4, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(s4));
  assert!(
    c.poll_transmit().is_none(),
    "already-flushed FIN needs no extra RESET_STREAM"
  );

  // Case 3: `finish(s4)` was queued in `tx` but NOT yet polled -> purged and replaced by
  // `RESET_STREAM(H3_REQUEST_CANCELLED)` so the upload still terminates cleanly.
  let mut c = general_client_after_peer_settings();
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 1);
  c.send_data_on(s4, bytes::Bytes::from_static(b"queued-body"))
    .expect("queue body");
  c.finish(s4).expect("queue fin");
  c.handle_stream_reset(s4, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(s4));
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert!(c.poll_transmit().is_none());

  // Case 4: GOAWAY burst rejecting more than there are places for aborts concurrent uploads before
  // `poll_transmit` must neither fail the connection nor strand the overflow uploads,
  // while leaving accepted sibling `s0` below GOAWAY intact.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  let rejected_ids = [
    StreamId::new(4),
    StreamId::new(8),
    StreamId::new(12),
    StreamId::new(16),
    StreamId::new(20),
    StreamId::new(24),
  ];
  for id in rejected_ids {
    c.open_request(id, &GET_REQUEST[..]).expect("open");
    assert_eq!(drain_transmits(&mut c), 1);
  }
  c.send_data_on(
    rejected_ids[5],
    bytes::Bytes::from_static(b"overflow-upload"),
  )
  .expect("queue overflow upload");
  c.send_data_on(s0, bytes::Bytes::from_static(b"surviving-sibling"))
    .expect("queue sibling upload");
  assert_eq!(feed_control(&mut c, &goaway_frame(4)), Ok(()));
  for id in rejected_ids {
    c.handle_stream_reset(id, H3Error::RequestRejected.code());
  }
  assert!(
    !c.is_failed(),
    "a burst of more peer resets than there are places must not fail closed"
  );
  // Parked cancellations stay accounted in `streams` until drained, while send/close
  // APIs treat them as closed and GOAWAY refuses new opens.
  let overflow = rejected_ids[5];
  for id in rejected_ids {
    assert!(
      c.stream_is_gone(id),
      "stream {} closed immediately",
      id.get()
    );
  }
  assert_eq!(
    c.send_data_on(overflow, bytes::Bytes::from_static(b"late")),
    Err(Error::Closed)
  );
  assert_eq!(c.finish(overflow), Err(Error::Closed));
  assert_eq!(
    c.open_request(overflow, &GET_REQUEST[..]),
    Err(Error::GoingAway),
    "GOAWAY refuses any new open_request"
  );
  c.reset_stream(overflow, H3Error::ExcessiveLoad.code());
  let _ = c.handle_stream_fin(overflow);
  let mut reset_out = Vec::new();
  let mut sibling_seen = false;
  while let Some(t) = c.poll_transmit() {
    match t.kind() {
      StreamKind::ResetStream { id, code } => {
        assert_eq!(code, H3Error::RequestCancelled.code());
        reset_out.push(id);
      }
      StreamKind::Existing(id) if id == s0 => sibling_seen = true,
      other => panic!("unexpected transmit: {other:?}"),
    }
  }
  assert_eq!(
    reset_out, rejected_ids,
    "all 6 cancellations must drain in strict FIFO arrival order"
  );
  assert_eq!(
    c.streams.len(),
    1,
    "draining frees every parked slot, leaving only surviving s0"
  );
  assert!(sibling_seen, "surviving sibling s0 DATA must transmit");
  for id in rejected_ids {
    assert!(c.stream_is_gone(id), "stream {} retired", id.get());
  }
  assert!(!c.stream_is_gone(s0));
  assert!(!c.is_failed());

  // Case 5: zero-byte FIN polled and completed via `consume_transmit(0)` before a peer
  // reset arrives (no intervening `poll_transmit`) must NOT emit a spurious
  // `RESET_STREAM(H3_REQUEST_CANCELLED)`.
  let mut c = general_client_after_peer_settings();
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 1);
  c.finish(s4).expect("finish s4");
  {
    let t = c.poll_transmit().expect("FIN offered");
    assert_eq!(t.kind(), StreamKind::Existing(s4));
    assert!(t.fin() && t.is_empty());
  }
  c.consume_transmit(0);
  c.handle_stream_reset(s4, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(s4));
  assert!(
    c.poll_transmit().is_none(),
    "explicitly completed held FIN must not schedule RESET_STREAM"
  );

  // Completed DATA at ring front followed by an unpolled FIN STILL cancels the upload.
  let mut c = general_client_after_peer_settings();
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 1);
  c.send_data_on(s4, bytes::Bytes::from_static(b"body"))
    .expect("queue body");
  c.finish(s4).expect("queue fin");
  let data_len = {
    let t = c.poll_transmit().expect("DATA offered");
    assert_eq!(t.kind(), StreamKind::Existing(s4));
    assert!(!t.fin());
    t.len()
  };
  c.consume_transmit(data_len);
  c.handle_stream_reset(s4, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(s4));
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert!(c.poll_transmit().is_none());

  // Case 6: callback-order invariance for 4 peer cancellations + 1 application
  // `reset_stream`, plus strict FIFO & 1:1 fair alternation so steady new arrivals
  // never starve an older cancellation.
  for peer_first in [true, false] {
    let mut c = general_client_after_peer_settings();
    let app_id = StreamId::new(0);
    let peer_ids = [
      StreamId::new(4),
      StreamId::new(8),
      StreamId::new(12),
      StreamId::new(16),
    ];
    for id in core::iter::once(app_id).chain(peer_ids) {
      c.open_request(id, &GET_REQUEST[..]).expect("open");
      assert_eq!(drain_transmits(&mut c), 1);
    }
    if peer_first {
      for id in peer_ids {
        c.handle_stream_reset(id, H3Error::RequestRejected.code());
      }
      c.reset_stream(app_id, H3Error::ExcessiveLoad.code());
    } else {
      c.reset_stream(app_id, H3Error::ExcessiveLoad.code());
      for id in peer_ids {
        c.handle_stream_reset(id, H3Error::RequestRejected.code());
      }
    }
    assert!(
      !c.is_failed(),
      "4 peer cancellations + 1 reset_stream must survive (peer_first={peer_first})"
    );
    let mut seen_resets = Vec::new();
    let mut seen_stops = Vec::new();
    while let Some(t) = c.poll_transmit() {
      match t.kind() {
        StreamKind::ResetStream { id, .. } => seen_resets.push(id),
        StreamKind::StopSending { id, .. } => seen_stops.push(id),
        other => panic!("unexpected transmit: {other:?}"),
      }
    }
    seen_resets.sort_by_key(|id| id.get());
    assert_eq!(
      seen_resets,
      std::vec![
        StreamId::new(0),
        StreamId::new(4),
        StreamId::new(8),
        StreamId::new(12),
        StreamId::new(16)
      ]
    );
    assert_eq!(seen_stops, std::vec![app_id]);
  }

  // Steady arrival of new peer cancellations + inline resets never starves an older
  // peer cancellation: older FIFO entries always emit in bounded polls.
  let mut c = general_client_after_peer_settings();
  let streams = [
    StreamId::new(0),
    StreamId::new(4),
    StreamId::new(8),
    StreamId::new(12),
    StreamId::new(16),
    StreamId::new(20),
  ];
  for id in streams {
    c.open_request(id, &GET_REQUEST[..]).expect("open");
    assert_eq!(drain_transmits(&mut c), 1);
  }
  c.handle_stream_reset(streams[0], H3Error::RequestRejected.code());
  c.handle_stream_reset(streams[1], H3Error::RequestRejected.code());
  c.reset_stream(streams[2], H3Error::ExcessiveLoad.code());
  let mut emitted = Vec::new();
  // Poll once, inject a new peer cancellation; repeat — older `streams[0]` and
  // `streams[1]` must emit ahead of newer arrivals `streams[3]` and `streams[4]`.
  for next_peer in [streams[3], streams[4], streams[5]] {
    if let Some(t) = c.poll_transmit() {
      emitted.push(t.kind());
    }
    c.handle_stream_reset(next_peer, H3Error::RequestRejected.code());
  }
  while let Some(t) = c.poll_transmit() {
    emitted.push(t.kind());
  }
  let peer_order: Vec<StreamId> = emitted
    .iter()
    .filter_map(|k| match *k {
      StreamKind::ResetStream { id, code } if code == H3Error::RequestCancelled.code() => Some(id),
      _ => None,
    })
    .collect();
  assert_eq!(
    peer_order,
    std::vec![streams[0], streams[1], streams[3], streams[4], streams[5]],
    "peer cancellations must drain in strict FIFO arrival order without starvation"
  );
  assert!(
    emitted.contains(&StreamKind::ResetStream {
      id: streams[2],
      code: H3Error::ExcessiveLoad.code()
    }),
    "inline application reset must also emit"
  );
  assert!(!c.is_failed());
}

#[test]
fn general_server_peer_reset_preserves_early_response_and_cancels_abandoned_response() {
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut scratch = [0u8; 512];
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);

  // Case A: client stops upload with `H3_NO_ERROR` (0x0100) while response DATA is
  // partially written and FIN is queued -> preserve remaining DATA and FIN (no reset).
  let mut s = general_server_handshaking_with_peer_settings();
  s.provide_stream(StreamRole::Request, s0);
  {
    let mut frames = s.handle_stream(s0, &get, &mut scratch).expect("frames");
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }
  s.send_response(s0, &RESPONSE[..], true)
    .expect("send response");
  s.send_data_on(s0, bytes::Bytes::from_static(b"early-response"))
    .expect("queue data");
  s.finish(s0).expect("queue fin");
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(s0))
  );
  let data_len = {
    let t = s.poll_transmit().expect("DATA");
    assert_eq!(t.kind(), StreamKind::Existing(s0));
    assert!(!t.fin());
    t.len()
  };
  s.consume_transmit(2);
  s.handle_stream_reset(s0, 0x0100);
  assert!(
    s.stream_is_gone(s0),
    "Closed response retires on H3_NO_ERROR"
  );
  {
    let t = s.poll_transmit().expect("remaining response DATA");
    assert_eq!(t.kind(), StreamKind::Existing(s0));
    assert_eq!(t.len(), data_len - 2);
    assert!(!t.fin());
  }
  {
    let t = s.poll_transmit().expect("queued response FIN");
    assert_eq!(t.kind(), StreamKind::Existing(s0));
    assert!(t.fin() && t.is_empty());
  }
  assert!(s.poll_transmit().is_none());

  // Case B: client stops upload with `H3_NO_ERROR` before `finish(s0)` -> retain entry
  // so server can finish sending response body and FIN cleanly.
  let mut s = general_server_handshaking_with_peer_settings();
  s.provide_stream(StreamRole::Request, s0);
  {
    let mut frames = s.handle_stream(s0, &get, &mut scratch).expect("frames");
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }
  s.send_response(s0, &RESPONSE[..], true)
    .expect("send response");
  assert_eq!(drain_transmits(&mut s), 1);
  s.handle_stream_reset(s0, 0x0100);
  assert!(
    !s.stream_is_gone(s0),
    "entry retained while response half is open"
  );
  let _ = s.handle_stream_fin(s0);
  s.send_data_on(s0, bytes::Bytes::from_static(b"tail"))
    .expect("response body still allowed");
  s.finish(s0).expect("finish allowed and retires stream");
  assert!(s.stream_is_gone(s0));
  {
    let t = s.poll_transmit().expect("tail DATA");
    assert_eq!(t.kind(), StreamKind::Existing(s0));
    assert!(!t.fin());
  }
  {
    let t = s.poll_transmit().expect("response FIN");
    assert_eq!(t.kind(), StreamKind::Existing(s0));
    assert!(t.fin() && t.is_empty());
  }
  assert!(s.poll_transmit().is_none());

  // Case C: client aborts with `H3_REQUEST_CANCELLED` while response DATA is partially
  // written and FIN is queued -> purge remaining DATA+FIN and emit response-side
  // `RESET_STREAM(H3_REQUEST_CANCELLED)` without blocking sibling stream `s0`.
  let mut s = general_server_handshaking_with_peer_settings();
  for id in [s0, s4] {
    s.provide_stream(StreamRole::Request, id);
    {
      let mut frames = s.handle_stream(id, &get, &mut scratch).expect("frames");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    }
    s.send_response(id, &RESPONSE[..], true)
      .expect("send response");
  }
  assert_eq!(drain_transmits(&mut s), 2);
  s.send_data_on(s4, bytes::Bytes::from_static(b"aborted-response"))
    .expect("queue s4 data");
  s.finish(s4).expect("queue s4 fin");
  s.send_data_on(s0, bytes::Bytes::from_static(b"sibling-response"))
    .expect("queue s0 data");
  {
    let t = s.poll_transmit().expect("s4 DATA");
    assert_eq!(t.kind(), StreamKind::Existing(s4));
  }
  s.consume_transmit(2);
  s.handle_stream_reset(s4, H3Error::RequestCancelled.code());
  assert!(s.stream_is_gone(s4));
  assert!(!s.stream_is_gone(s0));
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(s0))
  );
  assert!(s.poll_transmit().is_none());

  // Case D: burst of more client aborts than there are places before `poll_transmit` emits every
  // response-side reset without failing the connection or delaying sibling `s0`.
  let mut s = general_server_handshaking_with_peer_settings();
  let aborted = [
    StreamId::new(4),
    StreamId::new(8),
    StreamId::new(12),
    StreamId::new(16),
    StreamId::new(20),
    StreamId::new(24),
  ];
  for id in core::iter::once(s0).chain(aborted) {
    s.provide_stream(StreamRole::Request, id);
    {
      let mut frames = s.handle_stream(id, &get, &mut scratch).expect("frames");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    }
    s.send_response(id, &RESPONSE[..], true)
      .expect("send response");
    assert_eq!(drain_transmits(&mut s), 1);
  }
  s.send_data_on(aborted[5], bytes::Bytes::from_static(b"aborted-tail"))
    .expect("queue aborted tail");
  s.send_data_on(s0, bytes::Bytes::from_static(b"sibling-ok"))
    .expect("queue sibling");
  for id in aborted {
    s.handle_stream_reset(id, H3Error::RequestCancelled.code());
    assert!(
      s.stream_is_gone(id),
      "stream {} freed immediately",
      id.get()
    );
  }
  assert!(!s.is_failed());
  let mut resets = Vec::new();
  let mut sibling_seen = false;
  while let Some(t) = s.poll_transmit() {
    match t.kind() {
      StreamKind::ResetStream { id, code } => {
        assert_eq!(code, H3Error::RequestCancelled.code());
        resets.push(id);
      }
      StreamKind::Existing(id) if id == s0 => sibling_seen = true,
      other => panic!("unexpected transmit: {other:?}"),
    }
  }
  resets.sort_by_key(|id| id.get());
  assert_eq!(resets, aborted);
  assert!(sibling_seen);
  assert!(!s.is_failed());

  // Case E: reserved/GREASE, unknown, server-only (including unsolicited
  // `H3_REQUEST_REJECTED`, `H3_REQUEST_INCOMPLETE`, `H3_VERSION_FALLBACK`), CONNECT-only
  // (`H3_CONNECT_ERROR`), and connection-only framing/control/QPACK reset codes are all
  // equivalent to `H3_NO_ERROR` per RFC 9114 §§4.1.1, 8–8.1 and must preserve queued
  // response DATA and FIN identically to literal 0x0100.
  for code in [
    0x21u64,
    0x40,
    0x9999,
    H3Error::RequestRejected.code(),
    H3Error::RequestIncomplete.code(),
    0x010f,
    0x0110,
    H3Error::FrameUnexpected.code(),
    H3Error::FrameError.code(),
    H3Error::SettingsError.code(),
    H3Error::QpackDecompressionFailed.code(),
  ] {
    let mut s = general_server_handshaking_with_peer_settings();
    s.provide_stream(StreamRole::Request, s0);
    {
      let mut frames = s.handle_stream(s0, &get, &mut scratch).expect("frames");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    }
    s.send_response(s0, &RESPONSE[..], true)
      .expect("send response");
    s.send_data_on(s0, bytes::Bytes::from_static(b"early-response"))
      .expect("queue data");
    s.finish(s0).expect("queue fin");
    assert_eq!(
      s.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::Existing(s0))
    );
    let data_len = {
      let t = s.poll_transmit().expect("DATA");
      assert_eq!(t.kind(), StreamKind::Existing(s0));
      assert!(!t.fin());
      t.len()
    };
    s.consume_transmit(2);
    s.handle_stream_reset(s0, code);
    assert!(s.stream_is_gone(s0));
    {
      let t = s.poll_transmit().expect("remaining response DATA");
      assert_eq!(t.kind(), StreamKind::Existing(s0));
      assert_eq!(t.len(), data_len - 2);
      assert!(!t.fin());
    }
    {
      let t = s.poll_transmit().expect("queued response FIN");
      assert_eq!(t.kind(), StreamKind::Existing(s0));
      assert!(t.fin() && t.is_empty());
    }
    assert!(s.poll_transmit().is_none());
  }
}

#[test]
fn pending_resets_displacement_preserves_required_fifo() {
  // When `PendingResets` is full (`[BE(12), REQ(0), BE(16), BE(20)]`) and a newer
  // required reset `REQ(4)` displaces `BE(12)` at slot 0, the displaced slot must be
  // compacted and `REQ(4)` appended at the tail so `REQ(0)` still emits ahead of `REQ(4)`.
  let mut s = general_server_handshaking_with_peer_settings();
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);
  s.provide_stream(StreamRole::Request, s0);
  s.provide_stream(StreamRole::Request, s4);
  assert_eq!(s.goaway(), Ok(Some(8)));
  drain_transmits(&mut s);

  // Fill slots: [BE(8), REQ(0), BE(12), BE(16)].
  s.provide_stream(StreamRole::Request, StreamId::new(8));
  s.reset_stream(s0, H3Error::ExcessiveLoad.code());
  s.provide_stream(StreamRole::Request, StreamId::new(12));
  s.provide_stream(StreamRole::Request, StreamId::new(16));
  // Displace BE(8) with newer REQ(4).
  s.reset_stream(s4, H3Error::MessageError.code());
  assert!(!s.is_failed());

  let mut required_resets = Vec::new();
  while let Some(t) = s.poll_transmit() {
    if let StreamKind::ResetStream { id, code } = t.kind()
      && (id == s0 || id == s4)
    {
      required_resets.push((id, code));
    }
  }
  assert_eq!(
    required_resets,
    std::vec![
      (s0, H3Error::ExcessiveLoad.code()),
      (s4, H3Error::MessageError.code()),
    ],
    "older required reset s0 must emit before newer s4 after displacing an earlier rejection"
  );
}

#[test]
fn open_with_returns_would_block_while_goaway_withdrawal_is_deferred() {
  // While an unbound zero-progress `OpenRequest` sits in its deferred-withdrawal window
  // during shutdown (after `poll_transmit` + GOAWAY, before the next `poll_transmit` or
  // late `provide_stream`), a repeat `open_with` must return `WouldBlock` rather than
  // falsely claiming `Ok(())`.
  // Path A: `consume_transmit(0)` + next `poll_transmit` withdraws it -> `GoingAway`.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenRequest)
  );
  c.consume_transmit(0);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::WouldBlock),
    "deferred withdrawal window must not falsely return Ok(())"
  );
  assert!(c.poll_transmit().is_none(), "withdrawn on next poll");
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Err(Error::GoingAway),
    "once withdrawn, open_with definitively returns GoingAway"
  );

  // Path B: driver binds the stream via `provide_stream` before `poll_transmit` ->
  // `open_with` preserves idempotent `Ok(())` and HEADERS transmit on `Existing(id)`.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenRequest)
  );
  c.consume_transmit(0);
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::WouldBlock));
  let req_id = StreamId::new(0);
  c.provide_stream(StreamRole::Request, req_id);
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Ok(()),
    "once bound, repeat open_with preserves idempotent success"
  );
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(req_id))
  );

  // Path C: no `consume_transmit(0)` -> next `poll_transmit` implicitly acknowledges the
  // `OpenRequest` (not withdrawn), so `open_with` returns idempotent `Ok(())`.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenRequest)
  );
  assert_eq!(feed_control(&mut c, &goaway_frame(0)), Ok(()));
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::WouldBlock));
  assert!(c.poll_transmit().is_none(), "implicitly acknowledged");
  assert_eq!(
    c.open_with(&CONNECT_REQUEST[..]),
    Ok(()),
    "implicitly acknowledged OpenRequest keeps idempotent Ok(())"
  );

  // Path D: local `goaway()` enters the same deferred-withdrawal window.
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  c.open_with(&CONNECT_REQUEST[..]).expect("open_with");
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::OpenRequest)
  );
  c.consume_transmit(0);
  assert_eq!(c.goaway(), Ok(Some(0)));
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::WouldBlock));
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::Existing(StreamId::new(2))),
    "GOAWAY transmits while OpenRequest is withdrawn"
  );
  assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::GoingAway));
}

#[test]
fn required_resets_and_peer_cancels_do_not_starve_goaway_or_sibling_data() {
  // Sustained peer cancellations and inline required resets (plus a queued best-effort
  // GOAWAY rejection) must yield a turn to ready GOAWAY and sibling response DATA after
  // `RESET_SIGNAL_BURST` signals, without letting best-effort rejections steal the
  // yielded turn or breaking FIFO / 1:1 alternation.
  let (mut s, control, accepted) = server_ready_for_response_data();
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut scratch = std::vec![0u8; 512];
  let app_id = StreamId::new(4);
  let peer_ids = [
    StreamId::new(8),
    StreamId::new(12),
    StreamId::new(16),
    StreamId::new(20),
    StreamId::new(24),
  ];
  for id in core::iter::once(app_id).chain(peer_ids) {
    s.provide_stream(StreamRole::Request, id);
    {
      let mut frames = s.handle_stream(id, &get, &mut scratch).expect("request");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    }
    s.send_response(id, &RESPONSE[..], true)
      .expect("final response");
    assert_eq!(drain_transmits(&mut s), 1);
  }
  s.send_data_on(accepted, bytes::Bytes::from_static(b"must progress"))
    .expect("queue sibling DATA");
  assert_eq!(s.goaway(), Ok(Some(28)));
  let late = StreamId::new(28);
  s.provide_stream(StreamRole::Request, late);

  s.reset_stream(app_id, H3Error::ExcessiveLoad.code());
  s.handle_stream_reset(peer_ids[0], H3Error::RequestCancelled.code());
  s.handle_stream_reset(peer_ids[1], H3Error::RequestCancelled.code());

  let mut emitted = Vec::new();
  for (step, next_peer) in [
    (1usize, Some(peer_ids[2])),
    (2, Some(peer_ids[3])),
    (3, Some(peer_ids[4])),
    (4, None),
    (5, None),
    (6, None),
  ] {
    let kind = s.poll_transmit().expect("work remains").kind();
    emitted.push((step, kind));
    if let Some(pid) = next_peer {
      s.handle_stream_reset(pid, H3Error::RequestCancelled.code());
    }
  }
  assert_eq!(
    emitted,
    std::vec![
      (
        1,
        StreamKind::ResetStream {
          id: app_id,
          code: H3Error::ExcessiveLoad.code()
        }
      ),
      (
        2,
        StreamKind::ResetStream {
          id: peer_ids[0],
          code: H3Error::RequestCancelled.code()
        }
      ),
      (3, StreamKind::Existing(control)),
      (
        4,
        StreamKind::StopSending {
          id: app_id,
          code: H3Error::ExcessiveLoad.code()
        }
      ),
      (
        5,
        StreamKind::ResetStream {
          id: peer_ids[1],
          code: H3Error::RequestCancelled.code()
        }
      ),
      (6, StreamKind::Existing(accepted)),
    ],
    "GOAWAY must emit at step 3 and sibling DATA at step 6 despite ongoing required resets"
  );
  let mut tail = Vec::new();
  while let Some(t) = s.poll_transmit() {
    tail.push(t.kind());
  }
  assert_eq!(
    tail,
    std::vec![
      StreamKind::ResetStream {
        id: peer_ids[2],
        code: H3Error::RequestCancelled.code()
      },
      StreamKind::ResetStream {
        id: peer_ids[3],
        code: H3Error::RequestCancelled.code()
      },
      StreamKind::ResetStream {
        id: peer_ids[4],
        code: H3Error::RequestCancelled.code()
      },
      StreamKind::ResetStream {
        id: late,
        code: H3Error::RequestRejected.code()
      },
      StreamKind::StopSending {
        id: late,
        code: H3Error::RequestRejected.code()
      },
    ],
    "remaining peer cancellations drain in FIFO order ahead of best-effort rejection"
  );
  assert!(!s.is_failed());
}

#[test]
fn general_client_incomplete_response_fin_emits_message_error() {
  // RFC 9114 §8.1 reserves `H3_REQUEST_INCOMPLETE` (0x010d) for servers: a General
  // client whose server closes the response stream before any final response HEADERS
  // (either before any HEADERS or after only an unpolled interim 1xx) must reset the
  // stream with `H3_MESSAGE_ERROR` (0x010e) while leaving the connection live. A General
  // server still resets incomplete requests with
  // `H3_REQUEST_INCOMPLETE`.
  let mut scratch = std::vec![0u8; 512];
  let s0 = StreamId::new(0);

  // Case 1: General client FIN before any response HEADERS.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  let _ = c.handle_stream_fin(s0);
  assert!(!c.is_failed());
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::MessageError.code()
    })
  );
  assert!(c.poll_transmit().is_none());
  assert!(c.stream_is_gone(s0));

  // Case 2: General client drops iterator over an interim 103 response, then FIN.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  let interim = request_headers_frame(&[(":status", "103")][..]);
  {
    let _frames = c
      .handle_stream(s0, &interim, &mut scratch)
      .expect("interim iterator");
  }
  let _ = c.handle_stream_fin(s0);
  assert!(!c.is_failed());
  assert_eq!(c.poll_event(), None);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::MessageError.code()
    })
  );
  assert!(c.poll_transmit().is_none());
  assert!(c.stream_is_gone(s0));

  // Case 3: General server still resets incomplete requests with `H3_REQUEST_INCOMPLETE`.
  let mut s = general_server_handshaking_with_peer_settings();
  s.provide_stream(StreamRole::Request, s0);
  let _ = s.handle_stream_fin(s0);
  assert!(!s.is_failed());
  assert_eq!(s.poll_event(), None);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::RequestIncomplete.code()
    })
  );
  assert!(s.poll_transmit().is_none());
}

#[test]
fn parked_peer_cancellations_are_bounded_independent_of_stream_credit() {
  // The store itself has no bound, so parked peer-reset cancellations must stay bounded
  // by `MAX_PENDING_PEER_CANCELS` even if QUIC returns stream credit and new streams open
  // faster than `poll_transmit` drains cancellations.
  let cap = usize::from(MAX_PENDING_PEER_CANCELS);
  let cap_u64 = u64::from(MAX_PENDING_PEER_CANCELS);

  // Up to the exact bound: survives and drains every cancellation in strict FIFO order.
  let mut s = general_server_handshaking_with_peer_settings();
  for i in 0..cap_u64 {
    let id = StreamId::new(i * 4);
    s.provide_stream(StreamRole::Request, id);
    s.handle_stream_reset(id, H3Error::RequestCancelled.code());
  }
  assert!(!s.is_failed());
  assert_eq!(s.streams.len(), cap);
  assert_eq!(s.cancel_len, MAX_PENDING_PEER_CANCELS);
  let mut drained = Vec::new();
  while let Some(t) = s.poll_transmit() {
    match t.kind() {
      StreamKind::ResetStream { id, code } => {
        assert_eq!(code, H3Error::RequestCancelled.code());
        drained.push(id);
      }
      other => panic!("unexpected transmit: {other:?}"),
    }
  }
  let expected: Vec<StreamId> = (0..cap_u64).map(|i| StreamId::new(i * 4)).collect();
  assert_eq!(drained, expected);
  assert_eq!(s.streams.len(), 0);
  assert_eq!(s.cancel_len, 0);
  assert!(!s.is_failed());

  // One past the bound: fails closed with `H3_EXCESSIVE_LOAD` without retaining the
  // overflowing slot.
  let mut s = general_server_handshaking_with_peer_settings();
  for i in 0..=cap_u64 {
    let id = StreamId::new(i * 4);
    s.provide_stream(StreamRole::Request, id);
    s.handle_stream_reset(id, H3Error::RequestCancelled.code());
  }
  assert!(s.is_failed());
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::ExcessiveLoad))
  );
  assert!(s.poll_transmit().is_none());
  assert_eq!(
    s.streams.len(),
    cap,
    "overflowing cancellation must not grow retained slots past MAX_PENDING_PEER_CANCELS"
  );
}

#[test]
fn implicitly_acked_zero_byte_fin_matches_explicit_consume_across_peer_reset() {
  // A driver that applies an already-yielded zero-byte FIN and relies on the next
  // `poll_transmit` for implicit acknowledgment must observe the exact same transmit
  // sequence across an intervening peer reset as one that explicitly called
  // `consume_transmit(0)`: no redundant `RESET_STREAM(H3_REQUEST_CANCELLED)`, and the
  // queued sibling transmit still drains next.
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);

  for explicit_consume in [false, true] {
    let mut c = general_client_after_peer_settings();
    c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
    c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
    assert_eq!(drain_transmits(&mut c), 2);
    c.finish(s4).expect("finish s4");
    c.send_data_on(s0, bytes::Bytes::from_static(b"sibling"))
      .expect("queue s0");
    {
      let t = c.poll_transmit().expect("FIN offered");
      assert_eq!(t.kind(), StreamKind::Existing(s4));
      assert!(t.fin() && t.is_empty());
    }
    if explicit_consume {
      c.consume_transmit(0);
    }
    c.handle_stream_reset(s4, H3Error::RequestRejected.code());
    assert!(c.stream_is_gone(s4));
    assert!(!c.stream_is_gone(s0));
    assert!(!c.is_failed());
    assert_eq!(
      c.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::Existing(s0)),
      "already-yielded FIN must not trigger redundant reset (explicit_consume={explicit_consume})"
    );
    assert!(c.poll_transmit().is_none());
  }

  // Contrast: a FIN still queued behind a sibling transmit (never yielded) MUST still
  // schedule `RESET_STREAM(H3_REQUEST_CANCELLED)` when the peer resets `s4`.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  c.open_request(s4, &GET_REQUEST[..]).expect("open s4");
  assert_eq!(drain_transmits(&mut c), 2);
  c.send_data_on(s0, bytes::Bytes::from_static(b"sibling"))
    .expect("queue s0");
  c.finish(s4).expect("queue s4 FIN behind s0");
  {
    let t = c.poll_transmit().expect("s0 DATA offered");
    assert_eq!(t.kind(), StreamKind::Existing(s0));
  }
  c.handle_stream_reset(s4, H3Error::RequestRejected.code());
  assert!(c.stream_is_gone(s4));
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::RequestCancelled.code()
    }),
    "unpolled queued FIN must still emit RESET_STREAM(H3_REQUEST_CANCELLED)"
  );
  assert!(c.poll_transmit().is_none());
}

// ── An id with no request entry is routed by its QUIC type ─────────────────────────────
//
// Registration admits only client-initiated bidirectional ids, so every stored id is a
// request stream. An id with no entry is routed by its type (RFC 9000 §2.1): a
// unidirectional id is the inbound-uni table's; a bidirectional id is a spent request
// stream, absorbed; and a server-initiated bidirectional id on a client is a
// stream-creation error (RFC 9114 §6.1).

/// One inbound-uni slot as [`uni_snapshot`] records it: `None` if empty, else the stream
/// id, its classified role (`None` while its type varint is still pending), and the
/// pending varint bytes.
type UniSlotSnapshot = Option<(u64, Option<UniRole>, Vec<u8>)>;

/// A comparable snapshot of the inbound-uni table, one [`UniSlotSnapshot`] per slot.
fn uni_snapshot(s: &Connection<Server, General>) -> Vec<UniSlotSnapshot> {
  s.uni
    .iter()
    .map(|slot| {
      slot.entry.map(|e| match e.state {
        UniState::Pending { buf, len } | UniState::PushIdPending { buf, len } => {
          (e.id.get(), None, buf[..len].to_vec())
        }
        UniState::Classified(role) => (e.id.get(), Some(role), Vec::new()),
      })
    })
    .collect()
}

#[test]
fn spent_request_ids_leave_the_uni_table_and_critical_streams_unchanged() {
  // Bytes on spent client-initiated bidirectional ids — reset ones and
  // never-provided ones — whatever their first byte (`0x00` the control type, `0x01` push,
  // `0x21` GREASE, `0x40` the first byte of a two-byte varint), never reach the
  // inbound-uni table, and the peer's control stream, SETTINGS and QPACK streams carry on
  // exactly as before.
  let mut s = Connection::<Server, General>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  assert_eq!(
    feed_control(&mut s, &peer_control_settings(&[0x08, 0x01])),
    Ok(())
  );
  let mut sc = std::vec![0u8; 512];
  // The peer's QPACK encoder (type 0x02) and decoder (type 0x03) streams.
  for (id, ty) in [(6u64, 0x02u8), (10, 0x03)] {
    let stream_type = [ty];
    let mut frames = s
      .handle_stream(StreamId::new(id), &stream_type, &mut sc)
      .expect("QPACK stream classified");
    assert!(frames.next().expect("no frames").is_none());
  }
  let before = uni_snapshot(&s);
  // Spent ids: even ones reset by us, odd multiples of 4 never provided.
  for n in 0..8u64 {
    let id = StreamId::new(4 * n);
    if n % 2 == 0 {
      s.provide_stream(StreamRole::Request, id);
      s.reset_stream(id, H3Error::RequestCancelled.code());
      drain_transmits(&mut s);
    }
    for first in [0x00u8, 0x01, 0x21, 0x40] {
      let late = [first, 0x04, 0x00];
      let mut frames = s
        .handle_stream(id, &late, &mut sc)
        .expect("bytes on a spent request id are absorbed");
      assert!(
        matches!(frames.next(), Ok(None)),
        "no frame on spent id {}",
        id.get()
      );
    }
  }
  assert!(!s.is_failed());
  assert_eq!(s.poll_event(), None);
  assert!(
    s.poll_transmit().is_none(),
    "absorbed bytes enqueue nothing"
  );
  assert!(
    uni_snapshot(&s) == before,
    "the inbound-uni table is unchanged"
  );
  assert!(
    s.peer_settings()
      .is_some_and(|settings| settings.enable_connect_protocol()),
    "the peer's SETTINGS are unchanged"
  );
  // The control stream still takes the peer's frames: a client GOAWAY (push ID 0).
  assert_eq!(feed_control(&mut s, &goaway_frame(0)), Ok(()));
  assert_eq!(s.peer_goaway(), Some(0));
  // The QPACK streams keep their roles: Set Dynamic Table Capacity(0) on the encoder
  // stream and Stream Cancellation(4) on the decoder stream are both accepted.
  for (id, instruction) in [(6u64, 0x20u8), (10, 0x44)] {
    let instruction = [instruction];
    let mut frames = s
      .handle_stream(StreamId::new(id), &instruction, &mut sc)
      .expect("QPACK instruction accepted");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(!s.is_failed());
}

/// One mode's run of a server-initiated bidirectional id on a client, through each
/// inbound entrance on a fresh connection (the first failure makes every later entrance
/// a no-op), and the same id on a server.
fn server_initiated_bidi_on_each_entrance<Mo: Mode>() {
  let id = StreamId::new(1);
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut sc = std::vec![0u8; 512];
  for entrance in ["bytes", "FIN", "RESET_STREAM"] {
    let mut c = Connection::<Client, Mo>::new(Limits::new());
    c.start().expect("client start");
    drain_transmits(&mut c);
    match entrance {
      "bytes" => assert_eq!(
        c.handle_stream(id, &get, &mut sc).err(),
        Some(Error::Protocol(H3Error::StreamCreation)),
        "client handle_stream"
      ),
      "FIN" => assert_eq!(
        c.handle_stream_fin(id),
        Err(Error::Protocol(H3Error::StreamCreation)),
        "client handle_stream_fin"
      ),
      _ => c.handle_stream_reset(id, H3Error::RequestCancelled.code()),
    }
    assert_eq!(
      c.poll_event(),
      Some(Event::ConnError(H3Error::StreamCreation)),
      "client {entrance} (tunnel={})",
      Mo::IS_TUNNEL
    );
    assert!(c.is_failed());

    let mut s = Connection::<Server, Mo>::new(Limits::new());
    s.start().expect("server start");
    drain_transmits(&mut s);
    match entrance {
      "bytes" => {
        let mut frames = s
          .handle_stream(id, &get, &mut sc)
          .expect("a server absorbs a server-initiated bidirectional id");
        assert!(matches!(frames.next(), Ok(None)));
      }
      "FIN" => assert_eq!(
        s.handle_stream_fin(id),
        Err(Error::Closed),
        "a server absorbs a FIN on a server-initiated bidirectional id"
      ),
      _ => s.handle_stream_reset(id, H3Error::RequestCancelled.code()),
    }
    assert_eq!(
      s.poll_event(),
      None,
      "server {entrance} (tunnel={})",
      Mo::IS_TUNNEL
    );
    assert!(!s.is_failed());
    assert!(s.poll_transmit().is_none());
  }
}

#[test]
fn server_initiated_bidi_stream_fails_a_client_and_is_absorbed_by_a_server() {
  // RFC 9114 §6.1 makes a server-initiated bidirectional stream a connection error of
  // type H3_STREAM_CREATION_ERROR on a client, on whichever entrance it arrives: bytes,
  // FIN, or a lone RESET_STREAM, which is a receipt of the stream too (RFC 9000 §3.2).
  // `handle_stream` returns the error and every entrance raises the terminal event, in
  // both modes. A server opens no bidirectional stream, so to it the id is spent.
  server_initiated_bidi_on_each_entrance::<Tunnel>();
  server_initiated_bidi_on_each_entrance::<General>();
}

#[test]
fn locally_reset_tunnel_absorbs_late_bytes_fin_and_reset_without_an_event() {
  // Once the CONNECT tunnel's stream is reset locally it is a spent request id like
  // any other — its late bytes, its FIN and its RESET_STREAM produce no event, no error
  // and no transmit, on either role.
  let tunnel = StreamId::new(0);
  let late = data_frame(b"late");
  let mut sc = std::vec![0u8; 512];

  let mut c = client_open_at_tunnel_boundary(tunnel);
  c.reset_stream(tunnel, H3Error::RequestCancelled.code());
  drain_transmits(&mut c);
  {
    let mut frames = c
      .handle_stream(tunnel, &late, &mut sc)
      .expect("late bytes on the reset tunnel are absorbed");
    assert!(matches!(frames.next(), Ok(None)));
  }
  assert_eq!(c.poll_event(), None, "client: late bytes");
  let _ = c.handle_stream_fin(tunnel);
  assert_eq!(c.poll_event(), None, "client: FIN");
  c.handle_stream_reset(tunnel, H3Error::RequestCancelled.code());
  assert_eq!(c.poll_event(), None, "client: RESET_STREAM");
  assert!(!c.is_failed());
  assert!(c.poll_transmit().is_none());

  let mut s = server_ready_to_accept();
  s.accept_with(&RESPONSE[..]).expect("accept_with");
  assert_eq!(s.poll_event(), Some(Event::Established));
  s.reset_stream(tunnel, H3Error::RequestCancelled.code());
  drain_transmits(&mut s);
  {
    let mut frames = s
      .handle_stream(tunnel, &late, &mut sc)
      .expect("late bytes on the reset tunnel are absorbed");
    assert!(matches!(frames.next(), Ok(None)));
  }
  assert_eq!(s.poll_event(), None, "server: late bytes");
  let _ = s.handle_stream_fin(tunnel);
  assert_eq!(s.poll_event(), None, "server: FIN");
  s.handle_stream_reset(tunnel, H3Error::RequestCancelled.code());
  assert_eq!(s.poll_event(), None, "server: RESET_STREAM");
  assert!(!s.is_failed());
  assert!(s.poll_transmit().is_none());
}

/// One mode's run of [`never_provided_request_id_is_spent_on_a_server`].
fn never_provided_request_id_on<Mo: Mode>() {
  let id = StreamId::new(4);
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut s = Connection::<Server, Mo>::new(Limits::new());
  start_and_open_setup(&mut s, 7);
  assert_eq!(feed_control(&mut s, &peer_control_settings(&[])), Ok(()));
  let mut sc = std::vec![0u8; 512];
  {
    let mut frames = s
      .handle_stream(id, &get, &mut sc)
      .expect("a request's bytes before its provide_stream are absorbed");
    assert!(matches!(frames.next(), Ok(None)));
  }
  let _ = s.handle_stream_fin(id);
  s.handle_stream_reset(id, H3Error::RequestCancelled.code());
  assert_eq!(s.poll_event(), None, "tunnel={}", Mo::IS_TUNNEL);
  assert!(s.poll_transmit().is_none(), "tunnel={}", Mo::IS_TUNNEL);
  assert!(!s.is_failed());
}

#[test]
fn never_provided_request_id_is_spent_on_a_server() {
  // A server's bytes, FIN and RESET_STREAM on a client-initiated bidirectional id its
  // driver never provided produce no event and no transmit. A request's bytes must follow
  // its `provide_stream`; bytes delivered earlier are absorbed (its HEADERS type byte,
  // 0x01, must not be read as a push stream and fail the connection).
  never_provided_request_id_on::<Tunnel>();
  never_provided_request_id_on::<General>();
}

#[test]
fn reset_channel_takes_four_required_aborts_and_fails_on_the_fifth() {
  // The channel's boundary: a required abort holds a slot of the reset channel
  // (four places) until the driver's own `poll_transmit` drains it — never until a
  // peer or driver callback. Three undrained plus one fits; four undrained plus one
  // fails the connection with H3_EXCESSIVE_LOAD. Both recording paths: the explicit
  // `reset_stream` and the `Frames` carrier's deferred reset.
  let bad = request_headers_frame(&[(":status", "200")][..]);
  let mut sc = std::vec![0u8; 512];
  for carrier in [false, true] {
    for undrained in [3u64, 4] {
      let mut s = general_server_handshaking_with_peer_settings();
      for n in 1..=undrained {
        let id = StreamId::new(4 * n);
        s.provide_stream(StreamRole::Request, id);
        s.reset_stream(id, H3Error::RequestCancelled.code());
      }
      assert!(!s.is_failed(), "{undrained} undrained aborts fit");
      let last = StreamId::new(4 * (undrained + 1));
      s.provide_stream(StreamRole::Request, last);
      if carrier {
        let mut frames = s.handle_stream(last, &bad, &mut sc).expect("iterator");
        assert_eq!(frames.next().err(), Some(H3Error::MessageError));
      } else {
        s.reset_stream(last, H3Error::RequestCancelled.code());
      }
      if undrained == 3 {
        assert!(!s.is_failed(), "3 + 1 fits (carrier={carrier})");
        assert_eq!(s.poll_event(), None);
        let mut resets = 0usize;
        while let Some(t) = s.poll_transmit() {
          if t.kind().is_reset_stream() {
            resets += 1;
          }
        }
        assert_eq!(resets, 4, "all four aborts drain (carrier={carrier})");
      } else {
        assert!(s.is_failed(), "4 + 1 fails (carrier={carrier})");
        assert_eq!(
          s.poll_event(),
          Some(Event::ConnError(H3Error::ExcessiveLoad)),
          "carrier={carrier}"
        );
      }
    }
  }
}

#[test]
fn request_registration_admits_only_client_initiated_bidi_ids() {
  // Registration admits only client-initiated bidirectional ids (RFC 9114 §6.1), so
  // every stored id is a request stream. `provide_stream(Request, ..)` with any other id
  // fails the connection with H3_STREAM_CREATION_ERROR and registers nothing;
  // `open_request` refuses one with `StreamCreation` and touches no state.
  for id in [1u64, 2, 3] {
    let id = StreamId::new(id);
    let mut s = Connection::<Server, General>::new(Limits::new());
    s.provide_stream(StreamRole::Request, id);
    assert!(
      s.is_failed(),
      "server provide_stream(Request, {})",
      id.get()
    );
    assert_eq!(
      s.poll_event(),
      Some(Event::ConnError(H3Error::StreamCreation))
    );
    assert!(s.streams.get(id).is_none(), "nothing registered");
    let mut c = Connection::<Client>::new(Limits::new());
    c.provide_stream(StreamRole::Request, id);
    assert!(
      c.is_failed(),
      "client provide_stream(Request, {})",
      id.get()
    );
    assert_eq!(
      c.poll_event(),
      Some(Event::ConnError(H3Error::StreamCreation))
    );
    assert_eq!(c.tunnel_id, None, "no tunnel recorded");
  }
  for id in [1u64, 2, 3] {
    let mut c = general_client_after_peer_settings();
    assert_eq!(
      c.open_request(StreamId::new(id), &GET_REQUEST[..]),
      Err(Error::Protocol(H3Error::StreamCreation)),
      "open_request({id})"
    );
    assert!(!c.is_failed());
    assert_eq!(c.poll_event(), None);
    assert!(c.poll_transmit().is_none(), "no HEADERS enqueued");
    assert_eq!(c.streams.len(), 0, "nothing registered");
    // The slot and the seed buffer are untouched: a request id still opens.
    c.open_request(StreamId::new(0), &GET_REQUEST[..])
      .expect("a client-initiated bidirectional id opens");
  }
}

#[test]
fn send_response_on_a_peer_reset_or_spent_stream_is_closed() {
  // A General server observes request 0, then the client resets it
  // (H3_REQUEST_CANCELLED). The entry parks as `CancelPending` until `poll_transmit`
  // sends our own RESET_STREAM, and after that it is gone: the id is spent. In neither
  // state can the stream take a response, so `send_response` is `Closed`, not the
  // `WouldBlock` that tells a driver to pump and retry, which it would do forever.
  // `send_data_on` and `finish` agree in both states.
  let id = StreamId::new(0);
  let get = request_headers_frame(&GET_REQUEST[..]);
  let mut scratch = [0u8; 512];
  let mut s = general_server_handshaking_with_peer_settings();
  {
    let mut frames = s.handle_stream(id, &get, &mut scratch).expect("frames");
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }
  s.handle_stream_reset(id, 0x010c);
  assert!(
    s.streams
      .get(id)
      .is_some_and(StreamEntry::is_cancel_pending),
    "the peer reset parks the entry until our RESET_STREAM goes out"
  );
  assert_eq!(
    s.send_response(id, &RESPONSE[..], true),
    Err(Error::Closed),
    "parked"
  );
  assert_eq!(
    s.send_data_on(id, bytes::Bytes::from_static(b"body")),
    Err(Error::Closed),
    "parked"
  );
  assert_eq!(s.finish(id), Err(Error::Closed), "parked");
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert!(s.streams.get(id).is_none(), "sending it frees the entry");
  assert_eq!(
    s.send_response(id, &RESPONSE[..], true),
    Err(Error::Closed),
    "spent"
  );
  assert_eq!(
    s.send_data_on(id, bytes::Bytes::from_static(b"body")),
    Err(Error::Closed),
    "spent"
  );
  assert_eq!(s.finish(id), Err(Error::Closed), "spent");
  assert!(s.poll_transmit().is_none());
  assert_eq!(s.poll_event(), None);
  assert!(!s.is_failed());
}

// ── invariant exclusions (Issue #14) ─────────────────────────────────────────

#[test]
fn dropped_valid_trailers_do_not_abandon_general_stream_and_tunnel_rejects_headers() {
  // On a General GET stream, dropping `Frames` unobserved over valid `Trailers`
  // does NOT abandon the stream, so a subsequent clean FIN still surfaces `PeerClosed`.
  let mut hg = Harness::<General>::new();
  let gid = hg.establish_general_get(StreamId::new(0));
  let trailers = valid_trailers_frame();
  let mut scratch = [0u8; 512];
  {
    let _frames = hg
      .server
      .handle_stream(gid, &trailers, &mut scratch)
      .expect("frames");
  }
  assert!(!hg.server.is_failed());
  let _ = hg.server.handle_stream_fin(gid);
  assert!(!hg.server.is_failed());
  assert_eq!(hg.server.poll_event(), None);
  assert!(hg.server.poll_transmit().is_none());
  assert!(
    hg.server.streams.get(gid).is_none_or(|e| e.peer_closed),
    "dropping valid trailers on a GET stream must allow clean peer FIN"
  );

  // On an open CONNECT Tunnel, dropping HEADERS fails with H3_FRAME_UNEXPECTED.
  let mut h = Harness::new();
  h.run_until_established();
  let id = h.request_id.expect("request id");
  {
    let _frames = h
      .server
      .handle_stream(id, &trailers, &mut scratch)
      .expect("frames");
  }
  assert!(h.server.is_failed());
  assert_eq!(
    h.server.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
}

#[test]
fn general_server_unobserved_idle_h3_no_error_and_client_h3_no_error_both_cancel() {
  let s0 = StreamId::new(0);

  // Boundary 1: server early-response preservation for H3_NO_ERROR excludes an
  // unobserved Idle stream — it must fall through and emit RESET_STREAM(H3_REQUEST_CANCELLED).
  let mut s = general_server_handshaking_with_peer_settings();
  // Stream 0 was registered by the helper, never observed, and still in SendState::Idle.
  s.handle_stream_reset(s0, 0x0100);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::RequestCancelled.code()
    }),
    "unobserved Idle server stream is excluded from H3_NO_ERROR preservation"
  );
  assert!(s.poll_transmit().is_none());
  assert!(s.stream_is_gone(s0));
  assert!(!s.is_failed());

  // Boundary 2: a General CLIENT is excluded from server-only H3_NO_ERROR preservation —
  // receiving H3_NO_ERROR purges queued upload DATA and cancels the unfinished send half.
  let mut c = general_client_after_peer_settings();
  c.open_request(s0, &GET_REQUEST[..]).expect("open s0");
  assert_eq!(drain_transmits(&mut c), 1);
  c.send_data_on(s0, bytes::Bytes::from_static(b"upload"))
    .expect("queue upload");
  c.handle_stream_reset(s0, 0x0100);
  assert_eq!(
    c.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::RequestCancelled.code()
    }),
    "client receiving H3_NO_ERROR must purge upload and emit RESET_STREAM(H3_REQUEST_CANCELLED)"
  );
  assert!(c.poll_transmit().is_none());
  assert!(c.stream_is_gone(s0));
  assert!(!c.is_failed());
}

#[test]
fn control_stream_max_push_id_and_grease_before_settings_still_missing_settings() {
  let mut sc = [0u8; 64];

  // A server skips MAX_PUSH_ID after SETTINGS, but MAX_PUSH_ID as the first control
  // frame is NOT excluded from the SETTINGS-first rule.
  let mut s = Connection::<Server>::new(Limits::new());
  assert_eq!(
    s.handle_stream(StreamId::new(2), &[0x00, 0x0d, 0x01, 0x00], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::MissingSettings))
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::MissingSettings))
  );

  // Unknown / GREASE frames are skipped after SETTINGS, but as the first control frame
  // they are NOT excluded from the SETTINGS-first rule on either role.
  let mut s2 = Connection::<Server>::new(Limits::new());
  assert_eq!(
    s2.handle_stream(StreamId::new(2), &[0x00, 0x21, 0x01, 0xaa], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::MissingSettings))
  );
  assert_eq!(
    s2.poll_event(),
    Some(Event::ConnError(H3Error::MissingSettings))
  );

  let mut c = Connection::<Client>::new(Limits::new());
  assert_eq!(
    c.handle_stream(StreamId::new(3), &[0x00, 0x21, 0x01, 0xaa], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::MissingSettings))
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::MissingSettings))
  );
}

#[test]
fn qpack_encoder_multiple_set_capacity_zero_and_decoder_out_rejects_stream_cancel() {
  let mut sc = [0u8; 64];

  // Encoder stream exclusion: repeated Set Dynamic Table Capacity(0) (0x20) bytes are
  // accepted, while any non-0x20 byte trailing after 0x20 still fails the connection.
  let mut c = Connection::<Client>::new(Limits::new());
  assert!(
    c.handle_stream(StreamId::new(7), &[0x02, 0x20, 0x20], &mut sc)
      .is_ok()
  );
  assert!(!c.is_failed());
  assert_eq!(
    c.handle_stream(StreamId::new(7), &[0x20, 0x21], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::QpackEncoderStreamError))
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::QpackEncoderStreamError))
  );

  // Decoder stream exclusion: Stream Cancellation (0x44) is accepted only on QpackDecIn;
  // on our own write-only QpackDecOut, empty bytes are a no-op while any non-empty byte
  // (even a valid Stream Cancellation encoding) is QpackDecoderStreamError.
  let mut s = Connection::<Server>::new(Limits::new());
  let dec_out = StreamId::new(11);
  s.provide_stream(StreamRole::QpackDecOut, dec_out);
  assert!(s.handle_stream(dec_out, &[], &mut sc).is_ok());
  assert!(!s.is_failed());
  assert_eq!(
    s.handle_stream(dec_out, &[0x44], &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackDecoderStreamError))
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecoderStreamError))
  );
}

#[test]
fn cached_headers_decode_serves_connect_and_large_huffman_sections_across_roles() {
  // Exercises single-pass cached decode AND small-cumulative-scratch fallback across
  // server requests, client 100 interim + 200 final responses, and trailers.
  let mut large_req_qpack = std::vec![
    0x00, 0x00, // prefix
    0xd1, // :method: GET (static 17)
    0xd7, // :scheme: https (static 23)
    0xc1, // :path: / (static 1)
    0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
  ];
  for _ in 0..20 {
    // 20 Huffman-valued custom headers (`x-huff: aaaaaa`) -> 120 B cumulative Huffman.
    large_req_qpack.extend_from_slice(&[
      0x26, b'x', b'-', b'h', b'u', b'f', b'f', 0x84, 0x18, 0xc6, 0x31, 0x8f,
    ]);
  }
  let req_frame = headers_frame_from_qpack(&large_req_qpack);
  let id = StreamId::new(0);

  // Test both cached (512 B scratch) and cumulative-overflow fallback (24 B scratch: fits
  // `www.example.com` = 15 B single line, but not 15 + 20*6 = 135 B cumulatively).
  for scratch_len in [512usize, 24usize] {
    let mut scratch = std::vec![0u8; scratch_len];
    let mut s = general_server_handshaking_with_peer_settings();
    {
      let mut frames = s.handle_stream(id, &req_frame, &mut scratch).expect("iter");
      match frames.next().expect("ok").expect("request") {
        Frame::Request(mut hs) => {
          assert_eq!(
            hs.next()
              .unwrap()
              .map(|p| (p.name().to_string(), p.value().to_vec())),
            Some((":method".to_string(), b"GET".to_vec()))
          );
          assert_eq!(
            hs.next()
              .unwrap()
              .map(|p| (p.name().to_string(), p.value().to_vec())),
            Some((":scheme".to_string(), b"https".to_vec()))
          );
          assert_eq!(
            hs.next()
              .unwrap()
              .map(|p| (p.name().to_string(), p.value().to_vec())),
            Some((":path".to_string(), b"/".to_vec()))
          );
          assert_eq!(
            hs.next()
              .unwrap()
              .map(|p| (p.name().to_string(), p.value().to_vec())),
            Some((":authority".to_string(), b"www.example.com".to_vec()))
          );
          let mut custom = 0usize;
          while let Some(p) = hs.next().unwrap() {
            assert_eq!((p.name(), p.value()), ("x-huff", b"aaaaaa".as_slice()));
            custom += 1;
          }
          assert_eq!(custom, 20);
        }
        _ => panic!("expected Frame::Request (scratch_len={scratch_len})"),
      }
      assert!(frames.next().unwrap().is_none());
    }
    assert!(!s.is_failed());
  }

  // Client side: 100 interim + 200 final with Huffman values + DATA + Huffman trailers,
  // tested under both full-cache and cumulative-scratch-fallback sizes.
  let interim_frame = headers_frame_from_qpack(&[
    0x00, 0x00, // prefix
    0xff, 0x00, // :status: 100 (static 63)
    0x24, b'l', b'i', b'n', b'k', 0x84, 0x18, 0xc6, 0x31, 0x8f,
  ]);
  let mut final_qpack = std::vec![0x00, 0x00, 0xd9]; // :status: 200
  for _ in 0..8 {
    final_qpack.extend_from_slice(&[
      0x25, b'x', b'-', b'r', b'e', b's', 0x84, 0x18, 0xc6, 0x31, 0x8f,
    ]);
  }
  let final_frame = headers_frame_from_qpack(&final_qpack);
  let trailers_frame = headers_frame_from_qpack(&[
    0x00, 0x00, // prefix
    0x25, b'x', b'-', b't', b'r', b'l', 0x84, 0x18, 0xc6, 0x31, 0x8f, 0x25, b'x', b'-', b't', b'r',
    b'2', 0x84, 0x18, 0xc6, 0x31, 0x8f,
  ]);
  let mut wire = Vec::new();
  wire.extend_from_slice(&interim_frame);
  wire.extend_from_slice(&final_frame);
  wire.extend_from_slice(&[0x00, 0x02, b'h', b'i']);
  wire.extend_from_slice(&trailers_frame);

  for scratch_len in [256usize, 8usize] {
    let mut scratch = std::vec![0u8; scratch_len];
    let mut h = general_client_after_open(id);
    {
      let mut frames = h
        .client
        .handle_stream(id, &wire, &mut scratch)
        .expect("iter");
      match frames.next().expect("ok").expect("interim") {
        Frame::Response {
          interim: true,
          headers: mut hs,
        } => {
          let p0 = hs.next().unwrap().unwrap();
          assert_eq!((p0.name(), p0.value()), (":status", b"100".as_slice()));
          let p1 = hs.next().unwrap().unwrap();
          assert_eq!((p1.name(), p1.value()), ("link", b"aaaaaa".as_slice()));
          assert!(hs.next().unwrap().is_none());
        }
        _ => panic!("expected interim response"),
      }
      match frames.next().expect("ok").expect("final") {
        Frame::Response {
          interim: false,
          headers: mut hs,
        } => {
          let p0 = hs.next().unwrap().unwrap();
          assert_eq!((p0.name(), p0.value()), (":status", b"200".as_slice()));
          let mut seen = 0usize;
          while let Some(p) = hs.next().unwrap() {
            assert_eq!((p.name(), p.value()), ("x-res", b"aaaaaa".as_slice()));
            seen += 1;
          }
          assert_eq!(seen, 8);
        }
        _ => panic!("expected final response"),
      }
      assert!(matches!(frames.next(), Ok(Some(Frame::Data(d))) if d.payload() == b"hi"));
      match frames.next().expect("ok").expect("trailers") {
        Frame::Trailers(mut hs) => {
          let p0 = hs.next().unwrap().unwrap();
          assert_eq!((p0.name(), p0.value()), ("x-trl", b"aaaaaa".as_slice()));
          let p1 = hs.next().unwrap().unwrap();
          assert_eq!((p1.name(), p1.value()), ("x-tr2", b"aaaaaa".as_slice()));
          assert!(hs.next().unwrap().is_none());
        }
        _ => panic!("expected trailers"),
      }
      assert!(frames.next().unwrap().is_none());
    }
    assert!(!h.client.is_failed());
  }
}

#[test]
fn non_first_section_preserves_message_error_before_local_limit_on_next_and_drop() {
  // In a non-first section (trailers or post-interim response), an earlier HTTP semantic
  // violation (`X-Bad: 1` -> MessageError) followed by a scratch-overflow line (`Buffer`
  // -> ExcessiveLoad) with NO wire QPACK error must still report MessageError on both
  // `next()` and drop-drain, while a trailing wire error still supersedes both.
  let id = StreamId::new(0);
  let mut scratch = [0u8; 4];

  let msg_then_local = headers_frame_from_qpack(&[
    0x00, 0x00, // prefix
    0x25, b'X', b'-', b'B', b'a', b'd', 0x01, b'1', // uppercase name -> MessageError
    0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // 6B Huffman > 4B scratch -> Buffer (ExcessiveLoad)
  ]);
  for drop_only in [false, true] {
    let (mut h, bytes) = general_client_with_trailing(id, &msg_then_local);
    {
      let mut frames = h
        .client
        .handle_stream(id, &bytes, &mut scratch)
        .expect("iter");
      if !drop_only {
        assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
        assert_eq!(frames.next().err(), Some(H3Error::MessageError));
      }
    }
    assert!(!h.client.is_failed());
    assert_eq!(
      h.client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id,
        code: H3Error::MessageError.code(),
      })
    );
  }

  // Same two lines in a post-interim final response (`:status: 200` first, then X-Bad, then Buffer).
  let post_interim_msg_then_local = interim_then_malformed_interim(&[
    0x00, 0x00, // prefix
    0xd9, // :status: 200
    0x25, b'X', b'-', b'B', b'a', b'd', 0x01, b'1', // MessageError
    0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, // Buffer (ExcessiveLoad)
  ]);
  for drop_only in [false, true] {
    let mut h = general_client_after_open(id);
    {
      let mut frames = h
        .client
        .handle_stream(id, &post_interim_msg_then_local, &mut scratch)
        .expect("iter");
      if !drop_only {
        assert!(matches!(
          frames.next(),
          Ok(Some(Frame::Response { interim: true, .. }))
        ));
        assert_eq!(frames.next().err(), Some(H3Error::MessageError));
      }
    }
    assert!(!h.client.is_failed());
    assert_eq!(
      h.client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id,
        code: H3Error::MessageError.code(),
      })
    );
  }
}

#[test]
fn drop_drain_catches_protocol_errors_after_cached_headers_section() {
  // Dropping `Frames` after a valid cached HEADERS section (whether before pulling any
  // frame or after pulling only the first cached `Frame::Request` without draining it)
  // must still catch a trailing forbidden frame or premature DATA.
  let id = StreamId::new(0);
  let mut scratch = [0u8; 512];
  let req_qpack = &[
    0x00, 0x00, // prefix
    0xcf, // :method: CONNECT
    0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
  ];
  let mut req_then_settings = headers_frame_from_qpack(req_qpack);
  req_then_settings.extend_from_slice(&[0x04, 0x00]); // SETTINGS on request stream -> FrameUnexpected

  let mut req_then_premature_data = headers_frame_from_qpack(req_qpack);
  req_then_premature_data.extend_from_slice(&[0x00, 0x02, b'o', b'k']); // premature tunnel DATA -> MessageError

  for (wire, expected) in [
    (&req_then_settings, H3Error::FrameUnexpected),
    (&req_then_premature_data, H3Error::MessageError),
  ] {
    for pull_first in [false, true] {
      let mut s = server_handshaking_with_peer_settings();
      {
        let mut frames = s.handle_stream(id, wire, &mut scratch).expect("iter");
        if pull_first {
          // Pull cached `Frame::Request`, intentionally do NOT drain its `HeaderSet`, then drop.
          let req = frames.next().expect("ok").expect("request");
          assert!(matches!(req, Frame::Request(_)));
        }
      }
      assert!(s.is_failed(), "pull_first={pull_first}");
      assert_eq!(s.poll_event(), Some(Event::ConnError(expected)));
    }
  }
}

#[test]
fn tight_scratch_trailer_fallback_valid_and_malformed_padding_parity() {
  // Exercises cumulative scratch exhaustion on a trailing HEADERS section where both
  // lines fit individually in 1,025 B scratch (`x: "00"` = 2 B, `y: "0"*1024` = 1,024 B)
  // across both live `Frames::next` and drop-drain, plus a 641-zero-byte malformed
  // final-padding variant confirming wire error precedence even at 1,024 B scratch.
  let id = StreamId::new(0);
  let mut valid_qpack = std::vec![
    0x00, 0x00, // prefix
    0x21, b'x', 0x82, 0x00, 0x3f, // x: "00"
    0x21, b'y', 0xff, 0x81, 0x04, // y: 640 zero bytes -> 1,024 '0's
  ];
  valid_qpack.resize(valid_qpack.len() + 640, 0x00);
  let valid_trailers = headers_frame_from_qpack(&valid_qpack);

  for drop_only in [false, true] {
    let mut scratch = std::vec![0u8; 1025];
    let (mut h, bytes) = general_client_with_trailing(id, &valid_trailers);
    {
      let mut frames = h
        .client
        .handle_stream(id, &bytes, &mut scratch)
        .expect("iter");
      if !drop_only {
        assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
        match frames.next().expect("ok").expect("trailers") {
          Frame::Trailers(mut hs) => {
            let p0 = hs.next().unwrap().unwrap();
            assert_eq!((p0.name(), p0.value()), ("x", b"00".as_slice()));
            let p1 = hs.next().unwrap().unwrap();
            assert_eq!(p1.name(), "y");
            assert_eq!(p1.value().len(), 1024);
            assert!(p1.value().iter().all(|&b| b == b'0'));
            assert!(hs.next().unwrap().is_none());
          }
          _ => panic!("expected Frame::Trailers"),
        }
        assert!(frames.next().unwrap().is_none());
      }
    }
    assert!(!h.client.is_failed(), "drop_only={drop_only}");
    assert_eq!(h.client.poll_event(), None);
  }

  // Malformed final padding: 641 zero bytes (1,025 '0's + 3 zero padding bits -> HuffmanPadding).
  let mut bad_pad_qpack = std::vec![
    0x00, 0x00, // prefix
    0x21, b'x', 0x82, 0x00, 0x3f, // x: "00"
    0x21, b'y', 0xff, 0x82, 0x04, // y: 641 zero bytes (bad trailing padding)
  ];
  bad_pad_qpack.resize(bad_pad_qpack.len() + 641, 0x00);
  let bad_pad_trailers = headers_frame_from_qpack(&bad_pad_qpack);

  for scratch_len in [1025usize, 1024usize] {
    for drop_only in [false, true] {
      let mut scratch = std::vec![0u8; scratch_len];
      let (mut h, bytes) = general_client_with_trailing(id, &bad_pad_trailers);
      {
        let mut frames = h
          .client
          .handle_stream(id, &bytes, &mut scratch)
          .expect("iter");
        if !drop_only {
          assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
          assert_eq!(frames.next().err(), Some(H3Error::QpackDecompressionFailed));
        }
      }
      assert!(
        h.client.is_failed(),
        "scratch_len={scratch_len}, drop_only={drop_only}"
      );
      assert_eq!(
        h.client.poll_event(),
        Some(Event::ConnError(H3Error::QpackDecompressionFailed))
      );
      assert!(h.client.poll_transmit().is_none());
    }
  }
}

#[test]
fn over_cap_trailers_and_post_interim_responses_succeed_on_live_and_drop() {
  // Exercises 64-field (cached) and 65-field (over-cap precheck bailout) Huffman sections
  // with ample 2,048 B scratch on both trailing HEADERS and post-interim responses across
  // live `Frames::next` and drop-drain.
  let id = StreamId::new(0);
  for count in [64usize, 65usize] {
    let mut trailers_qpack = std::vec![0x00, 0x00];
    let mut resp_qpack = std::vec![0x00, 0x00, 0xd9]; // :status: 200
    for i in 0..count {
      let d1 = b'0' + (i / 10) as u8;
      let d0 = b'0' + (i % 10) as u8;
      let mut line = [0u8; 15];
      line[0] = 0x23;
      line[1] = b'x';
      line[2] = d1;
      line[3] = d0;
      line[4] = 0x8a;
      trailers_qpack.extend_from_slice(&line);
      if i + 1 < count {
        resp_qpack.extend_from_slice(&line);
      }
    }
    let trailers_frame = headers_frame_from_qpack(&trailers_qpack);
    let post_interim_wire = interim_then_malformed_interim(&resp_qpack);

    for drop_only in [false, true] {
      let mut scratch = std::vec![0u8; 2048];
      let (mut h, bytes) = general_client_with_trailing(id, &trailers_frame);
      {
        let mut frames = h
          .client
          .handle_stream(id, &bytes, &mut scratch)
          .expect("iter");
        if !drop_only {
          assert!(matches!(frames.next(), Ok(Some(Frame::Data(_)))));
          match frames.next().expect("ok").expect("trailers") {
            Frame::Trailers(mut hs) => {
              let mut seen = 0usize;
              while let Some(p) = hs.next().unwrap() {
                assert_eq!(p.value(), b"0000000000000000");
                seen += 1;
              }
              assert_eq!(seen, count);
            }
            _ => panic!("expected Frame::Trailers (count={count})"),
          }
          assert!(frames.next().unwrap().is_none());
        }
      }
      assert!(
        !h.client.is_failed(),
        "trailers count={count} drop={drop_only}"
      );

      let mut h2 = general_client_after_open(id);
      {
        let mut frames = h2
          .client
          .handle_stream(id, &post_interim_wire, &mut scratch)
          .expect("iter");
        if !drop_only {
          assert!(matches!(
            frames.next(),
            Ok(Some(Frame::Response { interim: true, .. }))
          ));
          match frames.next().expect("ok").expect("final") {
            Frame::Response {
              interim: false,
              headers: mut hs,
            } => {
              let p0 = hs.next().unwrap().unwrap();
              assert_eq!((p0.name(), p0.value()), (":status", b"200".as_slice()));
              let mut seen = 1usize;
              while let Some(p) = hs.next().unwrap() {
                assert_eq!(p.value(), b"0000000000000000");
                seen += 1;
              }
              assert_eq!(seen, count);
            }
            _ => panic!("expected final Frame::Response (count={count})"),
          }
          assert!(frames.next().unwrap().is_none());
        }
      }
      assert!(
        !h2.client.is_failed(),
        "post-interim count={count} drop={drop_only}"
      );
    }
  }
}

// ── RFC 9412 ORIGIN & RFC 9218 PRIORITY_UPDATE connection tests ──────────────

#[test]
fn server_origin_roundtrips_and_split_control_delivery() {
  let mut server = Connection::<Server, General>::new(Limits::new());
  let mut client = Connection::<Client, General>::new(Limits::new());
  server.start().unwrap();
  client.start().unwrap();
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  client.provide_stream(StreamRole::ControlOut, StreamId::new(2));

  let mut scratch = [0u8; 512];
  // Deliver server's control SETTINGS to client.
  let server_ctrl = server.poll_transmit().unwrap().bytes().to_vec();
  while server.poll_transmit().is_some() {}
  while client.poll_transmit().is_some() {}
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &server_ctrl, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(client.peer_origins().is_none());

  // Empty ORIGIN frame received first establishes an explicit empty Origin Set.
  server.send_origin(core::iter::empty::<&str>()).unwrap();
  let empty_wire = server.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &empty_wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    client.poll_event(),
    Some(Event::Origin(OriginInfo::new(0, 0)))
  );
  let empty: Vec<&str> = client.peer_origins().expect("empty origin set").collect();
  assert!(empty.is_empty());

  // Server sends ORIGIN with 2 origins, delivered 1 byte at a time to client.
  server
    .send_origin(["https://example.com", "https://[::1]:8443"])
    .unwrap();
  let origin_wire = server.poll_transmit().unwrap().bytes().to_vec();
  for chunk in origin_wire.chunks(1) {
    let mut f = client
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let ev = client.poll_event();
  assert!(matches!(ev, Some(Event::Origin(info)) if info.count() == 2));
  let origins: Vec<&str> = client.peer_origins().expect("peer origins").collect();
  assert_eq!(origins, ["https://example.com", "https://[::1]:8443"]);
}

#[test]
fn multiple_origin_frames_coalesced_in_one_read_and_interleaved_with_grease() {
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  let mut scratch = [0u8; 256];

  // Control stream type 0x00 + empty SETTINGS + ORIGIN("https://a.example") +
  // GREASE frame (0x21, len 2) + ORIGIN("https://b.example").
  let mut wire = Vec::new();
  wire.extend_from_slice(&[0x00, 0x04, 0x00]);
  let mut buf = [0u8; 64];
  let n1 = origin::encode_origin_frame(["https://a.example"], &mut buf).unwrap();
  wire.extend_from_slice(&buf[..n1]);
  wire.extend_from_slice(&[0x21, 0x02, 0xde, 0xad]);
  let n2 = origin::encode_origin_frame(["https://b.example"], &mut buf).unwrap();
  wire.extend_from_slice(&buf[..n2]);

  {
    let mut f = client
      .handle_stream(StreamId::new(3), &wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  // OriginInfo describes the most recently received frame (1 origin in
  // the second ORIGIN frame), while peer_origins() accumulates both frames.
  assert!(matches!(
    client.poll_event(),
    Some(Event::Origin(info)) if info.count() == 1 && info.is_complete()
  ));
  let origins: Vec<&str> = client.peer_origins().unwrap().collect();
  assert_eq!(origins, ["https://a.example", "https://b.example"]);
}

#[test]
fn origin_role_and_malformed_rejections() {
  // Server receiving ORIGIN from client after SETTINGS MUST ignore it
  // (RFC 9412 §2.1 / RFC 8336 §2.2), keeping the connection live.
  let mut server = Connection::<Server, General>::new(Limits::new());
  server.start().unwrap();
  let mut scratch = [0u8; 256];
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut buf = [0u8; 64];
  let n = origin::encode_origin_frame(["https://client.example"], &mut buf).unwrap();
  wire.extend_from_slice(&buf[..n]);
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!server.is_failed());
  assert!(server.peer_origins().is_none());
  assert_eq!(server.poll_event(), None);

  // Client receiving ORIGIN before SETTINGS -> H3_MISSING_SETTINGS (RFC 9114 §6.2.1).
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  let err = client
    .handle_stream(StreamId::new(3), &[0x00, 0x0c, 0x00], &mut scratch)
    .err();
  assert_eq!(err, Some(Error::Protocol(H3Error::MissingSettings)));

  // Client receiving truncated ORIGIN entry framing -> fatal H3_FRAME_ERROR.
  let mut client2 = Connection::<Client, General>::new(Limits::new());
  client2.start().unwrap();
  let trunc = [0x00u8, 0x04, 0x00, 0x0c, 0x05, 0x00, 0x06, b'a', b'b', b'c'];
  let err = client2
    .handle_stream(StreamId::new(3), &trunc, &mut scratch)
    .err();
  assert_eq!(err, Some(Error::Protocol(H3Error::FrameError)));

  // Client receiving invalid or non-canonical default-port ASCII-Origin entries
  // between valid origins ignores the invalid entries and stays live
  // (RFC 9412 §2 / RFC 8336 §2.2 / RFC 6454 §6.2).
  let mut client_skip = Connection::<Client, General>::new(Limits::new());
  client_skip.start().unwrap();
  let mut payload = Vec::new();
  for raw in [
    b"https://a.example".as_slice(),
    b"https://a.example:443",
    b"http://a.example:80",
    b"https://bad.example/path",
    b"",
    b"https://b.example:8443",
  ] {
    payload.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    payload.extend_from_slice(raw);
  }
  let mut hdr_buf = [0u8; 8];
  let hlen =
    frame::encode_header_raw(frame::ORIGIN_FRAME_TYPE, payload.len() as u64, &mut hdr_buf).unwrap();
  let mut skip_wire = Vec::from([0x00u8, 0x04, 0x00]);
  skip_wire.extend_from_slice(&hdr_buf[..hlen]);
  skip_wire.extend_from_slice(&payload);
  for chunk in skip_wire.chunks(1) {
    let mut f = client_skip
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client_skip.is_failed());
  assert!(matches!(
    client_skip.poll_event(),
    Some(Event::Origin(info)) if info.count() == 2
  ));
  let kept: Vec<&str> = client_skip.peer_origins().unwrap().collect();
  assert_eq!(kept, ["https://a.example", "https://b.example:8443"]);

  // Misplaced ORIGIN frame on an ordinary HTTP/3 GET response stream between
  // HEADERS and DATA MUST be ignored without failing the connection
  // (RFC 9412 §2.1 / RFC 8336 §2.2).
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let req_id = StreamId::new(0);
  h.client
    .open_request(
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.com"),
      ][..],
    )
    .unwrap();
  h.pump();
  // Synthesize a response: 200 HEADERS + empty ORIGIN(0x0c, 0x00) + DATA("ok").
  let mut resp_wire = Vec::new();
  let mut qbuf = [0u8; 64];
  let qlen = qpack::encode_field_section([(":status", "200")].into_iter(), &mut qbuf).unwrap();
  let mut fh = [0u8; 8];
  let fhlen = frame::encode_header(FrameType::Headers, qlen as u64, &mut fh).unwrap();
  resp_wire.extend_from_slice(&fh[..fhlen]);
  resp_wire.extend_from_slice(&qbuf[..qlen]);
  resp_wire.extend_from_slice(&[0x0c, 0x00]); // misplaced ORIGIN frame
  resp_wire.extend_from_slice(&[0x00, 0x02, b'o', b'k']); // DATA("ok")
  let mut saw_resp = false;
  let mut body = Vec::new();
  {
    let mut frames = h
      .client
      .handle_stream(req_id, &resp_wire, &mut scratch)
      .unwrap();
    while let Some(frame) = frames.next().unwrap() {
      match frame {
        Frame::Response { .. } => saw_resp = true,
        Frame::Data(chunk) => body.extend_from_slice(chunk.payload()),
        _ => {}
      }
    }
  }
  assert!(saw_resp);
  assert_eq!(body, b"ok");
  assert!(!h.client.is_failed());

  // Server send_origin rejects invalid and non-canonical default-port origins
  // locally without failing the connection.
  let mut server2 = Connection::<Server, General>::new(Limits::new());
  server2.start().unwrap();
  server2.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  while server2.poll_transmit().is_some() {}
  assert_eq!(
    server2.send_origin(["not-an-origin"]),
    Err(Error::Protocol(H3Error::FrameError))
  );
  assert_eq!(
    server2.send_origin(["https://a.co:443"]),
    Err(Error::Protocol(H3Error::FrameError))
  );
  assert!(!server2.is_failed());
}

#[test]
fn client_priority_update_roundtrips_and_handles_edge_cases() {
  let mut server = Connection::<Server, General>::new(Limits::new());
  let mut client = Connection::<Client, General>::new(Limits::new());
  server.start().unwrap();
  client.start().unwrap();
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  client.provide_stream(StreamRole::ControlOut, StreamId::new(2));

  let mut scratch = [0u8; 256];
  let client_ctrl = client.poll_transmit().unwrap().bytes().to_vec();
  while client.poll_transmit().is_some() {}
  while server.poll_transmit().is_some() {}
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &client_ctrl, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }

  // Client sends valid request-stream PRIORITY_UPDATE (u=0, i) and default (empty field value).
  let p0 = Priority::new(0, true).unwrap();
  client
    .send_priority_update(PriorityTarget::Request(StreamId::new(0)), p0)
    .unwrap();
  client
    .send_priority_update(PriorityTarget::Request(StreamId::new(4)), Priority::DEFAULT)
    .unwrap();
  let mut wire = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    wire.extend_from_slice(tx.bytes());
  }

  // Feed 1 byte at a time to test split control-stream reassembly.
  for chunk in wire.chunks(1) {
    let mut f = server
      .handle_stream(StreamId::new(2), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    server.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_request(
      StreamId::new(0),
      p0
    )))
  );
  assert_eq!(
    server.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_request(
      StreamId::new(4),
      Priority::DEFAULT
    )))
  );
  assert_eq!(server.poll_event(), None);

  // Malformed Priority Field Value (trailing comma) is ignored per RFC 9218 §7.1.
  let mut malformed_frame = [0u8; 32];
  let hlen = frame::encode_header_raw(
    frame::PRIORITY_UPDATE_REQUEST_FRAME_TYPE,
    5,
    &mut malformed_frame,
  )
  .unwrap();
  malformed_frame[hlen..hlen + 5].copy_from_slice(b"\x08u=1,");
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &malformed_frame[..hlen + 5], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!server.is_failed());
  assert_eq!(server.poll_event(), None);

  // Unknown extension parameters and invalid urgency ignored; valid incremental kept.
  let payload = b"\x0cu=9, x-ext=(1 2), i";
  let mut ext_frame = [0u8; 64];
  let hlen = frame::encode_header_raw(
    frame::PRIORITY_UPDATE_REQUEST_FRAME_TYPE,
    payload.len() as u64,
    &mut ext_frame,
  )
  .unwrap();
  ext_frame[hlen..hlen + payload.len()].copy_from_slice(payload);
  {
    let mut f = server
      .handle_stream(
        StreamId::new(2),
        &ext_frame[..hlen + payload.len()],
        &mut scratch,
      )
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    server.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_request(
      StreamId::new(12),
      Priority::new(3, true).unwrap()
    )))
  );
}

#[test]
fn priority_update_role_placement_and_id_errors() {
  let mut scratch = [0u8; 256];
  let mut frame_buf = [0u8; 32];
  let flen = frame::encode_priority_update(
    PriorityTarget::Request(StreamId::new(0)),
    Priority::new(2, false).unwrap(),
    &mut frame_buf,
  )
  .unwrap();

  // Client receiving PRIORITY_UPDATE from server -> H3_FRAME_UNEXPECTED.
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  wire.extend_from_slice(&frame_buf[..flen]);
  assert_eq!(
    client
      .handle_stream(StreamId::new(3), &wire, &mut scratch)
      .err(),
    Some(Error::Protocol(H3Error::FrameUnexpected))
  );

  // Server receiving PRIORITY_UPDATE on request stream -> H3_FRAME_UNEXPECTED.
  let mut server = Connection::<Server, General>::new(Limits::new());
  server.start().unwrap();
  server.provide_stream(StreamRole::Request, StreamId::new(0));
  {
    let mut frames = server
      .handle_stream(StreamId::new(0), &frame_buf[..flen], &mut scratch)
      .unwrap();
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }

  // Server receiving request PRIORITY_UPDATE with non-request stream ID (id=2) -> H3_ID_ERROR.
  let mut server2 = Connection::<Server, General>::new(Limits::new());
  server2.start().unwrap();
  let mut bad_id_wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut bad_hdr = [0u8; 16];
  let hlen =
    frame::encode_header_raw(frame::PRIORITY_UPDATE_REQUEST_FRAME_TYPE, 4, &mut bad_hdr).unwrap();
  bad_id_wire.extend_from_slice(&bad_hdr[..hlen]);
  bad_id_wire.extend_from_slice(b"\x02u=1");
  assert_eq!(
    server2
      .handle_stream(StreamId::new(2), &bad_id_wire, &mut scratch)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );

  // Server receiving push PRIORITY_UPDATE (0xf0701) while push is disabled -> H3_ID_ERROR.
  let mut server3 = Connection::<Server, General>::new(Limits::new());
  server3.start().unwrap();
  let plen = frame::encode_priority_update(
    PriorityTarget::Push(0),
    Priority::new(1, false).unwrap(),
    &mut frame_buf,
  )
  .unwrap();
  let mut push_wire = Vec::from([0x00u8, 0x04, 0x00]);
  push_wire.extend_from_slice(&frame_buf[..plen]);
  assert_eq!(
    server3
      .handle_stream(StreamId::new(2), &push_wire, &mut scratch)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );

  // Server receiving empty PRIORITY_UPDATE payload -> H3_FRAME_ERROR.
  let mut server4 = Connection::<Server, General>::new(Limits::new());
  server4.start().unwrap();
  let mut empty_wire = Vec::from([0x00u8, 0x04, 0x00]);
  let hlen =
    frame::encode_header_raw(frame::PRIORITY_UPDATE_REQUEST_FRAME_TYPE, 0, &mut bad_hdr).unwrap();
  empty_wire.extend_from_slice(&bad_hdr[..hlen]);
  assert_eq!(
    server4
      .handle_stream(StreamId::new(2), &empty_wire, &mut scratch)
      .err(),
    Some(Error::Protocol(H3Error::FrameError))
  );

  // Client send_priority_update rejects non-client-bidi ID and push target (push disabled).
  let mut client2 = Connection::<Client, General>::new(Limits::new());
  client2.start().unwrap();
  client2.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  assert_eq!(
    client2.send_priority_update(PriorityTarget::Request(StreamId::new(1)), Priority::DEFAULT),
    Err(Error::Protocol(H3Error::IdError))
  );
  assert_eq!(
    client2.send_priority_update(PriorityTarget::Push(0), Priority::DEFAULT),
    Err(Error::Protocol(H3Error::IdError))
  );
}

#[test]
fn origin_union_is_chunk_invariant_and_empty_frame_preserves_prior_origins() {
  let mut scratch = [0u8; 256];
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut buf = [0u8; 128];
  let n1 = origin::encode_origin_frame(["https://a.example"], &mut buf).unwrap();
  wire.extend_from_slice(&buf[..n1]);
  let n2 = origin::encode_origin_frame(["https://b.example:8443"], &mut buf).unwrap();
  wire.extend_from_slice(&buf[..n2]);
  // Empty ORIGIN frame after non-empty ones preserves previously received origins
  // per RFC 9412 §2.1 / RFC 8336 §2.3.
  let n3 = origin::encode_origin_frame(core::iter::empty::<&str>(), &mut buf).unwrap();
  wire.extend_from_slice(&buf[..n3]);

  // One-shot delivery.
  let mut c_whole = Connection::<Client, General>::new(Limits::new());
  c_whole.start().unwrap();
  {
    let mut f = c_whole
      .handle_stream(StreamId::new(3), &wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let whole_origins: Vec<&str> = c_whole.peer_origins().unwrap().collect();
  assert_eq!(
    whole_origins,
    ["https://a.example", "https://b.example:8443"]
  );

  // 1-byte-at-a-time delivery must yield the exact same accumulated Origin Set.
  let mut c_split = Connection::<Client, General>::new(Limits::new());
  c_split.start().unwrap();
  for chunk in wire.chunks(1) {
    let mut f = c_split
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let split_origins: Vec<&str> = c_split.peer_origins().unwrap().collect();
  assert_eq!(split_origins, whole_origins);
}

#[test]
fn origin_deduplicates_across_65_frames_and_when_retained_buffer_is_full() {
  let mut scratch = [0u8; 256];
  let mut buf = [0u8; 128];

  // 65 separate ORIGIN frames all advertising the same canonical origin
  // (interleaved with raw non-canonical uppercase frames) retain a single entry
  // and never hit ExcessiveLoad.
  let mut c = Connection::<Client, General>::new(Limits::new());
  c.start().unwrap();
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  for i in 0..65usize {
    if i % 2 == 0 {
      let n = origin::encode_origin_frame(["https://a.example"], &mut buf).unwrap();
      wire.extend_from_slice(&buf[..n]);
    } else {
      let raw = b"HTTPS://B.EXAMPLE";
      wire.extend_from_slice(&[0x0c, (2 + raw.len()) as u8, 0x00, raw.len() as u8]);
      wire.extend_from_slice(raw);
    }
  }
  for chunk in wire.chunks(1) {
    let mut f = c
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!c.is_failed());
  let retained: Vec<&str> = c.peer_origins().unwrap().collect();
  assert_eq!(retained, ["https://a.example"]);

  // Fill retained buffer to exact 1024-byte capacity (64 distinct 14-byte
  // origins = 64 * 16 = 1024 bytes), then send another frame repeating the
  // first origin: must be accepted cleanly even when the buffer is 100% full.
  let mut full = Connection::<Client, General>::new(Limits::new());
  full.start().unwrap();
  let mut full_wire = Vec::from([0x00u8, 0x04, 0x00]);
  for i in 0..64u8 {
    let label = std::format!("https://o{i:02}.io");
    assert_eq!(label.len(), 14);
    let n = origin::encode_origin_frame([label.as_str()], &mut buf).unwrap();
    full_wire.extend_from_slice(&buf[..n]);
  }
  let dup_n = origin::encode_origin_frame(["https://o00.io"], &mut buf).unwrap();
  full_wire.extend_from_slice(&buf[..dup_n]);
  for chunk in full_wire.chunks(7) {
    let mut f = full
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!full.is_failed());
  assert_eq!(full.peer_origins().unwrap().count(), 64);

  // A 65th distinct valid origin does not fit -> skipped without closing,
  // marking OriginInfo::is_complete() == false.
  let _ = full.poll_event();
  let extra_n = origin::encode_origin_frame(["https://o99.io"], &mut buf).unwrap();
  {
    let mut f = full
      .handle_stream(StreamId::new(3), &buf[..extra_n], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!full.is_failed());
  assert_eq!(full.peer_origins().unwrap().count(), 64);
  assert_eq!(
    full.poll_event(),
    Some(Event::Origin(OriginInfo::with_complete(1, 16, false)))
  );
}

/// An origin that takes 72 octets of the 1,024 for those that a client keeps.
fn long_origin(letter: u8) -> std::string::String {
  let label = char::from(letter).to_string().repeat(54);
  std::format!("https://{label}.example")
}

/// A started client whose peer has sent its SETTINGS and 14 long origins, one frame each.
fn client_with_long_origins() -> Connection<Client, General> {
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut buf = [0u8; 128];
  for letter in b'a'..b'a' + 14 {
    let n = origin::encode_origin_frame([long_origin(letter).as_str()], &mut buf).unwrap();
    wire.extend_from_slice(&buf[..n]);
  }
  let mut scratch = [0u8; 256];
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.peer_origins().unwrap().count(), 14);
  let _ = client.poll_event();
  client
}

#[test]
fn origin_ignores_invalid_entries_even_when_retained_storage_is_full() {
  let mut scratch = [0u8; 256];
  // 16 octets are left, and `https://a` takes 2 + 9 of them: not enough for another.
  let mut client = client_with_long_origins();

  let mut frame_buf = [0u8; 64];
  let n_a = origin::encode_origin_frame(["https://a"], &mut frame_buf).unwrap();
  let mut wire = frame_buf[..n_a].to_vec();
  // Saturated buffer now receives an invalid 1-byte origin `!` (`0c 03 00 01 21`),
  // a non-canonical default-port origin `https://a:443`, and a duplicate `https://a`.
  wire.extend_from_slice(&[0x0c, 0x03, 0x00, 0x01, b'!']);
  let noncanon = b"https://a:443";
  wire.extend_from_slice(&[0x0c, (2 + noncanon.len()) as u8, 0x00, noncanon.len() as u8]);
  wire.extend_from_slice(noncanon);
  wire.extend_from_slice(&frame_buf[..n_a]);

  // Feed 1 byte at a time: invalid, non-canonical, and duplicate entries MUST
  // all be ignored cleanly without closing the connection.
  for chunk in wire.chunks(1) {
    let mut f = client
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  let retained: Vec<&str> = client.peer_origins().unwrap().skip(14).collect();
  assert_eq!(retained, ["https://a"]);
  let _ = client.poll_event();

  // A genuinely valid distinct origin (`https://b`) that does not fit is skipped
  // cleanly without closing, reporting OriginInfo::is_complete() == false.
  let n_b = origin::encode_origin_frame(["https://b"], &mut frame_buf).unwrap();
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &frame_buf[..n_b], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  let retained: Vec<&str> = client.peer_origins().unwrap().skip(14).collect();
  assert_eq!(retained, ["https://a"]);
  assert_eq!(
    client.poll_event(),
    Some(Event::Origin(OriginInfo::with_complete(1, 11, false)))
  );
}

#[test]
fn goaway_not_starved_by_continuous_priority_updates() {
  let mut server = Connection::<Server, General>::new(Limits::new());
  server.start().unwrap();
  let mut scratch = [0u8; 256];

  let mut prio_frame = [0u8; 32];
  let plen = frame::encode_priority_update(
    PriorityTarget::Request(StreamId::new(0)),
    Priority::new(1, true).unwrap(),
    &mut prio_frame,
  )
  .unwrap();

  // Initial control stream: SETTINGS + PRIORITY_UPDATE + GOAWAY(0).
  let mut init = Vec::from([0x00u8, 0x04, 0x00]);
  init.extend_from_slice(&prio_frame[..plen]);
  init.extend_from_slice(&[0x07, 0x01, 0x00]);
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &init, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }

  // Feed another PRIORITY_UPDATE on every read while polling only one event per
  // read: Event::GoAway(0) must be delivered immediately rather than starved.
  let mut saw_goaway = false;
  for _ in 0..4 {
    if server.poll_event() == Some(Event::GoAway(0)) {
      saw_goaway = true;
      break;
    }
    let mut f = server
      .handle_stream(StreamId::new(2), &prio_frame[..plen], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(
    saw_goaway,
    "Event::GoAway must not be starved by continuous PRIORITY_UPDATE frames"
  );
}

#[test]
fn same_target_priority_update_coalesces_to_newest() {
  let mut scratch = [0u8; 256];
  let mut f1 = [0u8; 32];
  let mut f2 = [0u8; 32];
  let n1 = frame::encode_priority_update(
    PriorityTarget::Request(StreamId::new(0)),
    Priority::new(7, false).unwrap(),
    &mut f1,
  )
  .unwrap();
  let n2 = frame::encode_priority_update(
    PriorityTarget::Request(StreamId::new(0)),
    Priority::new(0, true).unwrap(),
    &mut f2,
  )
  .unwrap();

  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  wire.extend_from_slice(&f1[..n1]);
  wire.extend_from_slice(&f2[..n2]);

  // The second update for stream 0 replaces u=7 with u=0, i, and takes no second place.
  let mut server = Connection::<Server, General>::new(Limits::new().with_max_events(2));
  server.start().unwrap();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    server.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_request(
      StreamId::new(0),
      Priority::new(0, true).unwrap()
    )))
  );
  assert_eq!(server.poll_event(), None);
}

#[test]
fn goaway_never_delays_queued_lifecycle_events_behind_advisory() {
  let mut scratch = [0u8; 256];
  let mut h = Harness::<Tunnel>::new();
  h.exchange_settings();

  // Client sends PRIORITY_UPDATE first, then CONNECT request, then server
  // accepts (queue has [PriorityUpdate, Established]), then client sends
  // decreasing GOAWAY(8) and GOAWAY(4).
  let mut pbuf = [0u8; 32];
  let plen = frame::encode_priority_update(
    PriorityTarget::Request(StreamId::new(0)),
    Priority::new(2, false).unwrap(),
    &mut pbuf,
  )
  .unwrap();
  {
    let mut f = h
      .server
      .handle_stream(StreamId::new(2), &pbuf[..plen], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  h.client.open_with(&CONNECT_REQUEST[..]).unwrap();
  let req_wire = h.client.poll_transmit().unwrap().bytes().to_vec();
  h.server
    .provide_stream(StreamRole::Request, StreamId::new(0));
  {
    let mut f = h
      .server
      .handle_stream(StreamId::new(0), &req_wire, &mut scratch)
      .unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    assert!(f.next().unwrap().is_none());
  }
  h.server.accept_with(&RESPONSE[..]).unwrap();
  // Client sends GOAWAY(8) on control stream.
  {
    let mut f = h
      .server
      .handle_stream(StreamId::new(2), &[0x07, 0x01, 0x08], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  // Poll 1 MUST deliver Established ahead of GOAWAY despite PriorityUpdate at head!
  assert_eq!(h.server.poll_event(), Some(Event::Established));
  // Decreasing GOAWAY(4) arrives: next poll delivers GoAway(4), then PriorityUpdate.
  {
    let mut f = h
      .server
      .handle_stream(StreamId::new(2), &[0x07, 0x01, 0x04], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(h.server.poll_event(), Some(Event::GoAway(4)));
  assert!(matches!(
    h.server.poll_event(),
    Some(Event::PriorityUpdate(_))
  ));
}

#[test]
fn established_connect_tunnel_rejects_origin_on_next_and_drop_drain() {
  let mut scratch = [0u8; 256];
  // Case 1: Live `Frames::next` on established CONNECT tunnel rejects ORIGIN.
  let mut h = Harness::<Tunnel>::new();
  h.run_until_established();
  {
    let mut frames = h
      .server
      .handle_stream(
        StreamId::new(0),
        &[0x0c, 0x00, 0x00, 0x02, b'h', b'i'],
        &mut scratch,
      )
      .unwrap();
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  assert!(h.server.is_failed());
  assert_eq!(
    h.server.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );

  // Case 2: Drop-draining `Frames` on established CONNECT tunnel also rejects ORIGIN.
  let mut h2 = Harness::<Tunnel>::new();
  h2.run_until_established();
  {
    let _frames = h2
      .server
      .handle_stream(StreamId::new(0), &[0x0c, 0x00], &mut scratch)
      .unwrap();
  }
  assert!(h2.server.is_failed());
  assert_eq!(
    h2.server.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
  // Case 3: General mode CONNECT 403 ignores ORIGIN (no tunnel established);
  // CONNECT 2xx rejects ORIGIN with H3_FRAME_UNEXPECTED (connection error).
  let mut hg = Harness::<General>::new();
  hg.exchange_settings();
  let s0 = StreamId::new(0);
  hg.client.open_request(s0, &CONNECT_REQUEST[..]).unwrap();
  hg.pump();
  let deny: [(&str, &str); 1] = [(":status", "403")];
  hg.server.send_response(s0, &deny[..], true).unwrap();
  hg.pump();
  {
    let mut frames = hg
      .client
      .handle_stream(s0, &[0x0c, 0x00, 0x00, 0x02, b'n', b'o'], &mut scratch)
      .unwrap();
    assert!(matches!(frames.next().unwrap(), Some(Frame::Data(d)) if d.payload() == b"no"));
    assert!(frames.next().unwrap().is_none());
  }
  assert!(!hg.client.is_failed());

  let s4 = StreamId::new(4);
  hg.client.open_request(s4, &CONNECT_REQUEST[..]).unwrap();
  hg.pump();
  hg.server.send_response(s4, &RESPONSE[..], true).unwrap();
  hg.pump();
  {
    let mut frames = hg
      .client
      .handle_stream(s4, &[0x0c, 0x00], &mut scratch)
      .unwrap();
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  assert!(hg.client.is_failed());
  assert_eq!(
    hg.client.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
}

#[test]
fn remove_peer_origin_after_421_mid_staged_entry_and_strict_prefix() {
  let mut scratch = [0u8; 256];
  let mut fbuf = [0u8; 256];

  // 1) Removing a committed origin after HTTP 421 while another entry is being
  //    staged shifts the staged entry down intact and allows re-advertisement.
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  let n_ab = origin::encode_origin_frame(["https://a", "https://b"], &mut fbuf).unwrap();
  let mut init = Vec::from([0x00u8, 0x04, 0x00]);
  init.extend_from_slice(&fbuf[..n_ab]);
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &init, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    client.poll_event(),
    Some(Event::Origin(OriginInfo::new(2, 22)))
  );

  // Split a new entry `https://c` mid-body, remove `https://a` mid-fragment, then finish `https://c`.
  let n_c = origin::encode_origin_frame(["https://c"], &mut fbuf).unwrap();
  let split = 4 + 5;
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &fbuf[..split], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(client.remove_peer_origin("https://a"));
  assert!(!client.remove_peer_origin("https://a"));
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &fbuf[split..n_c], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  // The second frame carried 1 origin (`https://c`, 9+2 = 11 bytes).
  assert_eq!(
    client.poll_event(),
    Some(Event::Origin(OriginInfo::new(1, 11)))
  );
  let after: Vec<&str> = client.peer_origins().unwrap().collect();
  assert_eq!(after, ["https://b", "https://c"]);

  // Re-advertising `https://a` after 421 succeeds cleanly.
  let n_a = origin::encode_origin_frame(["https://a"], &mut fbuf).unwrap();
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &fbuf[..n_a], &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let final_origins: Vec<&str> = client.peer_origins().unwrap().collect();
  assert_eq!(final_origins, ["https://b", "https://c", "https://a"]);

  // 2) Shorter origin that is a strict prefix of a longer retained origin
  //    (`https://a.uk` vs `https://a.uk:8443`) is NOT misclassified as a duplicate.
  let mut c2 = Connection::<Client, General>::new(Limits::new());
  c2.start().unwrap();
  let n_both =
    origin::encode_origin_frame(["https://a.uk:8443", "https://a.uk"], &mut fbuf).unwrap();
  let mut w2 = Vec::from([0x00u8, 0x04, 0x00]);
  w2.extend_from_slice(&fbuf[..n_both]);
  {
    let mut f = c2
      .handle_stream(StreamId::new(3), &w2, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let r2: Vec<&str> = c2.peer_origins().unwrap().collect();
  assert_eq!(r2, ["https://a.uk:8443", "https://a.uk"]);
}

#[test]
fn origin_oversized_frame_65_entries_and_small_ctrl_buf_skip_without_closing() {
  let mut scratch = [0u8; 256];

  // 1) A 1,025-byte ORIGIN frame (1 byte above 1,024) skips the tail cleanly
  //    without closing, sets OriginInfo::is_complete() == false, and processes
  //    the subsequent GOAWAY(8).
  let mut c1 = Connection::<Client, General>::new(Limits::new());
  c1.start().unwrap();
  let mut w1 = Vec::from([0x00u8, 0x04, 0x00]);
  let mut payload1 = Vec::new();
  for i in 0..64u8 {
    let s = std::format!("https://o{i:02}.io");
    assert_eq!(s.len(), 14);
    payload1.extend_from_slice(&(s.len() as u16).to_be_bytes());
    payload1.extend_from_slice(s.as_bytes());
  }
  payload1.push(0x00); // 1025th byte
  assert_eq!(payload1.len(), 1025);
  let mut hdr = [0u8; 8];
  let hn =
    frame::encode_header_raw(frame::ORIGIN_FRAME_TYPE, payload1.len() as u64, &mut hdr).unwrap();
  w1.extend_from_slice(&hdr[..hn]);
  w1.extend_from_slice(&payload1);
  w1.extend_from_slice(&[0x07, 0x01, 0x08]); // GOAWAY(8)
  for chunk in w1.chunks(19) {
    let mut f = c1
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!c1.is_failed());
  assert_eq!(c1.peer_origins().unwrap().count(), 64);
  let mut saw_origin = false;
  let mut saw_goaway = false;
  while let Some(ev) = c1.poll_event() {
    match ev {
      Event::Origin(info) => {
        assert_eq!(info.count(), 64);
        assert!(!info.is_complete());
        saw_origin = true;
      }
      Event::GoAway(8) => saw_goaway = true,
      other => panic!("unexpected event: {other:?}"),
    }
  }
  assert!(saw_origin && saw_goaway);

  // 2) Single ORIGIN frame carrying 65 short valid entries (< 1,024 bytes total)
  //    retains 64, skips the 65th, reports is_complete() == false, and keeps going.
  let mut c2 = Connection::<Client, General>::new(Limits::new());
  c2.start().unwrap();
  let mut payload2 = Vec::new();
  for i in 0..65u8 {
    let s = std::format!("https://a{i:02}");
    payload2.extend_from_slice(&(s.len() as u16).to_be_bytes());
    payload2.extend_from_slice(s.as_bytes());
  }
  assert!(payload2.len() < 1024);
  let mut w2 = Vec::from([0x00u8, 0x04, 0x00]);
  let hn =
    frame::encode_header_raw(frame::ORIGIN_FRAME_TYPE, payload2.len() as u64, &mut hdr).unwrap();
  w2.extend_from_slice(&hdr[..hn]);
  w2.extend_from_slice(&payload2);
  w2.extend_from_slice(&[0x07, 0x01, 0x04]); // GOAWAY(4)
  {
    let mut f = c2
      .handle_stream(StreamId::new(3), &w2, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!c2.is_failed());
  assert_eq!(c2.peer_origins().unwrap().count(), 64);
  let mut saw_origin = false;
  let mut saw_goaway = false;
  while let Some(ev) = c2.poll_event() {
    match ev {
      Event::Origin(info) => {
        assert_eq!(info.count(), 65);
        assert!(!info.is_complete());
        saw_origin = true;
      }
      Event::GoAway(4) => saw_goaway = true,
      other => panic!("unexpected event: {other:?}"),
    }
  }
  assert!(saw_origin && saw_goaway);

  // 3) A 72-byte entry where 16 bytes are left is skipped while a following
  //    smaller entry fits and is retained, reporting is_complete() == false.
  let mut c3 = client_with_long_origins();
  let long_origin = long_origin(b'z');
  assert_eq!(long_origin.len(), 70);
  let mut fbuf = [0u8; 128];
  let fn_ = origin::encode_origin_frame([long_origin.as_str(), "https://ok"], &mut fbuf).unwrap();
  let mut w3 = fbuf[..fn_].to_vec();
  w3.extend_from_slice(&[0x07, 0x01, 0x00]); // GOAWAY(0)
  for chunk in w3.chunks(7) {
    let mut f = c3
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!c3.is_failed());
  let retained: Vec<&str> = c3.peer_origins().unwrap().skip(14).collect();
  assert_eq!(retained, ["https://ok"]);
  let mut saw_origin = false;
  let mut saw_goaway = false;
  while let Some(ev) = c3.poll_event() {
    match ev {
      Event::Origin(info) => {
        assert_eq!(info.count(), 2);
        assert!(!info.is_complete());
        saw_origin = true;
      }
      Event::GoAway(0) => saw_goaway = true,
      other => panic!("unexpected event: {other:?}"),
    }
  }
  assert!(saw_origin && saw_goaway);
}

#[test]
fn proxy_client_set_ignore_origin_skips_oversized_and_mid_fragment_origin_frames() {
  let mut scratch = [0u8; 256];
  let mut client = Connection::<Client, General>::new(Limits::new());
  assert!(!client.ignore_origin());
  client.set_ignore_origin(true);
  assert!(client.ignore_origin());
  client.start().unwrap();

  // Build an ORIGIN frame larger than MAX_ORIGIN_PAYLOAD_LEN (2048 bytes payload)
  // followed by a valid GOAWAY(8): proxy client MUST skip ORIGIN cleanly without
  // ExcessiveLoad and still process subsequent frames.
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut hdr = [0u8; 8];
  let hlen = frame::encode_header_raw(frame::ORIGIN_FRAME_TYPE, 2048, &mut hdr).unwrap();
  wire.extend_from_slice(&hdr[..hlen]);
  wire.resize(wire.len() + 2048, b'X');
  wire.extend_from_slice(&[0x07, 0x01, 0x08]);

  for chunk in wire.chunks(37) {
    let mut f = client
      .handle_stream(StreamId::new(3), chunk, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  assert!(client.peer_origins().is_none());
  assert_eq!(client.poll_event(), Some(Event::GoAway(8)));
  assert_eq!(client.poll_event(), None);

  // Enabling set_ignore_origin(true) mid-fragmented ORIGIN skips its remainder cleanly.
  let mut c2 = Connection::<Client, General>::new(Limits::new());
  c2.start().unwrap();
  let mut fbuf = [0u8; 64];
  let n = origin::encode_origin_frame(["https://example.com"], &mut fbuf).unwrap();
  let mut part1 = Vec::from([0x00u8, 0x04, 0x00]);
  part1.extend_from_slice(&fbuf[..6]);
  {
    let mut f = c2
      .handle_stream(StreamId::new(3), &part1, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  c2.set_ignore_origin(true);
  let mut part2 = fbuf[6..n].to_vec();
  part2.extend_from_slice(&[0x07, 0x01, 0x04]);
  {
    let mut f = c2
      .handle_stream(StreamId::new(3), &part2, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!c2.is_failed());
  assert!(c2.peer_origins().is_none());
  assert_eq!(c2.poll_event(), Some(Event::GoAway(4)));
}

#[test]
fn goaway_does_not_split_partially_written_control_frame() {
  // Server: partially write ORIGIN (1 byte), call goaway(), verify remaining
  // ORIGIN bytes finish BEFORE GOAWAY starts (even after a consume(0) stall).
  let mut server = Connection::<Server, General>::new(Limits::new());
  server.start().unwrap();
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  while server.poll_transmit().is_some() {}

  server.send_origin(core::iter::empty::<&str>()).unwrap();
  let mut emitted = Vec::new();
  {
    let tx = server.poll_transmit().expect("origin frame");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    assert_eq!(tx.bytes(), &[0x0c, 0x00]);
    emitted.push(tx.bytes()[0]);
  }
  server.consume_transmit(1);
  // Arm GOAWAY while ORIGIN is half-written.
  assert_eq!(server.goaway(), Ok(Some(0)));
  // Simulate zero-progress retry on ORIGIN: GOAWAY must STILL wait.
  {
    let tx = server.poll_transmit().expect("origin remainder");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    assert_eq!(tx.bytes(), &[0x00]);
  }
  server.consume_transmit(0);
  {
    let tx = server.poll_transmit().expect("origin remainder retry");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    assert_eq!(tx.bytes(), &[0x00]);
    emitted.extend_from_slice(tx.bytes());
  }
  // Next poll implicitly acks ORIGIN and emits GOAWAY cleanly after it.
  {
    let tx = server.poll_transmit().expect("goaway after origin");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    assert_eq!(tx.bytes(), &[0x07, 0x01, 0x00]);
    emitted.extend_from_slice(tx.bytes());
  }
  assert_eq!(emitted, [0x0c, 0x00, 0x07, 0x01, 0x00]);

  // Reverse direction: partially write GOAWAY (1 byte), stall with consume(0),
  // enqueue ORIGIN on ControlOut: GOAWAY MUST finish before ORIGIN starts!
  let mut server2 = Connection::<Server, General>::new(Limits::new());
  server2.start().unwrap();
  server2.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  while server2.poll_transmit().is_some() {}
  assert_eq!(server2.goaway(), Ok(Some(0)));
  let mut emitted2 = Vec::new();
  {
    let tx = server2.poll_transmit().expect("goaway");
    assert_eq!(tx.bytes(), &[0x07, 0x01, 0x00]);
    emitted2.push(tx.bytes()[0]);
  }
  server2.consume_transmit(1);
  // Stall GOAWAY on next poll and enqueue ORIGIN behind it.
  {
    let tx = server2.poll_transmit().expect("goaway remainder");
    assert_eq!(tx.bytes(), &[0x01, 0x00]);
  }
  server2.consume_transmit(0);
  server2.send_origin(core::iter::empty::<&str>()).unwrap();
  {
    let tx = server2.poll_transmit().expect("goaway must finish first");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    assert_eq!(tx.bytes(), &[0x01, 0x00]);
    emitted2.extend_from_slice(tx.bytes());
  }
  {
    let tx = server2.poll_transmit().expect("origin after goaway");
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(3)));
    assert_eq!(tx.bytes(), &[0x0c, 0x00]);
    emitted2.extend_from_slice(tx.bytes());
  }
  assert_eq!(emitted2, [0x07, 0x01, 0x00, 0x0c, 0x00]);

  // Client: partially write PRIORITY_UPDATE (1 byte), call goaway(), verify
  // PRIORITY_UPDATE finishes before GOAWAY starts.
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  client.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  while client.poll_transmit().is_some() {}
  client
    .send_priority_update(PriorityTarget::Request(StreamId::new(0)), Priority::DEFAULT)
    .unwrap();
  let mut c_emitted = Vec::new();
  let full_prio_len;
  {
    let tx = client.poll_transmit().expect("priority update");
    full_prio_len = tx.bytes().len();
    assert!(full_prio_len > 1);
    c_emitted.push(tx.bytes()[0]);
  }
  client.consume_transmit(1);
  assert_eq!(client.goaway(), Ok(Some(0)));
  {
    let tx = client.poll_transmit().expect("priority update remainder");
    assert_eq!(tx.bytes().len(), full_prio_len - 1);
    c_emitted.extend_from_slice(tx.bytes());
  }
  {
    let tx = client.poll_transmit().expect("client goaway");
    assert_eq!(tx.bytes(), &[0x07, 0x01, 0x00]);
    c_emitted.extend_from_slice(tx.bytes());
  }
  let (hlen, hdr) = frame::decode_header(&c_emitted).unwrap();
  assert_eq!(hdr.kind(), frame::FrameKind::PriorityUpdateRequest);
  let goaway_off = hlen + hdr.length() as usize;
  assert_eq!(&c_emitted[goaway_off..], &[0x07, 0x01, 0x00]);
}

#[test]
fn priority_updates_never_suppress_lifecycle_events_at_capacities_1_through_5() {
  let mut scratch = [0u8; 256];
  let mut prio_wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut frame_buf = [0u8; 32];
  for i in 0..8u64 {
    let n = frame::encode_priority_update(
      PriorityTarget::Request(StreamId::new(i * 4)),
      Priority::new((i % 8) as u8, false).unwrap(),
      &mut frame_buf,
    )
    .unwrap();
    prio_wire.extend_from_slice(&frame_buf[..n]);
  }

  // Verify Reset delivery across capacities 1..=5 even when the queue is
  // completely filled with advisory PriorityUpdate events first.
  for cap in 1..=5usize {
    let mut server = Connection::<Server>::new(Limits::new().with_max_events(cap));
    server.start().unwrap();
    {
      let mut f = server
        .handle_stream(StreamId::new(2), &prio_wire, &mut scratch)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    server.handle_stream_reset(StreamId::new(0), H3Error::RequestCancelled.code());
    let mut saw_reset = false;
    while let Some(ev) = server.poll_event() {
      if ev == Event::Reset(H3Error::RequestCancelled.code()) {
        saw_reset = true;
      }
    }
    assert!(saw_reset, "Reset lost at event queue capacity {cap}");
  }

  // Verify Established + deferred PeerClosed both survive across capacities 2..=5
  // even when advisory PriorityUpdate events completely filled the queue first.
  let mut connect_client = Connection::<Client>::new(Limits::new());
  connect_client.start().unwrap();
  while connect_client.poll_transmit().is_some() {}
  let mut srv_settings_conn = Connection::<Server>::new(Limits::new());
  srv_settings_conn.start().unwrap();
  let srv_settings_wire = srv_settings_conn.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = connect_client
      .handle_stream(StreamId::new(3), &srv_settings_wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  connect_client.open_with(&CONNECT_REQUEST[..]).unwrap();
  let connect_req_wire = connect_client.poll_transmit().unwrap().bytes().to_vec();

  for cap in 2..=5usize {
    let mut server = Connection::<Server>::new(Limits::new().with_max_events(cap));
    server.start().unwrap();
    while server.poll_transmit().is_some() {}
    {
      let mut f = server
        .handle_stream(StreamId::new(2), &prio_wire, &mut scratch)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    {
      let mut f = server
        .handle_stream(StreamId::new(0), &connect_req_wire, &mut scratch)
        .unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    let _ = server.handle_stream_fin(StreamId::new(0));
    server.accept_with(&RESPONSE[..]).unwrap();
    let mut events = Vec::new();
    while let Some(ev) = server.poll_event() {
      events.push(ev);
    }
    assert!(
      events.contains(&Event::Established),
      "Established lost at capacity {cap}: {events:?}"
    );
    assert!(
      events.contains(&Event::PeerClosed),
      "deferred PeerClosed lost at capacity {cap}: {events:?}"
    );
  }
}

#[test]
fn priority_update_burst_does_not_starve_lifecycle_events() {
  let mut server = Connection::<Server, Tunnel>::new(Limits::new());
  server.start().unwrap();
  let mut scratch = [0u8; 256];
  let mut wire = Vec::from([0x00u8, 0x04, 0x00]);
  let mut frame_buf = [0u8; 32];
  for i in 0..16u64 {
    let n = frame::encode_priority_update(
      PriorityTarget::Request(StreamId::new(i * 4)),
      Priority::new((i % 8) as u8, (i & 1) == 1).unwrap(),
      &mut frame_buf,
    )
    .unwrap();
    wire.extend_from_slice(&frame_buf[..n]);
  }
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &wire, &mut scratch)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  // Tunnel request stream reset must still fit into the reserved lifecycle headroom.
  server.provide_stream(StreamRole::Request, StreamId::new(0));
  server.handle_stream_reset(StreamId::new(0), H3Error::RequestCancelled.code());
  let mut saw_reset = false;
  let mut prio_count = 0usize;
  while let Some(ev) = server.poll_event() {
    match ev {
      Event::PriorityUpdate(_) => prio_count += 1,
      Event::Reset(code) if code == H3Error::RequestCancelled.code() => saw_reset = true,
      _ => {}
    }
  }
  assert!(prio_count > 0);
  assert!(
    saw_reset,
    "advisory PRIORITY_UPDATE burst must not drop Reset"
  );
}

/// An HTTP datagram as a driver sends it: the header that the connection gives, and the
/// payload behind it.
fn datagram<Ro: Role, Mo: Mode>(
  conn: &Connection<Ro, Mo>,
  id: StreamId,
  payload: &[u8],
) -> Result<Vec<u8>, Error> {
  let mut wire = conn.start_datagram(id, payload.len())?.header().to_vec();
  wire.extend_from_slice(payload);
  Ok(wire)
}

/// The header has the length that the stream's ID asks for, and with the payload behind it
/// the datagram is what the codec writes.
#[test]
fn a_datagram_is_its_header_and_the_payload() {
  let mut h = Harness::<General>::new();
  h.client.enable_h3_datagram(1200).unwrap();
  h.server.enable_h3_datagram(1200).unwrap();
  h.client.set_peer_max_datagram_size(Some(1200));
  h.exchange_settings();
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  for (quarter, header) in [
    (0, 1),
    (63, 1),
    (64, 2),
    (16_383, 2),
    (16_384, 4),
    ((1 << 30) - 1, 4),
    (1 << 30, 8),
    ((1 << 60) - 1, 8),
  ] {
    let id = StreamId::new(quarter * 4);
    let mut out = Vec::new();
    h.client.open_request_into(id, get, &mut out).unwrap();
    assert_eq!(
      h.client.start_datagram(id, 0),
      Err(Error::DatagramUnsupported)
    );
    h.client.enable_stream_datagrams(id).unwrap();
    let most = h.client.max_datagram_payload_size(id).unwrap();
    assert_eq!(most, 1199 - header);
    let payload = std::vec![0xa5; most + 1];
    for len in [0, 1, 100, most] {
      let start = h.client.start_datagram(id, len).unwrap();
      assert_eq!(start.header().len(), header);
      let mut wire = [0u8; 1200];
      let n = crate::datagram::encode_http_datagram(id, &payload[..len], &mut wire).unwrap();
      assert_eq!(
        datagram(&h.client, id, &payload[..len]).unwrap(),
        &wire[..n]
      );
    }
    assert_eq!(
      h.client.start_datagram(id, most + 1),
      Err(Error::DatagramTooLarge)
    );
    assert_eq!(
      h.client.start_datagram(id, usize::MAX),
      Err(Error::DatagramTooLarge)
    );
  }
}

#[test]
fn h3_datagram_negotiation_and_roundtrip_client_and_server() {
  let mut h = Harness::<General>::new();
  assert!(!h.client.can_receive_datagrams());
  assert!(!h.client.can_send_datagrams());
  assert!(!h.client.datagrams_negotiated());

  // Toggle on/off before start() is allowed.
  h.client.enable_h3_datagram(1200).unwrap();
  assert!(h.client.can_receive_datagrams());
  h.client.enable_h3_datagram(0).unwrap();
  assert!(!h.client.can_receive_datagrams());
  h.client.enable_h3_datagram(1200).unwrap();
  h.server.enable_h3_datagram(1200).unwrap();

  h.client.set_peer_max_datagram_size(Some(1200));
  h.server.set_peer_max_datagram_size(Some(1200));
  assert_eq!(h.client.peer_max_datagram_size(), Some(1200));
  assert_eq!(h.client.local_max_datagram_size(), 1200);
  h.exchange_settings();

  // Calling enable_h3_datagram after start() is rejected.
  assert_eq!(
    h.client.enable_h3_datagram(1500),
    Err(Error::Protocol(H3Error::SettingsError))
  );
  assert!(h.client.datagrams_negotiated());
  assert!(h.server.datagrams_negotiated());
  // Untracked streams report None from max_datagram_payload_size (ineligible).
  assert_eq!(h.client.max_datagram_payload_size(StreamId::new(0)), None);
  assert_eq!(h.client.max_datagram_payload_size(StreamId::new(256)), None);
  assert_eq!(h.client.max_datagram_payload_size(StreamId::new(1)), None);

  let s0 = StreamId::new(0);
  let s256 = StreamId::new(256);
  let udp_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
    crate::capsule::CAPSULE_PROTOCOL_HEADER,
  ];
  crate::connect_udp::validate_connect_udp_request(udp_req.iter().copied()).unwrap();
  h.client.open_request(s0, udp_req).unwrap();
  h.client.open_request(s256, udp_req).unwrap();
  // RFC 9221 §3: max_datagram_frame_size includes the 1-byte minimum QUIC DATAGRAM
  // frame type (0x30), plus the 1-byte Quarter Stream ID for stream 0 (1200 - 1 - 1).
  assert_eq!(h.client.max_datagram_payload_size(s0), Some(1198));
  // Quarter Stream ID 64 (stream 256) uses a 2-byte varint (1200 - 1 - 2).
  assert_eq!(h.client.max_datagram_payload_size(s256), Some(1197));
  h.pump();

  // Server cannot send datagrams before sending its final response (SendState::Idle).
  assert_eq!(h.server.max_datagram_payload_size(s0), None);
  assert_eq!(
    datagram(&h.server, s0, b"\x00early"),
    Err(Error::Protocol(H3Error::FrameUnexpected))
  );

  // Client CAN send optimistic datagrams immediately after open_request.
  let mut udp_buf = [0u8; 32];
  let ulen = crate::connect_udp::encode_udp_payload(b"client-hello", &mut udp_buf).unwrap();
  let wire = datagram(&h.client, s0, &udp_buf[..ulen]).unwrap();
  let rx = h
    .server
    .handle_datagram(&wire)
    .unwrap()
    .expect("live stream datagram");
  assert_eq!(rx.stream_id(), s0);
  let inner = crate::connect_udp::decode_udp_payload(rx.payload()).unwrap();
  assert!(inner.is_udp_packet());
  assert_eq!(inner.payload(), b"client-hello");

  // Server accepts CONNECT-UDP and sends a server->client datagram.
  let resp: &[(&str, &str)] = &[(":status", "200"), crate::capsule::CAPSULE_PROTOCOL_HEADER];
  crate::connect_udp::validate_connect_udp_response(resp.iter().copied()).unwrap();
  h.server.send_response(s0, resp, true).unwrap();
  h.pump();

  let slen = crate::connect_udp::encode_udp_payload(b"server-pong", &mut udp_buf).unwrap();
  let swire = datagram(&h.server, s0, &udp_buf[..slen]).unwrap();
  let crx = h
    .client
    .handle_datagram(&swire)
    .unwrap()
    .expect("client rx datagram");
  assert_eq!(crx.stream_id(), s0);
  let cinner = crate::connect_udp::decode_udp_payload(crx.payload()).unwrap();
  assert_eq!(cinner.payload(), b"server-pong");
}

#[test]
fn h3_datagram_error_paths_limits_and_stream_reset() {
  // Unsolicited datagram when disabled fails connection with H3_DATAGRAM_ERROR.
  let mut c_disabled = Connection::<Client, General>::new(Limits::new());
  c_disabled.start().unwrap();
  assert_eq!(
    c_disabled.handle_datagram(b"\x00hi"),
    Err(H3Error::DatagramError)
  );
  assert!(c_disabled.is_failed());
  assert_eq!(
    c_disabled.poll_event(),
    Some(Event::ConnError(H3Error::DatagramError))
  );
  // Once failed, further handle_datagram calls are no-ops.
  assert_eq!(c_disabled.handle_datagram(b"\x00hi"), Ok(None));

  // Unsolicited datagram before start() fails connection with H3_DATAGRAM_ERROR.
  let mut c_unstarted = Connection::<Client, General>::new(Limits::new());
  c_unstarted.enable_h3_datagram(1200).unwrap();
  assert_eq!(
    c_unstarted.handle_datagram(b"\x00hi"),
    Err(H3Error::DatagramError)
  );
  assert!(c_unstarted.is_failed());

  // Oversize, empty, truncated, and overflow Quarter Stream ID all fail with H3_DATAGRAM_ERROR.
  for bad in [
    &b""[..],
    &b"\x40"[..],
    &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
    &[0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10][..], // len 11 > local_max 10
  ] {
    let mut s = Connection::<Server, General>::new(Limits::new());
    s.enable_h3_datagram(10).unwrap();
    s.start().unwrap();
    assert_eq!(s.handle_datagram(bad), Err(H3Error::DatagramError));
    assert!(s.is_failed());
  }

  // Send errors: WouldBlock before peer SETTINGS, DatagramUnsupported if peer lacks opt-in or QUIC size.
  let mut h_no_dgram = Harness::<General>::new();
  h_no_dgram.client.enable_h3_datagram(1200).unwrap();
  h_no_dgram.client.set_peer_max_datagram_size(Some(1200));
  h_no_dgram.client.start().unwrap();
  assert_eq!(
    datagram(&h_no_dgram.client, StreamId::new(0), b"x"),
    Err(Error::WouldBlock)
  );
  h_no_dgram.exchange_settings(); // server did NOT enable H3_DATAGRAM
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "x"),
  ];
  h_no_dgram
    .client
    .open_request(StreamId::new(0), get)
    .unwrap();
  assert_eq!(
    datagram(&h_no_dgram.client, StreamId::new(0), b"x"),
    Err(Error::DatagramUnsupported)
  );
  // RFC 9297 §2.1.1: server that did NOT send SETTINGS_H3_DATAGRAM=1 locally
  // MUST NOT send datagrams even if the client enabled it.
  h_no_dgram.server.set_peer_max_datagram_size(Some(1200));
  assert!(!h_no_dgram.server.can_send_datagrams());
  assert_eq!(
    datagram(&h_no_dgram.server, StreamId::new(0), b"x"),
    Err(Error::DatagramUnsupported)
  );

  // Full negotiation: size limit, unknown stream drop, and what a reset and a failure end.
  let mut h = Harness::<General>::new();
  h.client.enable_h3_datagram(16).unwrap();
  h.server.enable_h3_datagram(16).unwrap();
  h.client.set_peer_max_datagram_size(Some(16));
  h.server.set_peer_max_datagram_size(Some(16));
  h.exchange_settings();

  let udp_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
    crate::capsule::CAPSULE_PROTOCOL_HEADER,
  ];
  let s0 = StreamId::new(0);
  let s4 = StreamId::new(4);
  h.client.open_request(s0, udp_req).unwrap();
  h.client.open_request(s4, udp_req).unwrap();
  h.pump();

  // Unknown / untracked stream 8 is dropped cleanly without failing connection.
  assert_eq!(h.server.handle_datagram(b"\x02orphan"), Ok(None));
  assert!(!h.server.is_failed());

  // Size limit: 1-byte QUIC frame type + 1-byte qsid + 14-byte payload = 16 fits;
  // 15-byte payload = 17 fails.
  assert_eq!(
    datagram(&h.client, s0, &[0u8; 15]),
    Err(Error::DatagramTooLarge)
  );
  assert_eq!(datagram(&h.client, s0, &[0u8; 14]).unwrap().len(), 15);

  // Resetting s0 ends its datagrams, and those of s4 go on.
  h.client.reset_stream(s0, H3Error::RequestCancelled.code());
  assert_eq!(datagram(&h.client, s0, b"late"), Err(Error::Closed));
  assert_eq!(datagram(&h.client, s4, b"on").unwrap(), b"\x01on");

  // Receiving a datagram on reset stream s0 is dropped cleanly.
  assert_eq!(h.client.handle_datagram(b"\x00late"), Ok(None));
  assert!(!h.client.is_failed());

  // A connection that has failed sends none.
  assert_eq!(h.client.handle_datagram(b""), Err(H3Error::DatagramError));
  assert_eq!(datagram(&h.client, s4, b"late"), Err(Error::Closed));
}

#[test]
fn h3_datagram_settings_gate_eligibility_closure_and_frame_budget() {
  // 1. Local SETTINGS must finish transmitting before datagrams can be sent (RFC 9297 §2.1.1).
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.enable_h3_datagram(1200).unwrap();
  client.set_peer_max_datagram_size(Some(1200));
  client.start().unwrap();
  // Stall local ControlOut SETTINGS with consume_transmit(0).
  let ctrl_tx = client.poll_transmit().expect("ControlOut setup");
  assert_eq!(ctrl_tx.kind(), StreamKind::OpenUni(StreamRole::ControlOut));
  let ctrl_len = ctrl_tx.len();
  client.consume_transmit(0);
  // Feed peer SETTINGS enabling H3_DATAGRAM=1 and CONNECT_PROTOCOL=1.
  let mut scratch = [0u8; 512];
  let peer_ctrl: &[u8] = &[0x00, 0x04, 0x04, 0x08, 0x01, 0x33, 0x01];
  {
    let mut frames = client
      .handle_stream(StreamId::new(3), peer_ctrl, &mut scratch)
      .unwrap();
    while frames.next().unwrap().is_some() {}
  }
  let udp_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
  ];
  let s0 = StreamId::new(0);
  client.open_request(s0, udp_req).unwrap();
  assert!(!client.can_send_datagrams());
  assert_eq!(datagram(&client, s0, b"\x00a"), Err(Error::WouldBlock));
  // Complete writing local ControlOut SETTINGS via consume_transmit(ctrl_len).
  let _ = client.poll_transmit().expect("ControlOut retry");
  client.consume_transmit(ctrl_len);
  assert!(client.can_send_datagrams());
  assert_eq!(datagram(&client, s0, b"\x00a").unwrap(), b"\x00\x00a");

  // 2. Peer max_datagram_frame_size == 1 leaves 0 usable bytes (RFC 9221 §3);
  //    == 2 allows 1-byte QSID + empty payload.
  client.set_peer_max_datagram_size(Some(1));
  assert!(!client.can_send_datagrams());
  assert_eq!(client.max_datagram_payload_size(s0), None);
  assert_eq!(datagram(&client, s0, b""), Err(Error::DatagramTooLarge));
  client.set_peer_max_datagram_size(None);
  assert_eq!(client.peer_max_datagram_size(), None);
  assert!(!client.can_send_datagrams());
  assert_eq!(datagram(&client, s0, b""), Err(Error::DatagramUnsupported));
  client.set_peer_max_datagram_size(Some(usize::MAX));
  assert!(
    client
      .max_datagram_payload_size(s0)
      .is_some_and(|n| n.saturating_add(1) <= (usize::MAX >> 1))
  );
  client.set_peer_max_datagram_size(Some(2));
  assert_eq!(client.max_datagram_payload_size(s0), Some(0));
  assert_eq!(datagram(&client, s0, b"").unwrap(), b"\x00");

  // 3. Ordinary GET streams cannot send or receive datagrams (RFC 9297 §2);
  //    pre-header server streams silently drop; observed GET aborts with 0x33;
  //    peer FIN causes silent discard; finish() ends our own;
  //    RESET_STREAM(H3_DATAGRAM_ERROR) cancels observed server stream.
  let mut h = Harness::<General>::new();
  h.client.enable_h3_datagram(1200).unwrap();
  h.server.enable_h3_datagram(1200).unwrap();
  h.client.set_peer_max_datagram_size(Some(1200));
  h.server.set_peer_max_datagram_size(Some(1200));
  assert_eq!(h.client.peer_max_datagram_size(), Some(1200));
  assert_eq!(h.client.local_max_datagram_size(), 1200);
  h.exchange_settings();

  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  let s_get = StreamId::new(0);
  h.client.open_request(s_get, get).unwrap();
  // Client cannot send datagrams on ordinary GET.
  assert_eq!(
    datagram(&h.client, s_get, b"\x00nope"),
    Err(Error::DatagramUnsupported)
  );
  // Server pre-header stream drops early datagram without failing.
  h.server.provide_stream(StreamRole::Request, s_get);
  assert_eq!(h.server.handle_datagram(b"\x00early"), Ok(None));
  // After GET headers arrive, inbound datagram aborts stream with H3_DATAGRAM_ERROR
  // and returns Ok(None) (stream-scoped reset, connection stays alive).
  h.pump();
  assert_eq!(h.server.handle_datagram(b"\x00bad"), Ok(None));
  assert!(!h.server.is_failed());
  assert_eq!(
    h.server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s_get,
      code: H3Error::DatagramError.code(),
    })
  );

  // Eligible connect-udp stream: peer FIN -> silent discard; local finish -> no more.
  let s_udp = StreamId::new(4);
  h.client.open_request(s_udp, udp_req).unwrap();
  h.pump();
  let resp_200: &[(&str, &str)] = &[(":status", "200")];
  h.server.send_response(s_udp, resp_200, true).unwrap();
  h.pump();
  // Peer FIN on s_udp -> subsequent inbound datagram silently discarded.
  let _ = h.client.handle_stream_fin(s_udp);
  assert_eq!(h.client.handle_datagram(b"\x01after-fin"), Ok(None));
  // Our own go on until our half closes with finish().
  datagram(&h.client, s_udp, b"\x00before-fin").unwrap();
  h.client.finish(s_udp).unwrap();
  assert_eq!(
    datagram(&h.client, s_udp, b"\x00after-fin"),
    Err(Error::Closed)
  );

  // Server receiving RESET_STREAM(H3_DATAGRAM_ERROR) cancels the observed stream.
  let s_abort = StreamId::new(8);
  h.client.open_request(s_abort, udp_req).unwrap();
  h.pump();
  h.server.send_response(s_abort, resp_200, true).unwrap();
  datagram(&h.server, s_abort, b"\x00before-reset").unwrap();
  h.server
    .handle_stream_reset(s_abort, H3Error::DatagramError.code());
  assert_eq!(
    datagram(&h.server, s_abort, b"\x00after-reset"),
    Err(Error::Closed)
  );
  assert!(h.server.stream_is_gone(s_abort));

  // Explicit opt-in enables datagrams on a custom request stream.
  let s_custom = StreamId::new(12);
  h.client.open_request(s_custom, get).unwrap();
  h.client.enable_stream_datagrams(s_custom).unwrap();
  let wire = datagram(&h.client, s_custom, b"custom").unwrap();
  assert_eq!(
    crate::datagram::decode_http_datagram(&wire)
      .unwrap()
      .payload(),
    b"custom"
  );
}

#[test]
fn h3_datagram_protocol_eligibility_rejection_negotiation_and_budget() {
  // 1. Extended CONNECT with non-datagram :protocol ("websocket") does NOT
  //    enable datagrams on General or Tunnel streams; Tunnel server pre-header
  //    datagrams are dropped and observed GET aborts with H3_DATAGRAM_ERROR.
  let mut h = Harness::<General>::new();
  h.client.enable_h3_datagram(1200).unwrap();
  h.server.enable_h3_datagram(1200).unwrap();
  h.client.set_peer_max_datagram_size(Some(1200));
  h.server.set_peer_max_datagram_size(Some(1200));
  assert_eq!(h.client.peer_max_datagram_size(), Some(1200));
  assert_eq!(h.client.local_max_datagram_size(), 1200);
  h.exchange_settings();

  let ws_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "ws.example"),
    (":path", "/chat"),
  ];
  let s_ws = StreamId::new(0);
  h.client.open_request(s_ws, ws_req).unwrap();
  assert_eq!(h.client.max_datagram_payload_size(s_ws), None);
  assert_eq!(
    datagram(&h.client, s_ws, b"nope"),
    Err(Error::DatagramUnsupported)
  );
  h.pump();
  assert_eq!(h.server.handle_datagram(b"\x00nope"), Ok(None));
  assert!(!h.server.is_failed());
  assert_eq!(
    h.server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s_ws,
      code: H3Error::DatagramError.code(),
    })
  );
  // Drain any remaining server signals for s_ws.
  while h.server.poll_transmit().is_some() {}

  // Tunnel server: pre-header datagram discarded; observed GET fails with 0x33.
  let mut ts = Connection::<Server, Tunnel>::new(Limits::new());
  ts.enable_h3_datagram(1200).unwrap();
  ts.set_peer_max_datagram_size(Some(1200));
  ts.start().unwrap();
  while ts.poll_transmit().is_some() {}
  ts.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(ts.handle_datagram(b"\x00early"), Ok(None));
  let get_req: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
  ];
  let mut hdr_frame = [0u8; 256];
  let mut qbuf = [0u8; 200];
  let qlen = crate::qpack::encode_field_section(get_req.iter().copied(), &mut qbuf).unwrap();
  let flen = crate::frame::encode_header(
    crate::frame::FrameType::Headers,
    qlen as u64,
    &mut hdr_frame,
  )
  .unwrap();
  hdr_frame[flen..flen + qlen].copy_from_slice(&qbuf[..qlen]);
  let mut scratch = [0u8; 256];
  {
    let mut frames = ts
      .handle_stream(StreamId::new(0), &hdr_frame[..flen + qlen], &mut scratch)
      .unwrap();
    assert!(matches!(frames.next().unwrap(), Some(Frame::Request(_))));
  }
  assert_eq!(ts.handle_datagram(b"\x00bad"), Err(H3Error::DatagramError));
  assert!(ts.is_failed());

  // 2. Rejected CONNECT-UDP (403): terminal on BOTH server and client;
  //    enable_stream_datagrams cannot reopen a rejected stream; server discards late
  //    optimistic datagrams without delivering them or clobbering the 403 response.
  let udp_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
    crate::capsule::CAPSULE_PROTOCOL_HEADER,
  ];
  let s_rej = StreamId::new(4);
  h.client.open_request(s_rej, udp_req).unwrap();
  assert_eq!(h.client.max_datagram_payload_size(s_rej), Some(1198));
  datagram(&h.client, s_rej, b"\x00optimistic").unwrap();
  h.pump();

  let resp_403: &[(&str, &str)] = &[(":status", "403")];
  h.server.send_response(s_rej, resp_403, true).unwrap();
  // Server side after 403: cannot send, cannot query budget, cannot re-enable,
  // and late optimistic client datagram is discarded (never delivered, 403 intact).
  assert_eq!(h.server.max_datagram_payload_size(s_rej), None);
  assert_eq!(
    datagram(&h.server, s_rej, b"\x00nope"),
    Err(Error::DatagramUnsupported)
  );
  assert_eq!(
    h.server.enable_stream_datagrams(s_rej),
    Err(Error::DatagramUnsupported)
  );
  assert_eq!(h.server.handle_datagram(b"\x01late"), Ok(None));

  // Pump 403 to client: it cannot reopen via enable_stream_datagrams, and a
  // server datagram aborts the stream.
  h.pump();
  assert_eq!(h.client.max_datagram_payload_size(s_rej), None);
  assert_eq!(
    h.client.enable_stream_datagrams(s_rej),
    Err(Error::DatagramUnsupported)
  );
  assert_eq!(
    datagram(&h.client, s_rej, b"\x00after-403"),
    Err(Error::DatagramUnsupported)
  );
  assert_eq!(
    h.client.handle_datagram(b"\x01illegal-server-dgram"),
    Ok(None)
  );
  assert!(!h.client.is_failed());
  assert_eq!(
    h.client.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s_rej,
      code: H3Error::DatagramError.code(),
    })
  );
  while h.client.poll_transmit().is_some() {}

  // 3. General client rejects Extended CONNECT (connect-udp) with
  //    ExtendedConnectUnsupported when peer advertised H3_DATAGRAM=1 WITHOUT
  //    SETTINGS_ENABLE_CONNECT_PROTOCOL=1, without registering the stream.
  let mut c_no_ec = Connection::<Client, General>::new(Limits::new());
  c_no_ec.enable_h3_datagram(1200).unwrap();
  c_no_ec.set_peer_max_datagram_size(Some(1200));
  c_no_ec.start().unwrap();
  while c_no_ec.poll_transmit().is_some() {}
  // Peer control stream: type 0x00, SETTINGS frame len 2, H3_DATAGRAM(0x33)=1 (no 0x08).
  let peer_ctrl_no_ec: &[u8] = &[0x00, 0x04, 0x02, 0x33, 0x01];
  {
    let mut frames = c_no_ec
      .handle_stream(StreamId::new(3), peer_ctrl_no_ec, &mut scratch)
      .unwrap();
    while frames.next().unwrap().is_some() {}
  }
  let s0 = StreamId::new(0);
  assert_eq!(
    c_no_ec.open_request(s0, udp_req),
    Err(Error::ExtendedConnectUnsupported)
  );
  assert!(c_no_ec.poll_transmit().is_none());
  assert_eq!(c_no_ec.max_datagram_payload_size(s0), None);
  // Same stream id can still open a normal GET since nothing was registered.
  c_no_ec.open_request(s0, get_req).unwrap();
  assert_eq!(c_no_ec.max_datagram_payload_size(s0), None);

  // 4. max_datagram_payload_size drops to None after finish() and close().
  let s_live = StreamId::new(8);
  h.client.open_request(s_live, udp_req).unwrap();
  assert_eq!(h.client.max_datagram_payload_size(s_live), Some(1198));
  h.client.finish(s_live).unwrap();
  assert_eq!(h.client.max_datagram_payload_size(s_live), None);

  let s_close = StreamId::new(12);
  h.client.open_request(s_close, udp_req).unwrap();
  assert_eq!(h.client.max_datagram_payload_size(s_close), Some(1198));
  assert_eq!(
    datagram(&h.client, s_close, b"\x00ok").unwrap(),
    b"\x03\x00ok"
  );
  // Terminal connection failure drops can_send_datagrams and payload budget.
  assert_eq!(h.client.handle_datagram(b""), Err(H3Error::DatagramError));
  assert!(!h.client.can_send_datagrams());
  assert_eq!(h.client.max_datagram_payload_size(s_close), None);

  // Tunnel close() (Phase::Closing) also drops can_send_datagrams and budget.
  let mut tc = Connection::<Client, Tunnel>::new(Limits::new());
  tc.enable_h3_datagram(1200).unwrap();
  tc.set_peer_max_datagram_size(Some(1200));
  tc.start().unwrap();
  while tc.poll_transmit().is_some() {}
  let peer_ctrl_ok: &[u8] = &[0x00, 0x04, 0x04, 0x08, 0x01, 0x33, 0x01];
  {
    let mut frames = tc
      .handle_stream(StreamId::new(3), peer_ctrl_ok, &mut scratch)
      .unwrap();
    while frames.next().unwrap().is_some() {}
  }
  tc.open_with(udp_req).unwrap();
  tc.provide_stream(StreamRole::Request, StreamId::new(0));
  assert_eq!(tc.max_datagram_payload_size(StreamId::new(0)), Some(1198));
  tc.close();
  assert!(!tc.can_send_datagrams());
  assert_eq!(tc.max_datagram_payload_size(StreamId::new(0)), None);
}

#[test]
fn h3_tunnel_allows_optimistic_capsules_for_connect_udp_and_ip_only() {
  // Helper: craft coalesced [HEADERS(req)][DATA(DATAGRAM capsule)] bytes.
  let build_coalesced = |req: &[(&str, &str)]| -> Vec<u8> {
    let mut qbuf = [0u8; 256];
    let qlen = crate::qpack::encode_field_section(req.iter().copied(), &mut qbuf).unwrap();
    let mut out = Vec::new();
    let mut fh = [0u8; 16];
    let flen =
      crate::frame::encode_header(crate::frame::FrameType::Headers, qlen as u64, &mut fh).unwrap();
    out.extend_from_slice(&fh[..flen]);
    out.extend_from_slice(&qbuf[..qlen]);
    let mut cap = [0u8; 32];
    let clen = crate::capsule::encode_datagram_capsule(b"\x00opt-pkt", &mut cap).unwrap();
    let dlen =
      crate::frame::encode_header(crate::frame::FrameType::Data, clen as u64, &mut fh).unwrap();
    out.extend_from_slice(&fh[..dlen]);
    out.extend_from_slice(&cap[..clen]);
    out
  };

  let udp_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "Connect-UDP"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
    crate::capsule::CAPSULE_PROTOCOL_HEADER,
  ];
  let ip_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "Connect-IP"),
    (":scheme", "https"),
    (":authority", "vpn.example"),
    (":path", "/ip"),
    crate::capsule::CAPSULE_PROTOCOL_HEADER,
  ];
  let ws_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "ws.example"),
    (":path", "/chat"),
  ];
  let mut scratch = [0u8; 512];

  // 1. CONNECT-UDP and CONNECT-IP in Tunnel mode accept coalesced optimistic
  //    capsule DATA on both live iteration and drop-drain before accept_with.
  for req in [udp_req, ip_req] {
    let wire = build_coalesced(req);
    let mut srv = Connection::<Server, Tunnel>::new(Limits::new());
    srv.start().unwrap();
    while srv.poll_transmit().is_some() {}
    srv.provide_stream(StreamRole::Request, StreamId::new(0));
    let mut got_data = Vec::new();
    {
      let mut frames = srv
        .handle_stream(StreamId::new(0), &wire, &mut scratch)
        .unwrap();
      assert!(matches!(frames.next().unwrap(), Some(Frame::Request(_))));
      match frames.next().unwrap() {
        Some(Frame::Data(chunk)) => got_data.extend_from_slice(chunk.payload()),
        other => panic!(
          "expected optimistic capsule Frame::Data, got {:?}",
          other.is_some()
        ),
      }
      assert!(frames.next().unwrap().is_none());
    }
    assert!(!srv.is_failed());
    let mut cap_buf = [0u8; 32];
    let mut dec = crate::capsule::CapsuleDecoder::with_buffer(&mut cap_buf[..]);
    {
      let mut items = dec.feed(&got_data);
      let cap = items
        .next()
        .unwrap()
        .expect("decoded optimistic capsule")
        .as_capsule()
        .expect("capsule");
      assert_eq!(cap.payload(), b"\x00opt-pkt");
      assert!(items.next().unwrap().is_none());
    }
    assert_eq!(dec.fin(), Ok(()));

    // Drop-drain path also does not falsely fail on optimistic capsule DATA.
    let mut srv_drop = Connection::<Server, Tunnel>::new(Limits::new());
    srv_drop.start().unwrap();
    while srv_drop.poll_transmit().is_some() {}
    srv_drop.provide_stream(StreamRole::Request, StreamId::new(0));
    {
      let _frames = srv_drop
        .handle_stream(StreamId::new(0), &wire, &mut scratch)
        .unwrap();
    }
    assert!(!srv_drop.is_failed());
  }

  // 2. Non-datagram Tunnel protocol ("websocket") still rejects premature
  //    coalesced DATA with H3_MESSAGE_ERROR.
  let ws_wire = build_coalesced(ws_req);
  let mut srv_ws = Connection::<Server, Tunnel>::new(Limits::new());
  srv_ws.start().unwrap();
  while srv_ws.poll_transmit().is_some() {}
  srv_ws.provide_stream(StreamRole::Request, StreamId::new(0));
  {
    let mut frames = srv_ws
      .handle_stream(StreamId::new(0), &ws_wire, &mut scratch)
      .unwrap();
    assert!(matches!(frames.next().unwrap(), Some(Frame::Request(_))));
    assert_eq!(frames.next().err(), Some(H3Error::MessageError));
  }
  assert!(srv_ws.is_failed());
}

#[test]
fn h3_connect_ip_capsule_fallback_over_data_stream() {
  use crate::{
    capsule::{
      CAPSULE_PROTOCOL_HEADER, CapsuleDecoder, CapsuleFilter, DEFAULT_MAX_CAPSULE_PAYLOAD,
      encode_capsule, encode_datagram_capsule,
    },
    connect_ip::{
      AssignedAddress, CAPSULE_ADDRESS_ASSIGN, CAPSULE_ROUTE_ADVERTISEMENT, IpAddressRange,
      decode_address_assign, decode_ip_payload, decode_route_advertisement, encode_address_assign,
      encode_ip_payload, encode_route_advertisement, validate_connect_ip_request,
      validate_connect_ip_response,
    },
  };
  use core::net::{IpAddr, Ipv4Addr};

  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let s0 = StreamId::new(0);
  let req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-ip"),
    (":scheme", "https"),
    (":authority", "vpn.example"),
    (":path", "/ip-tunnel"),
    CAPSULE_PROTOCOL_HEADER,
  ];
  validate_connect_ip_request(req.iter().copied()).unwrap();
  h.client.open_request(s0, req).unwrap();
  h.pump();

  let resp: &[(&str, &str)] = &[(":status", "200"), CAPSULE_PROTOCOL_HEADER];
  validate_connect_ip_response(resp.iter().copied()).unwrap();
  h.server.send_response(s0, resp, true).unwrap();
  h.pump();

  // Server sends ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT + unknown extension + DATAGRAM capsules over DATA.
  let assign = AssignedAddress::new(0, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap();
  let route = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
    IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
    0,
  )
  .unwrap();
  let mut p_assign = [0u8; 32];
  let n_assign = encode_address_assign([assign], &mut p_assign).unwrap();
  let mut p_route = [0u8; 32];
  let n_route = encode_route_advertisement([route], &mut p_route).unwrap();
  let mut p_ip = [0u8; 32];
  let n_ip = encode_ip_payload(b"\x45\x00\x00\x14ip!", &mut p_ip).unwrap();

  let mut stream_payload = Vec::new();
  let mut tmp = [0u8; 64];
  let c1 = encode_capsule(CAPSULE_ADDRESS_ASSIGN, &p_assign[..n_assign], &mut tmp).unwrap();
  stream_payload.extend_from_slice(&tmp[..c1]);
  let c_unk = encode_capsule(0x4242, b"skip-me-unknown-capsule", &mut tmp).unwrap();
  stream_payload.extend_from_slice(&tmp[..c_unk]);
  let c2 = encode_capsule(CAPSULE_ROUTE_ADVERTISEMENT, &p_route[..n_route], &mut tmp).unwrap();
  stream_payload.extend_from_slice(&tmp[..c2]);
  let c3 = encode_datagram_capsule(&p_ip[..n_ip], &mut tmp).unwrap();
  stream_payload.extend_from_slice(&tmp[..c3]);

  h.server
    .send_data_on(s0, crate::backend::copy_from_slice(&stream_payload))
    .unwrap();
  h.pump();

  // Client decodes capsules from the received DATA bytes chunk-by-chunk (1 byte at a time).
  let rx = h.client_rx_for(s0);
  let mut dec = CapsuleDecoder::with_filter(CapsuleFilter::ConnectIp, DEFAULT_MAX_CAPSULE_PAYLOAD);
  let mut got_assign = None;
  let mut got_route = None;
  let mut got_ip = Vec::new();
  for chunk in rx.chunks(1) {
    let mut items = dec.feed(chunk);
    while let Some(item) = items.next().unwrap() {
      let cap = item.as_capsule().expect("capsule");
      match cap.ty() {
        CAPSULE_ADDRESS_ASSIGN => {
          let mut it = decode_address_assign(cap.payload()).unwrap();
          got_assign = it.next();
          assert!(it.next().is_none());
        }
        CAPSULE_ROUTE_ADVERTISEMENT => {
          let mut it = decode_route_advertisement(cap.payload()).unwrap();
          got_route = it.next();
          assert!(it.next().is_none());
        }
        crate::capsule::CAPSULE_TYPE_DATAGRAM => {
          let ip = decode_ip_payload(cap.payload()).unwrap();
          assert!(ip.is_ip_packet());
          got_ip.extend_from_slice(ip.payload());
        }
        other => panic!("unexpected capsule type {other:#x}"),
      }
    }
  }
  dec.fin().unwrap();
  assert_eq!(got_assign, Some(assign));
  assert_eq!(got_route, Some(route));
  assert_eq!(got_ip, b"\x45\x00\x00\x14ip!");
}

// ── RFC 9114 Server Push ─────────────────────────────────────────────────────

const PUSH_PROMISE_GET: &[(&str, &str)] = &[
  (":method", "GET"),
  (":scheme", "https"),
  (":authority", "example.com"),
  (":path", "/asset.js"),
];

const PUSH_PROMISE_GET_ALT: &[(&str, &str)] = &[
  (":method", "GET"),
  (":scheme", "https"),
  (":authority", "example.com"),
  (":path", "/other.js"),
];

const PUSH_RESPONSE_200: &[(&str, &str)] = &[(":status", "200"), ("content-type", "text/js")];

const PUSH_TRAILERS: &[(&str, &str)] = &[("x-checksum", "ok")];

fn push_promise_frame(push_id: u64, headers: &[(&str, &str)]) -> Vec<u8> {
  let mut fs = [0u8; 512];
  let (fs_len, _) = qpack::encode_field_section_from(headers, &mut fs, None).unwrap();
  let mut pid = [0u8; 8];
  let pid_len = varint::encode(push_id, &mut pid).unwrap();
  let mut hdr = [0u8; 16];
  let hlen = frame::encode_header_raw(
    frame::PUSH_PROMISE_FRAME_TYPE,
    (pid_len + fs_len) as u64,
    &mut hdr,
  )
  .unwrap();
  let mut out = Vec::with_capacity(hlen + pid_len + fs_len);
  out.extend_from_slice(&hdr[..hlen]);
  out.extend_from_slice(&pid[..pid_len]);
  out.extend_from_slice(&fs[..fs_len]);
  out
}

fn setup_general_pair_for_push() -> (Connection<Client, General>, Connection<Server, General>) {
  let mut client = Connection::<Client, General>::new(Limits::new());
  let mut server = Connection::<Server, General>::new(Limits::new());
  client.start().unwrap();
  server.start().unwrap();
  let mut sc = [0u8; 512];
  let mut next_c_uni = 2u64;
  let mut next_s_uni = 3u64;
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::OpenUni(role) = tx.kind() {
      let id = StreamId::new(next_c_uni);
      next_c_uni += 4;
      let bytes = tx.bytes().to_vec();
      client.provide_stream(role, id);
      let mut f = server.handle_stream(id, &bytes, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
    }
  }
  while let Some(tx) = server.poll_transmit() {
    if let StreamKind::OpenUni(role) = tx.kind() {
      let id = StreamId::new(next_s_uni);
      next_s_uni += 4;
      let bytes = tx.bytes().to_vec();
      server.provide_stream(role, id);
      let mut f = client.handle_stream(id, &bytes, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
    }
  }
  (client, server)
}

#[test]
fn server_push_end_to_end_promise_and_stream_with_trailers_and_chunking() {
  let (mut client, mut server) = setup_general_pair_for_push();
  assert_eq!(client.local_max_push_id(), None);
  assert_eq!(server.peer_max_push_id(), None);

  let mut sc = [0u8; 512];
  // Open request stream 0.
  let req_id = StreamId::new(0);
  client.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = client.poll_transmit().unwrap().bytes().to_vec();
  server.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = server.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    assert!(f.next().unwrap().is_none());
  }

  // Push is disabled until client sends MAX_PUSH_ID.
  assert_eq!(
    server.send_push_promise(req_id, 0, PUSH_PROMISE_GET),
    Err(Error::Protocol(H3Error::IdError))
  );
  assert_eq!(
    server.open_push_stream(StreamId::new(15), 0),
    Err(Error::Protocol(H3Error::IdError))
  );

  // Client enables push up to push_id = 3.
  client.set_max_push_id(3).unwrap();
  assert_eq!(client.local_max_push_id(), Some(3));
  assert_eq!(
    client.set_max_push_id(2),
    Err(Error::Protocol(H3Error::IdError))
  );
  let max_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.peer_max_push_id(), Some(3));
  assert_eq!(server.poll_event(), Some(Event::MaxPushId(3)));

  // Before push_id 0 is promised, both push PRIORITY_UPDATE and open_push_stream reject it.
  assert_eq!(
    client.send_priority_update(PriorityTarget::Push(0), Priority::DEFAULT),
    Err(Error::Protocol(H3Error::IdError))
  );
  assert_eq!(
    server.open_push_stream(StreamId::new(15), 0),
    Err(Error::Protocol(H3Error::IdError))
  );

  // Server sends PUSH_PROMISE(0) on req_id, followed by a consistent duplicate.
  server
    .send_push_promise(req_id, 0, PUSH_PROMISE_GET)
    .unwrap();
  server
    .send_push_promise(req_id, 0, PUSH_PROMISE_GET)
    .unwrap();
  // Inconsistent duplicate outbound is rejected locally without failing connection.
  assert_eq!(
    server.send_push_promise(req_id, 0, PUSH_PROMISE_GET_ALT),
    Err(Error::Protocol(H3Error::GeneralProtocol))
  );
  let mut promise_wire = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    assert_eq!(tx.kind(), StreamKind::Existing(req_id));
    promise_wire.extend_from_slice(tx.bytes());
  }
  // Deliver promise bytes byte-by-byte to client.
  let mut seen_promises = Vec::new();
  for chunk in promise_wire.chunks(1) {
    let mut f = client.handle_stream(req_id, chunk, &mut sc).unwrap();
    while let Some(frame) = f.next().unwrap() {
      match frame {
        Frame::PushPromise(mut pp) => {
          let push_id = pp.push_id();
          let mut pairs = Vec::new();
          while let Some(p) = pp.headers_mut().next().unwrap() {
            pairs.push((std::string::String::from(p.name()), p.value().to_vec()));
          }
          seen_promises.push((push_id, pairs));
        }
        _ => panic!("expected Frame::PushPromise"),
      }
    }
  }
  assert_eq!(seen_promises.len(), 2);
  assert_eq!(seen_promises[0].0, 0);
  assert_eq!(seen_promises[0].1, seen_promises[1].1);

  // Once promised, client unlocks push PRIORITY_UPDATE (0xf0701) for push_id 0, rejects > 3 or unpromised 1.
  assert_eq!(
    client.send_priority_update(PriorityTarget::Push(4), Priority::DEFAULT),
    Err(Error::Protocol(H3Error::IdError))
  );
  assert_eq!(
    client.send_priority_update(PriorityTarget::Push(1), Priority::DEFAULT),
    Err(Error::Protocol(H3Error::IdError))
  );
  let prio = Priority::new(1, true).unwrap();
  client
    .send_priority_update(PriorityTarget::Push(0), prio)
    .unwrap();
  let prio_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &prio_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    server.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_push(0, prio)))
  );

  // Server opens push stream 15 (server-uni: 15 & 3 == 3) for push_id = 0,
  // sends 200 response + body + trailers + FIN.
  let push_sid = StreamId::new(15);
  // Non-server-uni stream ID is rejected.
  assert_eq!(
    server.open_push_stream(StreamId::new(12), 0),
    Err(Error::Protocol(H3Error::StreamCreation))
  );
  server.open_push_stream(push_sid, 0).unwrap();
  assert_eq!(server.push_id_of(push_sid), Some(0));
  assert_eq!(server.push_stream_of(0), Some(push_sid));
  // Duplicate push stream for same push_id rejected locally.
  assert_eq!(
    server.open_push_stream(StreamId::new(19), 0),
    Err(Error::Protocol(H3Error::IdError))
  );
  server
    .send_response(push_sid, PUSH_RESPONSE_200, true)
    .unwrap();
  server
    .send_data_on(push_sid, crate::backend::copy_from_slice(b"console.log(1)"))
    .unwrap();
  server.send_trailers(push_sid, PUSH_TRAILERS).unwrap();
  server.finish(push_sid).unwrap();
  // Push binding stays alive until queued FIN is actually consumed/flushed to QUIC.
  assert_eq!(server.push_id_of(push_sid), Some(0));

  let mut push_wire = Vec::new();
  let mut saw_fin = false;
  while let Some(tx) = server.poll_transmit() {
    assert_eq!(tx.kind(), StreamKind::Existing(push_sid));
    for seg in tx.segments() {
      push_wire.extend_from_slice(seg);
    }
    if tx.fin() {
      saw_fin = true;
    }
  }
  assert!(saw_fin);
  // Once FIN has flushed out of the transmit ring, server clears the push binding.
  assert_eq!(server.push_id_of(push_sid), None);

  // Deliver the ENTIRE coalesced push stream `[0x01][0x00][HEADERS][DATA][TRAILERS]`
  // in ONE handle_stream call: client must emit Event::PushStream AND yield all frames!
  let mut got_status = std::string::String::new();
  let mut got_body = Vec::new();
  let mut got_trailer = std::string::String::new();
  {
    let mut f = client.handle_stream(push_sid, &push_wire, &mut sc).unwrap();
    while let Some(frame) = f.next().unwrap() {
      match frame {
        Frame::Response {
          interim: false,
          mut headers,
        } => {
          while let Some(p) = headers.next().unwrap() {
            if p.name() == ":status" {
              got_status = std::string::String::from_utf8_lossy(p.value()).into_owned();
            }
          }
        }
        Frame::Data(d) => got_body.extend_from_slice(d.payload()),
        Frame::Trailers(mut headers) => {
          while let Some(p) = headers.next().unwrap() {
            if p.name() == "x-checksum" {
              got_trailer = std::string::String::from_utf8_lossy(p.value()).into_owned();
            }
          }
        }
        _ => panic!("unexpected frame on push stream"),
      }
    }
  }
  assert_eq!(client.poll_event(), Some(Event::PushStream(push_sid)));
  assert_eq!(client.push_id_of(push_sid), Some(0));
  assert_eq!(client.push_stream_of(0), Some(push_sid));
  assert_eq!(got_status, "200");
  assert_eq!(got_body, b"console.log(1)");
  assert_eq!(got_trailer, "ok");

  // Client cannot send on inbound push stream.
  assert_eq!(
    client.send_data_on(push_sid, crate::backend::copy_from_slice(b"nope")),
    Err(Error::Protocol(H3Error::FrameUnexpected))
  );

  // FIN retires push stream on client, while duplicate push stream for push_id 0 stays IdError.
  let _ = client.handle_stream_fin(push_sid);
  assert_eq!(client.push_id_of(push_sid), None);
  assert_eq!(
    client
      .handle_stream(StreamId::new(19), &[0x01, 0x00], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );
  assert_eq!(
    client.poll_event(),
    Some(Event::ConnError(H3Error::IdError))
  );
}

#[test]
fn server_push_cancel_both_directions_emits_correct_quic_abort_frames() {
  let (mut client, mut server) = setup_general_pair_for_push();
  let mut sc = [0u8; 512];
  let req_id = StreamId::new(0);
  client.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = client.poll_transmit().unwrap().bytes().to_vec();
  server.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = server.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    assert!(f.next().unwrap().is_none());
  }
  client.set_max_push_id(5).unwrap();
  let max_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = server.poll_event();

  // Server promises push_id = 1, then opens push stream 15; harness delivers
  // stream 15 to client BEFORE PUSH_PROMISE (RFC 9114 §4.6 reordering).
  server
    .send_push_promise(req_id, 1, PUSH_PROMISE_GET)
    .unwrap();
  while server.poll_transmit().is_some() {}
  let push_sid = StreamId::new(15);
  server.open_push_stream(push_sid, 1).unwrap();
  server
    .send_response(push_sid, PUSH_RESPONSE_200, true)
    .unwrap();
  let mut open_wire = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    for seg in tx.segments() {
      open_wire.extend_from_slice(seg);
    }
  }
  // Queue another DATA chunk + FIN on server that must be purged upon CANCEL_PUSH
  // even after finish() was called (an unsent FIN stays cancellable).
  server
    .send_data_on(push_sid, crate::backend::copy_from_slice(b"discard-me"))
    .unwrap();
  server.finish(push_sid).unwrap();

  // Client receives push stream preamble + 200 HEADERS before PUSH_PROMISE.
  {
    let mut f = client.handle_stream(push_sid, &open_wire, &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.poll_event(), Some(Event::PushStream(push_sid)));

  // Client cannot cancel unpromised push_id 2 locally.
  assert_eq!(
    client.cancel_push(2),
    Err(Error::Protocol(H3Error::IdError))
  );

  // Client cancels known push_id = 1 after push_sid ALREADY arrived:
  // per RFC 9114 §7.2.3, MUST emit STOP_SENDING only (NO CANCEL_PUSH,
  // NEVER RESET_STREAM).
  client.cancel_push(1).unwrap();
  let mut saw_stop = false;
  let mut saw_reset = false;
  let mut cancel_wire = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    match tx.kind() {
      StreamKind::StopSending { id, code } => {
        assert_eq!(id, push_sid);
        assert_eq!(code, H3Error::RequestCancelled.code());
        saw_stop = true;
      }
      StreamKind::ResetStream { .. } => saw_reset = true,
      StreamKind::Existing(id) if id == StreamId::new(2) => {
        cancel_wire.extend_from_slice(tx.bytes());
      }
      other => panic!("unexpected client transmit {other:?}"),
    }
  }
  assert!(
    saw_stop,
    "client must emit STOP_SENDING on inbound push stream"
  );
  assert!(
    !saw_reset,
    "client must never emit RESET_STREAM on inbound uni push stream"
  );
  assert!(
    cancel_wire.is_empty(),
    "client must not send CANCEL_PUSH when the push stream has already arrived (F-Q)"
  );

  // Late server bytes arriving on push_sid BEFORE peer RESET must be absorbed cleanly
  // (never reparsed as a new uni stream `0x00` ControlIn!).
  {
    let mut f = client
      .handle_stream(
        push_sid,
        &[0x00, 0x05, b'h', b'e', b'l', b'l', b'o'],
        &mut sc,
      )
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  // Peer reset frees the uni slot cleanly.
  client.handle_stream_reset(push_sid, H3Error::RequestCancelled.code());
  assert!(!client.is_failed());

  // Server receives CANCEL_PUSH(1) (e.g. sent before stream arrived): MUST purge
  // queued DATA + queued FIN and emit RESET_STREAM only.
  let mut cancel1_buf = [0u8; 16];
  let cancel1_len = frame::encode_cancel_push(1, &mut cancel1_buf).unwrap();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &cancel1_buf[..cancel1_len], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.poll_event(), Some(Event::CancelPush(1)));
  let mut s_saw_reset = false;
  let mut s_saw_stop = false;
  let mut s_saw_data = false;
  while let Some(tx) = server.poll_transmit() {
    match tx.kind() {
      StreamKind::ResetStream { id, code } => {
        assert_eq!(id, push_sid);
        assert_eq!(code, H3Error::RequestCancelled.code());
        s_saw_reset = true;
      }
      StreamKind::StopSending { .. } => s_saw_stop = true,
      StreamKind::Existing(id) if id == push_sid => s_saw_data = true,
      other => panic!("unexpected server transmit {other:?}"),
    }
  }
  assert!(
    s_saw_reset,
    "server must emit RESET_STREAM on outbound push stream"
  );
  assert!(
    !s_saw_stop,
    "server must never emit STOP_SENDING on outbound uni push stream"
  );
  assert!(
    !s_saw_data,
    "queued DATA/FIN on cancelled push stream must be purged"
  );

  // Reordered server CANCEL_PUSH(2) arriving on client BEFORE PUSH_PROMISE(2):
  // client accepts it, emits Event::CancelPush(2), and immediately aborts a late
  // push stream 19 for push_id 2 with STOP_SENDING.
  server
    .send_push_promise(req_id, 2, PUSH_PROMISE_GET_ALT)
    .unwrap();
  while server.poll_transmit().is_some() {}
  server.cancel_push(2).unwrap();
  let s_cancel_wire = server.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &s_cancel_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.poll_event(), Some(Event::CancelPush(2)));
  {
    let mut f = client
      .handle_stream(StreamId::new(19), &[0x01, 0x02, 0x01, 0x00], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  let stop_tx = client
    .poll_transmit()
    .expect("STOP_SENDING for pre-cancelled push");
  assert_eq!(
    stop_tx.kind(),
    StreamKind::StopSending {
      id: StreamId::new(19),
      code: H3Error::RequestCancelled.code()
    }
  );
}

#[test]
fn server_push_validation_errors_goaway_and_protocol_boundaries() {
  let (mut client, mut server) = setup_general_pair_for_push();
  let mut sc = [0u8; 512];
  let req_id = StreamId::new(0);
  client.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = client.poll_transmit().unwrap().bytes().to_vec();
  server.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = server.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    assert!(f.next().unwrap().is_none());
  }
  client.set_max_push_id(5).unwrap();
  let max_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = server.poll_event();

  // Outbound unsafe method (POST), content-length (even 0), empty :authority,
  // empty :path, non-slash HTTP(S) :path, and mismatched Host are all rejected locally.
  let bad_cases: &[&[(&str, &str)]] = &[
    &[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/submit"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/a"),
      ("content-length", "0"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", ""),
      (":path", "/a"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", ""),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "*"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", ":443"),
      (":path", "/a"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/a"),
      ("host", "other.example"),
    ],
  ];
  for &bad in bad_cases {
    assert_eq!(
      server.send_push_promise(req_id, 0, bad),
      Err(Error::Protocol(H3Error::MessageError))
    );
  }
  // Matching Host header succeeds on outbound promise.
  let with_host: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/a.css"),
    ("host", "example.com"),
  ];
  server.send_push_promise(req_id, 1, with_host).unwrap();
  while server.poll_transmit().is_some() {}
  assert!(!server.is_failed());

  // Accept push_id = 0 & 1 on client, then client sends GOAWAY -> MUST carry push_id = 2!
  let p0 = push_promise_frame(0, PUSH_PROMISE_GET);
  let p1 = push_promise_frame(1, PUSH_PROMISE_GET_ALT);
  {
    let mut f = client.handle_stream(req_id, &p0, &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::PushPromise(ref pp)) if pp.push_id() == 0
    ));
    assert!(f.next().unwrap().is_none());
  }
  {
    let mut f = client.handle_stream(req_id, &p1, &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::PushPromise(ref pp)) if pp.push_id() == 1
    ));
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.goaway(), Ok(Some(2)));
  let goaway_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &goaway_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.poll_event(), Some(Event::GoAway(2)));
  // Server refuses ANY new promise after peer GOAWAY (even < limit), while
  // allowing open_push_stream for previously promised push_id 1 < 2.
  assert_eq!(
    server.send_push_promise(req_id, 0, PUSH_PROMISE_GET),
    Err(Error::GoingAway)
  );
  assert_eq!(
    server.send_push_promise(req_id, 2, PUSH_PROMISE_GET),
    Err(Error::GoingAway)
  );
  assert_eq!(
    server.open_push_stream(StreamId::new(15), 2),
    Err(Error::GoingAway)
  );
  server.open_push_stream(StreamId::new(15), 1).unwrap();

  // Client rejects in-flight push stream for push_id = 2 >= GOAWAY(2) with STOP_SENDING.
  {
    let mut f = client
      .handle_stream(StreamId::new(19), &[0x01, 0x02], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!client.is_failed());
  assert_eq!(
    client.poll_transmit().unwrap().kind(),
    StreamKind::StopSending {
      id: StreamId::new(19),
      code: H3Error::RequestCancelled.code()
    }
  );

  // Server receiving client-opened push uni stream (0x01) -> H3_STREAM_CREATION_ERROR.
  assert_eq!(
    server
      .handle_stream(StreamId::new(14), &[0x01, 0x00], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::StreamCreation))
  );

  // Inconsistent duplicate PUSH_PROMISE on client -> connection-fatal H3_GENERAL_PROTOCOL_ERROR.
  let bad_dup = push_promise_frame(0, PUSH_PROMISE_GET_ALT);
  {
    let mut f = client.handle_stream(req_id, &bad_dup, &mut sc).unwrap();
    assert_eq!(f.next().err(), Some(H3Error::GeneralProtocol));
  }
  assert!(client.is_failed());
  assert_eq!(
    client.poll_event(),
    Some(Event::ConnError(H3Error::GeneralProtocol))
  );
}

#[test]
fn server_push_stream_mid_push_id_fin_is_frame_error_and_inconsistent_drop_drain_is_fatal() {
  // 1) FIN mid-Push-ID varint fails with H3_FRAME_ERROR; RESET frees uni slot cleanly.
  let (mut client, _server) = setup_general_pair_for_push();
  let mut sc = [0u8; 256];
  client.set_max_push_id(10).unwrap();
  while client.poll_transmit().is_some() {}
  // Stream 15: push type 0x01 + first byte of 2-byte Push ID varint 0x40, then RESET -> non-fatal.
  {
    let mut f = client
      .handle_stream(StreamId::new(15), &[0x01, 0x40], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  client.handle_stream_reset(StreamId::new(15), H3Error::RequestCancelled.code());
  assert!(!client.is_failed());
  // Stream 19: push type 0x01 + partial Push ID 0x40, then FIN -> FrameError.
  {
    let mut f = client
      .handle_stream(StreamId::new(19), &[0x01, 0x40], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = client.handle_stream_fin(StreamId::new(19));
  assert!(client.is_failed());
  assert_eq!(
    client.poll_event(),
    Some(Event::ConnError(H3Error::FrameError))
  );

  // 2) Drop-drain parity: inconsistent duplicate PUSH_PROMISE dropped without next() still fails!
  let (mut c2, _s2) = setup_general_pair_for_push();
  let req_id = StreamId::new(0);
  c2.open_request(req_id, &GET_REQUEST[..]).unwrap();
  c2.set_max_push_id(5).unwrap();
  while c2.poll_transmit().is_some() {}
  let mut wire = push_promise_frame(0, PUSH_PROMISE_GET);
  wire.extend_from_slice(&push_promise_frame(0, PUSH_PROMISE_GET_ALT));
  {
    let _frames = c2.handle_stream(req_id, &wire, &mut sc).unwrap();
    // Drop without pulling: drain_for_errors must still catch the mismatch!
  }
  assert!(c2.is_failed());
  assert_eq!(
    c2.poll_event(),
    Some(Event::ConnError(H3Error::GeneralProtocol))
  );
}

#[test]
fn server_push_batch_cancellations_unpromised_rejections_and_borrowed_guard() {
  // 1) Server rejects unpromised CANCEL_PUSH and unpromised push PRIORITY_UPDATE (RFC 9114 §7.2.3 / RFC 9218 §7.2).
  let (mut c_bad, mut s_bad) = setup_general_pair_for_push();
  let mut sc = [0u8; 256];
  c_bad.set_max_push_id(4).unwrap();
  let max_wire = c_bad.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = s_bad
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  // Unpromised CANCEL_PUSH(2) on server -> H3_ID_ERROR.
  let mut cancel2 = [0u8; 16];
  let cn = frame::encode_cancel_push(2, &mut cancel2).unwrap();
  assert_eq!(
    s_bad
      .handle_stream(StreamId::new(2), &cancel2[..cn], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );

  // Unpromised push PRIORITY_UPDATE(Push(2)) on server -> H3_ID_ERROR (even with invalid field value).
  let (mut c_p, mut s_p) = setup_general_pair_for_push();
  c_p.set_max_push_id(4).unwrap();
  let max_wire = c_p.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = s_p
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let mut bad_prio = Vec::new();
  let mut hdr = [0u8; 16];
  let hn = frame::encode_header_raw(frame::PRIORITY_UPDATE_PUSH_FRAME_TYPE, 4, &mut hdr).unwrap();
  bad_prio.extend_from_slice(&hdr[..hn]);
  bad_prio.extend_from_slice(&[0x02, b'u', b'=', b'!']); // push_id=2 + invalid SF
  assert_eq!(
    s_p
      .handle_stream(StreamId::new(2), &bad_prio, &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );

  // 2) Ten concurrent cancellations in ONE control read: ZERO ExcessiveLoad, ZERO dropped events!
  let (mut client, mut server) = setup_general_pair_for_push();
  let req_id = StreamId::new(0);
  client.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = client.poll_transmit().unwrap().bytes().to_vec();
  server.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = server.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  client.set_max_push_id(15).unwrap();
  let max_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = server.poll_event();

  let mut batch_cancels = Vec::new();
  for i in 0..10u64 {
    server
      .send_push_promise(req_id, i, PUSH_PROMISE_GET)
      .unwrap();
    while server.poll_transmit().is_some() {}
    let sid = StreamId::new(15 + i * 4);
    server.open_push_stream(sid, i).unwrap();
    while server.poll_transmit().is_some() {}
    let mut tmp = [0u8; 16];
    let n = frame::encode_cancel_push(i, &mut tmp).unwrap();
    batch_cancels.extend_from_slice(&tmp[..n]);
  }
  // Feed all 10 CANCEL_PUSH frames in ONE control read!
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &batch_cancels, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!server.is_failed());
  let mut got_resets = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    if let StreamKind::ResetStream { id, code } = tx.kind() {
      assert_eq!(code, H3Error::RequestCancelled.code());
      got_resets.push(id.get());
    }
  }
  assert_eq!(got_resets.len(), 10);
  let mut got_events = Vec::new();
  while let Some(ev) = server.poll_event() {
    if let Event::CancelPush(pid) = ev {
      got_events.push(pid);
    }
  }
  assert_eq!(got_events, std::vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
}

#[test]
fn server_push_orphan_withdrawal_post_goaway_dup_fin_before_promise_and_event_correlation() {
  let mut sc = [0u8; 512];

  // 1) Resetting request stream before queued PUSH_PROMISE transmits withdraws
  //    both the un-transmitted promise and its dependent unstarted push stream.
  let (mut client, mut server) = setup_general_pair_for_push();
  let req_id = StreamId::new(0);
  client.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = client.poll_transmit().unwrap().bytes().to_vec();
  server.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = server.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  client.set_max_push_id(5).unwrap();
  let max_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = server.poll_event();

  server
    .send_push_promise(req_id, 0, PUSH_PROMISE_GET)
    .unwrap();
  server.open_push_stream(StreamId::new(15), 0).unwrap();
  // Before poll_transmit runs, peer resets req_id -> queued promise AND dependent push stream withdrawn!
  server.handle_stream_reset(req_id, H3Error::RequestCancelled.code());
  // No push stream bytes for 15 should be transmitted, stream 15 gets RESET_STREAM
  // so the already-opened QUIC uni stream is not leaked, and push_id 0 is unpromised.
  let mut saw_push_reset = false;
  while let Some(tx) = server.poll_transmit() {
    assert_ne!(
      tx.kind(),
      StreamKind::Existing(StreamId::new(15)),
      "withdrawn dependent push stream must not transmit"
    );
    if tx.kind()
      == (StreamKind::ResetStream {
        id: StreamId::new(15),
        code: H3Error::RequestCancelled.code(),
      })
    {
      saw_push_reset = true;
    }
  }
  assert!(
    saw_push_reset,
    "withdrawn dependent push stream must emit RESET_STREAM(H3_REQUEST_CANCELLED)"
  );
  assert_eq!(server.push_stream_of(0), None);
  assert_eq!(
    server.open_push_stream(StreamId::new(19), 0),
    Err(Error::Protocol(H3Error::IdError))
  );

  // 2) Client receives push stream response + FIN BEFORE polling Event::PushStream
  //    AND BEFORE first PUSH_PROMISE arrives: push_id_of survives FIN through
  //    poll_event delivery, and delayed first PUSH_PROMISE is still delivered!
  let (mut c2, mut s2) = setup_general_pair_for_push();
  c2.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = c2.poll_transmit().unwrap().bytes().to_vec();
  s2.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = s2.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  c2.set_max_push_id(5).unwrap();
  let max_wire = c2.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = s2
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = s2.poll_event();
  s2.send_push_promise(req_id, 0, PUSH_PROMISE_GET).unwrap();
  let promise_wire = s2.poll_transmit().unwrap().bytes().to_vec();
  let push_sid = StreamId::new(15);
  s2.open_push_stream(push_sid, 0).unwrap();
  s2.send_response(push_sid, PUSH_RESPONSE_200, true).unwrap();
  s2.finish(push_sid).unwrap();
  let mut push_wire = Vec::new();
  while let Some(tx) = s2.poll_transmit() {
    for seg in tx.segments() {
      push_wire.extend_from_slice(seg);
    }
  }
  // Deliver push stream + FIN to client BEFORE poll_event() AND BEFORE PUSH_PROMISE(0).
  {
    let mut f = c2.handle_stream(push_sid, &push_wire, &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
  }
  let _ = c2.handle_stream_fin(push_sid);
  assert_eq!(c2.poll_event(), Some(Event::PushStream(push_sid)));
  assert_eq!(
    c2.push_id_of(push_sid),
    Some(0),
    "push_id_of must stay recoverable through poll_event even after FIN"
  );
  // Now deliver delayed first PUSH_PROMISE(0): MUST be delivered, not silently dropped!
  {
    let mut f = c2.handle_stream(req_id, &promise_wire, &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::PushPromise(ref pp)) if pp.push_id() == 0
    ));
  }

  // 3) Two post-GOAWAY push streams carrying the SAME Push ID: first gets
  //    STOP_SENDING, second MUST fail with H3_ID_ERROR (RFC 9114 §6.2.2).
  assert_eq!(c2.goaway(), Ok(Some(1)));
  while c2.poll_transmit().is_some() {}
  {
    let mut f = c2
      .handle_stream(StreamId::new(19), &[0x01, 0x02], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    c2.poll_transmit().unwrap().kind(),
    StreamKind::StopSending {
      id: StreamId::new(19),
      code: H3Error::RequestCancelled.code()
    }
  );
  assert_eq!(
    c2.handle_stream(StreamId::new(23), &[0x01, 0x02], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );
}

#[test]
fn server_push_goaway_withdraw_implicit_ack_queued_credit_and_strict_authority() {
  let mut sc = [0u8; 512];

  // 1) Server receiving GOAWAY withdraws wholly unstarted queued promises
  //    and dependent push streams (emitting RESET_STREAM on the push stream).
  let (mut client, mut server) = setup_general_pair_for_push();
  let req_id = StreamId::new(0);
  client.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = client.poll_transmit().unwrap().bytes().to_vec();
  server.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = server.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  client.set_max_push_id(5).unwrap();
  let max_wire = client.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = server.poll_event();

  server
    .send_push_promise(req_id, 0, PUSH_PROMISE_GET)
    .unwrap();
  server.open_push_stream(StreamId::new(15), 0).unwrap();
  // Peer sends GOAWAY(1) BEFORE server polls its queued PUSH_PROMISE(0).
  let goaway1 = goaway_frame(1);
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &goaway1, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let mut saw_push_reset = false;
  while let Some(tx) = server.poll_transmit() {
    assert_ne!(tx.kind(), StreamKind::Existing(req_id));
    assert_ne!(tx.kind(), StreamKind::Existing(StreamId::new(15)));
    if tx.kind()
      == (StreamKind::ResetStream {
        id: StreamId::new(15),
        code: H3Error::RequestCancelled.code(),
      })
    {
      saw_push_reset = true;
    }
  }
  assert!(saw_push_reset);
  assert_eq!(
    server.open_push_stream(StreamId::new(19), 0),
    Err(Error::Protocol(H3Error::IdError))
  );

  // 2) Implicit poll-advances acknowledgment reconciles tx_promised before
  //    inbound CANCEL_PUSH arrives without requiring a second poll_transmit().
  let (mut c2, mut s2) = setup_general_pair_for_push();
  c2.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = c2.poll_transmit().unwrap().bytes().to_vec();
  s2.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = s2.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  c2.set_max_push_id(5).unwrap();
  let max_wire = c2.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = s2
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let _ = s2.poll_event();
  s2.send_push_promise(req_id, 0, PUSH_PROMISE_GET).unwrap();
  // Single poll_transmit (implicit ack, no second poll before peer CANCEL_PUSH!).
  let _promise_wire = s2.poll_transmit().unwrap().bytes().to_vec();
  let mut cancel0 = [0u8; 16];
  let cn = frame::encode_cancel_push(0, &mut cancel0).unwrap();
  {
    let mut f = s2
      .handle_stream(StreamId::new(2), &cancel0[..cn], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!s2.is_failed());
  assert_eq!(s2.poll_event(), Some(Event::CancelPush(0)));

  // 3) Queued (unpolled or consume(0)-stalled) MAX_PUSH_ID does NOT grant
  //    inbound push credit until transmitted.
  let (mut c3, _s3) = setup_general_pair_for_push();
  c3.open_request(req_id, &GET_REQUEST[..]).unwrap();
  while c3.poll_transmit().is_some() {}
  c3.set_max_push_id(2).unwrap();
  // Stall the MAX_PUSH_ID transmit at 0 bytes written.
  let _ = c3.poll_transmit().unwrap();
  c3.consume_transmit(0);
  assert_eq!(
    c3.handle_stream(StreamId::new(15), &[0x01, 0x00], &mut sc)
      .err(),
    Some(Error::Protocol(H3Error::IdError))
  );

  // 4) RFC 3986 host validation rejects malformed authorities and accepts
  //    valid IPv6 and IPvFuture literals.
  let (mut c4, mut s4) = setup_general_pair_for_push();
  c4.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = c4.poll_transmit().unwrap().bytes().to_vec();
  s4.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = s4.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  c4.set_max_push_id(5).unwrap();
  let max_wire = c4.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = s4
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  for bad_auth in [
    "[abc]",
    "[::::]",
    "exa|mple.org",
    "bad%zz.example",
    "[::1]:99999",
  ] {
    let hdrs: [(&str, &str); 4] = [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", bad_auth),
      (":path", "/x"),
    ];
    assert_eq!(
      s4.send_push_promise(req_id, 0, &hdrs[..]),
      Err(Error::Protocol(H3Error::MessageError)),
      "expected authority {bad_auth:?} to fail"
    );
  }
  for (pid, ok_auth) in [(0u64, "[::1]:443"), (1u64, "[v1.fe80::a+en1]")] {
    let hdrs: [(&str, &str); 4] = [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", ok_auth),
      (":path", "/x"),
    ];
    s4.send_push_promise(req_id, pid, &hdrs[..]).unwrap();
  }
  while s4.poll_transmit().is_some() {}

  // 5) Repeated orphan rollbacks fairly drain push aborts and bound
  //    pending_aborts cleanly without unbounded queue growth.
  let (_c5, mut s5) = setup_general_pair_for_push();
  let iters = if cfg!(miri) { 12u64 } else { 80u64 };
  // Every round spends its push ID, so the server needs one for each. `MAX_PUSH_ID` is
  // written by hand: this crate's client advertises no more than its own tracking window.
  let mut id = [0u8; 8];
  let id_len = varint::encode(iters - 1, &mut id).unwrap();
  let mut hdr = [0u8; 16];
  let hdr_len =
    frame::encode_header_raw(frame::MAX_PUSH_ID_FRAME_TYPE, id_len as u64, &mut hdr).unwrap();
  let mut max_wire = hdr[..hdr_len].to_vec();
  max_wire.extend_from_slice(&id[..id_len]);
  {
    let mut f = s5
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let req_wire = request_headers_frame(&GET_REQUEST[..]);
  let mut req_resets = 0usize;
  let mut push_resets = 0usize;
  for k in 0..iters {
    let r = StreamId::new(k * 4);
    let ps = StreamId::new(15 + k * 4);
    s5.provide_stream(StreamRole::Request, r);
    {
      let mut f = s5.handle_stream(r, &req_wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    s5.send_push_promise(r, k, PUSH_PROMISE_GET).unwrap();
    let _ = s5.open_push_stream(ps, k);
    s5.handle_stream_reset(r, H3Error::RequestCancelled.code());
    if let Some(tx) = s5.poll_transmit() {
      match tx.kind() {
        StreamKind::ResetStream { id, .. } if (id.get() & 3) == 0 => req_resets += 1,
        StreamKind::ResetStream { id, .. } if (id.get() & 3) == 3 => push_resets += 1,
        _ => {}
      }
    }
  }
  assert!(
    req_resets > 0 && push_resets > 0,
    "fair draining must emit both request resets ({req_resets}) and push resets ({push_resets})"
  );
  while s5.poll_transmit().is_some() {}
  assert!(!s5.is_failed());
}

#[test]
fn qpack_dynamic_connection_end_to_end_insert_reuse_and_acks() {
  // Default static-only profile allocates no QPACK dynamic state.
  let c_default = Connection::<Client, General>::new(Limits::new());
  assert_eq!(c_default.local_qpack_max_table_capacity(), 0);
  assert_eq!(c_default.local_qpack_blocked_streams(), 0);
  assert!(c_default.qpack_encoder_table().is_none());
  assert!(c_default.qpack_decoder_table().is_none());
  assert_eq!(c_default.qpack_blocked_streams(), 0);

  let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 8, 4096));
  let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 8, 4096));
  assert_eq!(client.local_qpack_max_table_capacity(), 4096);
  assert_eq!(client.local_qpack_blocked_streams(), 8);

  client.start().unwrap();
  server.start().unwrap();

  let c_ctrl = StreamId::new(2);
  let c_enc = StreamId::new(6);
  let c_dec = StreamId::new(10);
  let s_ctrl = StreamId::new(3);
  let s_enc = StreamId::new(7);
  let s_dec = StreamId::new(11);
  client.provide_stream(StreamRole::ControlOut, c_ctrl);
  client.provide_stream(StreamRole::QpackEncOut, c_enc);
  client.provide_stream(StreamRole::QpackDecOut, c_dec);
  server.provide_stream(StreamRole::ControlOut, s_ctrl);
  server.provide_stream(StreamRole::QpackEncOut, s_enc);
  server.provide_stream(StreamRole::QpackDecOut, s_dec);

  let mut sc = [0u8; 4096];
  // Helper: pump all pending transmits from client -> server and server -> client.
  let pump_both = |client: &mut Connection<Client, General>,
                   server: &mut Connection<Server, General>,
                   sc: &mut [u8]| {
    let mut c_frames_count = 0usize;
    let mut s_frames_count = 0usize;
    for _ in 0..8 {
      let mut moved = false;
      while let Some(tx) = client.poll_transmit() {
        moved = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut buf = Vec::new();
          for seg in tx.segments() {
            buf.extend_from_slice(seg);
          }
          if !buf.is_empty() {
            let mut frames = server.handle_stream(sid, &buf, sc).unwrap();
            while let Some(frame) = frames.next().unwrap() {
              if let Frame::Request(mut hs) = frame {
                while hs.next().unwrap().is_some() {}
                s_frames_count += 1;
              }
            }
          }
        }
      }
      while let Some(tx) = server.poll_transmit() {
        moved = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut buf = Vec::new();
          for seg in tx.segments() {
            buf.extend_from_slice(seg);
          }
          if !buf.is_empty() {
            let mut frames = client.handle_stream(sid, &buf, sc).unwrap();
            while let Some(frame) = frames.next().unwrap() {
              if let Frame::Response { mut headers, .. } = frame {
                while headers.next().unwrap().is_some() {}
                c_frames_count += 1;
              }
            }
          }
        }
      }
      if !moved {
        break;
      }
    }
    (s_frames_count, c_frames_count)
  };

  // Exchange SETTINGS + QPACK uni preambles.
  let _ = pump_both(&mut client, &mut server, &mut sc);
  assert_eq!(
    client.peer_settings().unwrap().qpack_max_table_capacity(),
    4096
  );
  assert_eq!(client.qpack_encoder_table().unwrap().capacity(), 4096);
  assert_eq!(server.qpack_encoder_table().unwrap().capacity(), 4096);

  let req_headers: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "qpack-dynamic.example"),
    (":path", "/items/42/details"),
    ("x-app-tenant", "acme-corp-prod"),
  ];
  let resp_headers: &[(&str, &str)] = &[
    (":status", "200"),
    ("x-served-by", "edge-node-07"),
    ("x-cache-region", "ap-southeast-1"),
  ];

  // Request 0 populates dynamic table and sends QpackEncOut inserts BEFORE HEADERS!
  let s0 = StreamId::new(0);
  server.provide_stream(StreamRole::Request, s0);
  client.open_request(s0, req_headers).unwrap();
  // First polled transmit must be QpackEncOut (SetCapacity + inserts) BEFORE stream 0 HEADERS!
  let mut saw_enc_first = false;
  let mut req0_len = 0usize;
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let mut buf = Vec::new();
      for seg in tx.segments() {
        buf.extend_from_slice(seg);
      }
      if sid == c_enc && req0_len == 0 {
        saw_enc_first = true;
      }
      if sid == s0 {
        req0_len = buf.len();
      }
      let mut frames = server.handle_stream(sid, &buf, &mut sc).unwrap();
      while let Some(frame) = frames.next().unwrap() {
        if let Frame::Request(mut hs) = frame {
          let mut got = Vec::new();
          while let Some(p) = hs.next().unwrap() {
            got.push((
              std::string::String::from(p.name()),
              std::string::String::from_utf8_lossy(p.value()).into_owned(),
            ));
          }
          assert_eq!(got.len(), req_headers.len());
          assert_eq!(got[4], ("x-app-tenant".into(), "acme-corp-prod".into()));
        }
      }
    }
  }
  assert!(
    saw_enc_first,
    "QpackEncOut instructions must flush before HEADERS referencing them"
  );
  assert!(server.qpack_decoder_table().unwrap().insert_count() >= 3);

  // Server responds dynamically and flushes SectionAck(s0) back to client.
  server.send_response(s0, resp_headers, true).unwrap();
  let (_, c_count) = pump_both(&mut client, &mut server, &mut sc);
  assert_eq!(c_count, 1);
  assert_eq!(
    client.qpack_encoder_table().unwrap().known_received_count(),
    client.qpack_encoder_table().unwrap().insert_count()
  );

  // Request 4 reuses already-inserted dynamic entries -> strictly smaller HEADERS frame!
  let s4 = StreamId::new(4);
  server.provide_stream(StreamRole::Request, s4);
  client.open_request(s4, req_headers).unwrap();
  let mut req4_len = 0usize;
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let mut buf = Vec::new();
      for seg in tx.segments() {
        buf.extend_from_slice(seg);
      }
      if sid == s4 {
        req4_len = buf.len();
      }
      let mut frames = server.handle_stream(sid, &buf, &mut sc).unwrap();
      while let Some(frame) = frames.next().unwrap() {
        if let Frame::Request(mut hs) = frame {
          let mut got = Vec::new();
          while let Some(p) = hs.next().unwrap() {
            got.push((
              std::string::String::from(p.name()),
              std::string::String::from_utf8_lossy(p.value()).into_owned(),
            ));
          }
          assert_eq!(got[4], ("x-app-tenant".into(), "acme-corp-prod".into()));
        }
      }
    }
  }
  assert!(
    req4_len > 0 && req4_len <= req0_len,
    "second dynamic request ({req4_len}B) should reuse dynamic entries (first {req0_len}B)"
  );
  assert!(!client.is_failed());
  assert!(!server.is_failed());
}

#[test]
fn qpack_dynamic_blocked_stream_unblocks_replays_data_fin_and_enforces_limit() {
  let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 1, 4096));
  // Server allows at most 1 blocked stream!
  client.start().unwrap();
  server.start().unwrap();

  let c_ctrl = StreamId::new(2);
  let c_enc = StreamId::new(6);
  let c_dec = StreamId::new(10);
  let s_ctrl = StreamId::new(3);
  let s_enc = StreamId::new(7);
  let s_dec = StreamId::new(11);
  client.provide_stream(StreamRole::ControlOut, c_ctrl);
  client.provide_stream(StreamRole::QpackEncOut, c_enc);
  client.provide_stream(StreamRole::QpackDecOut, c_dec);
  server.provide_stream(StreamRole::ControlOut, s_ctrl);
  server.provide_stream(StreamRole::QpackEncOut, s_enc);
  server.provide_stream(StreamRole::QpackDecOut, s_dec);

  let mut sc = [0u8; 4096];
  // Exchange setup streams.
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let bytes = tx.bytes().to_vec();
      let mut f = server.handle_stream(sid, &bytes, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  while let Some(tx) = server.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let bytes = tx.bytes().to_vec();
      let mut f = client.handle_stream(sid, &bytes, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }

  // Client opens s0 with custom headers + body + FIN; HOLD back QpackEncOut bytes!
  let s0 = StreamId::new(0);
  server.provide_stream(StreamRole::Request, s0);
  let req: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "reorder.example"),
    (":path", "/upload"),
    ("x-reorder-header", "value-reordered"),
  ];
  client.open_request(s0, req).unwrap();
  client
    .send_data_on(s0, crate::backend::copy_from_slice(b"body-bytes"))
    .unwrap();
  client.finish(s0).unwrap();

  let mut held_enc = Vec::new();
  let mut s0_wire = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      for seg in tx.segments() {
        if sid == c_enc {
          held_enc.extend_from_slice(seg);
        } else if sid == s0 {
          s0_wire.extend_from_slice(seg);
        }
      }
    }
  }
  assert!(!held_enc.is_empty());
  assert!(!s0_wire.is_empty());

  // Deliver s0 HEADERS + DATA + FIN to server BEFORE held_enc arrives -> s0 blocks!
  let taken = {
    let mut f = server.handle_stream(s0, &s0_wire, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
    f.taken()
  };
  // The FIN behind a blocked head is not taken: it is given again after the unblock.
  assert_eq!(server.handle_stream_fin(s0), Err(Error::Blocked));
  assert_eq!(server.qpack_blocked_streams(), 1);
  assert!(!server.is_failed());

  // Deliver held_enc -> server emits Event::StreamUnblocked(s0)!
  {
    let mut f = server.handle_stream(c_enc, &held_enc, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.poll_event(), Some(Event::StreamUnblocked(s0)));

  // Give s0 what was not taken: must yield Request HEADERS + DATA, and then the FIN is taken!
  let mut got_req = false;
  let mut got_data = Vec::new();
  {
    let mut f = server
      .handle_stream(s0, &s0_wire[taken..], &mut sc)
      .unwrap();
    while let Some(frame) = f.next().unwrap() {
      match frame {
        Frame::Request(mut hs) => {
          let mut found_custom = false;
          while let Some(p) = hs.next().unwrap() {
            if p.name() == "x-reorder-header" && p.value() == b"value-reordered" {
              found_custom = true;
            }
          }
          assert!(found_custom);
          got_req = true;
        }
        Frame::Data(chunk) => got_data.extend_from_slice(chunk.payload()),
        _ => {}
      }
    }
  }
  assert!(got_req);
  assert_eq!(got_data, b"body-bytes");
  assert_eq!(server.qpack_blocked_streams(), 0);
  // Nothing waits any more: the FIN is taken now, and the message was whole.
  assert_eq!(server.handle_stream_fin(s0), Ok(()));

  // Server can now respond cleanly on s0, and finish(s0) retires it since the peer FIN ran!
  server
    .send_response(s0, &[(":status", "200")][..], true)
    .unwrap();
  server.finish(s0).unwrap();
  assert!(server.stream_is_gone(s0));

  // Resetting a blocked stream cleans up blocked_count and emits StreamCancellation.
  let s4 = StreamId::new(4);
  let s8 = StreamId::new(8);
  server.provide_stream(StreamRole::Request, s4);
  server.provide_stream(StreamRole::Request, s8);
  // Hand-craft two HEADERS frames referencing future RIC (ic + 1, MaxEntries = 128 -> EncRIC = (ic+1)%256 + 1).
  let future_ric = server.qpack_decoder_table().unwrap().insert_count() + 1;
  let enc_ric = crate::qpack::encode_required_insert_count(future_ric, 4096).unwrap() as u8;
  let blocked_hdr: [u8; 5] = [0x01, 0x03, enc_ric, 0x00, 0x80];
  {
    let mut f = server.handle_stream(s4, &blocked_hdr, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.qpack_blocked_streams(), 1);
  // Reset s4 while blocked -> unblocks count back to 0!
  server.handle_stream_reset(s4, H3Error::RequestCancelled.code());
  assert_eq!(server.qpack_blocked_streams(), 0);
  assert!(!server.is_failed());

  // Now block s8 (1 == max_blocked_streams=1), then block s12 (exceeds max_blocked_streams=1) -> fatal!
  let s12 = StreamId::new(12);
  server.provide_stream(StreamRole::Request, s12);
  {
    let mut f = server.handle_stream(s8, &blocked_hdr, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.qpack_blocked_streams(), 1);
  {
    let mut f = server.handle_stream(s12, &blocked_hdr, &mut sc).unwrap();
    assert_eq!(f.next().err(), Some(H3Error::QpackDecompressionFailed));
  }
  assert!(server.is_failed());
  assert_eq!(
    server.poll_event(),
    Some(Event::ConnError(H3Error::QpackDecompressionFailed))
  );
}

#[test]
fn qpack_dynamic_unblocking_burst_exceeding_event_cap_delivers_all_events() {
  let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 12, 4096));
  server.start().unwrap();
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  server.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
  server.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
  while server.poll_transmit().is_some() {}

  let mut sc = [0u8; 4096];
  // Peer control stream with SETTINGS + QPACK encoder stream preamble (0x02).
  let _ = server
    .handle_stream(StreamId::new(2), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let _ = server
    .handle_stream(StreamId::new(6), &[0x02], &mut sc)
    .unwrap();

  // Build one HEADERS frame referencing dynamic entry 0 (RIC=1, Base=1) + static GET/https/example/path.
  let fs = [0x02u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80];
  let mut hdr_frame = Vec::new();
  let mut fh = [0u8; 16];
  let fn_ = frame::encode_header(FrameType::Headers, fs.len() as u64, &mut fh).unwrap();
  hdr_frame.extend_from_slice(&fh[..fn_]);
  hdr_frame.extend_from_slice(&fs);

  // Park 10 distinct request streams (more than there are places for events) waiting on dynamic entry 0.
  for i in 0..10u64 {
    let sid = StreamId::new(i * 4);
    server.provide_stream(StreamRole::Request, sid);
    let mut f = server.handle_stream(sid, &hdr_frame, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.qpack_blocked_streams(), 10);

  // Feed SetCapacity(4096) + InsertLiteral(x-burst, ok) on QPACK encoder stream 6.
  let mut enc_wire = Vec::new();
  qpack::push_set_capacity(&mut enc_wire, 4096).unwrap();
  qpack::push_insert_literal(&mut enc_wire, b"x-burst", b"ok").unwrap();
  let _ = server
    .handle_stream(StreamId::new(6), &enc_wire, &mut sc)
    .unwrap();

  // ALL 10 StreamUnblocked events must arrive via poll_event() with ZERO drops!
  let mut unblocked = Vec::new();
  while let Some(ev) = server.poll_event() {
    if let Event::StreamUnblocked(sid) = ev {
      unblocked.push(sid.get());
    }
  }
  assert_eq!(unblocked, std::vec![0, 4, 8, 12, 16, 20, 24, 28, 32, 36]);
}

#[test]
fn qpack_dynamic_goaway_promise_rollback_and_fair_stall_scheduling() {
  // Withdrawing an unstarted dynamic PUSH_PROMISE on peer GOAWAY must roll
  // back ONLY that promise's encoder record while keeping the later queued
  // dynamic response on the same request stream aligned with SectionAck.
  let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  client.start().unwrap();
  server.start().unwrap();

  let c_ctrl = StreamId::new(2);
  let c_enc = StreamId::new(6);
  let c_dec = StreamId::new(10);
  let s_ctrl = StreamId::new(3);
  let s_enc = StreamId::new(7);
  let s_dec = StreamId::new(11);
  client.provide_stream(StreamRole::ControlOut, c_ctrl);
  client.provide_stream(StreamRole::QpackEncOut, c_enc);
  client.provide_stream(StreamRole::QpackDecOut, c_dec);
  server.provide_stream(StreamRole::ControlOut, s_ctrl);
  server.provide_stream(StreamRole::QpackEncOut, s_enc);
  server.provide_stream(StreamRole::QpackDecOut, s_dec);

  let mut sc = [0u8; 4096];
  // Exchange setup streams.
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  while let Some(tx) = server.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = client.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }

  // Client enables push and opens request s0.
  client.set_max_push_id(4).unwrap();
  let s0 = StreamId::new(0);
  server.provide_stream(StreamRole::Request, s0);
  client.open_request(s0, &GET_REQUEST[..]).unwrap();
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let mut b = Vec::new();
      for seg in tx.segments() {
        b.extend_from_slice(seg);
      }
      let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
      while let Some(frame) = f.next().unwrap() {
        if let Frame::Request(mut hs) = frame {
          while hs.next().unwrap().is_some() {}
        }
      }
    }
  }

  // Server queues a dynamic PUSH_PROMISE AND a dynamic response on s0 (both unstarted
  // in TxRing while QpackEncOut inserts sit in encoder.out).
  let promised: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "push-rollback.example"),
    (":path", "/asset-a.js"),
    ("x-promise-only", "never-sent"),
  ];
  let response: &[(&str, &str)] = &[
    (":status", "200"),
    ("x-real-response", "delivered-to-client"),
  ];
  server.send_push_promise(s0, 0, promised).unwrap();
  server.send_response(s0, response, true).unwrap();

  // Client sends GOAWAY(0) BEFORE server polls PUSH_PROMISE -> server withdraws ONLY
  // the unstarted PUSH_PROMISE, rolling back its QPACK record while keeping `response`!
  let mut goaway_wire = [0u8; 16];
  let gn = frame::encode_goaway(0, &mut goaway_wire).unwrap();
  {
    let mut f = server
      .handle_stream(c_ctrl, &goaway_wire[..gn], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }

  // Flush server transmits (QpackEncOut + response HEADERS, NO PUSH_PROMISE!) to client.
  let mut saw_response = false;
  let mut saw_promise = false;
  while let Some(tx) = server.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let mut b = Vec::new();
      for seg in tx.segments() {
        b.extend_from_slice(seg);
      }
      let mut f = client.handle_stream(sid, &b, &mut sc).unwrap();
      while let Some(frame) = f.next().unwrap() {
        match frame {
          Frame::PushPromise(_) => saw_promise = true,
          Frame::Response { mut headers, .. } => {
            while headers.next().unwrap().is_some() {}
            saw_response = true;
          }
          _ => {}
        }
      }
    }
  }
  assert!(!saw_promise, "withdrawn PUSH_PROMISE must not reach wire");
  assert!(
    saw_response,
    "queued response on s0 must still be delivered"
  );

  // Flush client's QpackDecOut (SectionAck(s0)) back to server: must succeed cleanly
  // and advance known_received_count to the response's RIC (all inserts acknowledged)!
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  assert!(!server.is_failed());
  assert_eq!(
    server.qpack_encoder_table().unwrap().known_received_count(),
    server.qpack_encoder_table().unwrap().insert_count()
  );

  // A stalled QpackEncOut (consume_transmit(0)) must NOT starve writable
  // QpackDecOut feedback even when TxRing is empty!
  let s4 = StreamId::new(4);
  server.provide_stream(StreamRole::Request, s4);
  // Queue a new dynamic request from client -> server receives dynamic section -> queues QpackDecOut!
  let dyn_req: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "stall-fair.example"),
    (":path", "/check"),
    ("x-stall-in", "triggers-dec-out"),
  ];
  client.open_request(s4, dyn_req).unwrap();
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let mut b = Vec::new();
      for seg in tx.segments() {
        b.extend_from_slice(seg);
      }
      let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
      while let Some(frame) = f.next().unwrap() {
        if let Frame::Request(mut hs) = frame {
          while hs.next().unwrap().is_some() {}
        }
      }
    }
  }
  // Also make server queue fresh QpackEncOut bytes via send_response(s4), then drain
  // s4's TxRing HEADERS (or hold QpackEncOut stalled with consume(0) so QpackDecOut runs!).
  let dyn_resp: &[(&str, &str)] = &[(":status", "200"), ("x-stall-out", "triggers-enc-out")];
  server.send_response(s4, dyn_resp, true).unwrap();
  let _ = server.goaway().unwrap();
  // Poll 1: GOAWAY on ControlOut -> stall it with consume_transmit(0)!
  let first_kind = server.poll_transmit().unwrap().kind();
  assert_eq!(first_kind, StreamKind::Existing(s_ctrl));
  server.consume_transmit(0);
  // Poll 2: QpackEncOut -> stall it with consume_transmit(0)!
  let second_kind = server.poll_transmit().unwrap().kind();
  assert_eq!(second_kind, StreamKind::Existing(s_enc));
  server.consume_transmit(0);
  // Poll 3: BOTH GOAWAY and QpackEncOut are stalled -> MUST yield unstalled QpackDecOut next!
  let third_kind = server.poll_transmit().unwrap().kind();
  assert_eq!(
    third_kind,
    StreamKind::Existing(s_dec),
    "stalled GOAWAY and QpackEncOut must yield to writable QpackDecOut"
  );
  assert!(!server.is_failed());
}

#[test]
fn qpack_dynamic_stale_unblock_rejected_cancel_and_deferred_fin_parity() {
  // A server GOAWAY rejection sends StreamCancellation, and a deferred FIN on an
  // abandoned Idle server request sends RESET_STREAM(RequestRejected).
  let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  server.start().unwrap();
  let s_ctrl = StreamId::new(3);
  let s_enc = StreamId::new(7);
  let s_dec = StreamId::new(11);
  server.provide_stream(StreamRole::ControlOut, s_ctrl);
  server.provide_stream(StreamRole::QpackEncOut, s_enc);
  server.provide_stream(StreamRole::QpackDecOut, s_dec);
  while server.poll_transmit().is_some() {}

  let mut sc = [0u8; 4096];
  // Client control SETTINGS + QPACK encoder stream preamble (0x02).
  let _ = server
    .handle_stream(StreamId::new(2), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let _ = server
    .handle_stream(StreamId::new(6), &[0x02], &mut sc)
    .unwrap();

  // Block request s0 on dynamic entry 0, deliver peer FIN while blocked (not
  // taken), unblock via encoder stream, DROP Frames unobserved, then give the FIN
  // again -> it must emit RESET_STREAM(H3_REQUEST_REJECTED) and retire s0 cleanly!
  let s0 = StreamId::new(0);
  server.provide_stream(StreamRole::Request, s0);
  let fs = [0x02u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80];
  let mut hdr_frame = Vec::new();
  let mut fh = [0u8; 16];
  let fn_ = frame::encode_header(FrameType::Headers, fs.len() as u64, &mut fh).unwrap();
  hdr_frame.extend_from_slice(&fh[..fn_]);
  hdr_frame.extend_from_slice(&fs);
  {
    let mut f = server.handle_stream(s0, &hdr_frame, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(server.handle_stream_fin(s0), Err(Error::Blocked));
  assert_eq!(server.qpack_blocked_streams(), 1);

  let mut enc_wire = Vec::new();
  qpack::push_set_capacity(&mut enc_wire, 4096).unwrap();
  qpack::push_insert_literal(&mut enc_wire, b"x-abandoned", b"v").unwrap();
  let _ = server
    .handle_stream(StreamId::new(6), &enc_wire, &mut sc)
    .unwrap();
  assert_eq!(server.poll_event(), Some(Event::StreamUnblocked(s0)));
  // Replay and drop Frames WITHOUT calling next() -> marks abandoned; the FIN is then
  // taken, and the abandoned request was whole.
  {
    let _dropped = server.handle_stream(s0, &[], &mut sc).unwrap();
  }
  assert_eq!(server.handle_stream_fin(s0), Ok(()));
  let mut saw_rejected_reset = false;
  while let Some(tx) = server.poll_transmit() {
    if tx.kind()
      == (StreamKind::ResetStream {
        id: s0,
        code: H3Error::RequestRejected.code(),
      })
    {
      saw_rejected_reset = true;
    }
  }
  assert!(
    saw_rejected_reset,
    "FIN on abandoned Idle server request must emit RESET_STREAM(H3_REQUEST_REJECTED)"
  );
  assert!(server.stream_is_gone(s0));

  // Server GOAWAY rejection: accept_bound is 4, so GOAWAY(4) rejects s4 and
  // MUST emit StreamCancellation(4) on QpackDecOut!
  assert_eq!(server.goaway().unwrap(), Some(4));
  while server.poll_transmit().is_some() {}
  let s4 = StreamId::new(4);
  server.provide_stream(StreamRole::Request, s4);
  let mut dec_bytes = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    if tx.kind() == StreamKind::Existing(s_dec) {
      dec_bytes.extend_from_slice(tx.bytes());
    }
  }
  let mut instrs = Vec::new();
  qpack::DecoderStreamDecoder::new()
    .feed(&dec_bytes, |i| {
      instrs.push(i);
      Ok::<(), ()>(())
    })
    .unwrap();
  assert!(
    instrs.contains(&qpack::DecoderInstruction::StreamCancellation(s4)),
    "GOAWAY-rejected request must emit QPACK StreamCancellation(4), got {instrs:?}"
  );

  // No stale StreamUnblocked after a direct replay and the push FIN; an ignored push
  // emits StreamCancellation; and an errored deferred FIN on a client push stream
  // retires the push and frees its uni slot without STOP_SENDING.
  let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  client.start().unwrap();
  let c_ctrl = StreamId::new(2);
  let c_enc = StreamId::new(6);
  let c_dec = StreamId::new(10);
  client.provide_stream(StreamRole::ControlOut, c_ctrl);
  client.provide_stream(StreamRole::QpackEncOut, c_enc);
  client.provide_stream(StreamRole::QpackDecOut, c_dec);
  while client.poll_transmit().is_some() {}
  client.set_max_push_id(8).unwrap();
  while client.poll_transmit().is_some() {}
  let _ = client
    .handle_stream(StreamId::new(3), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let _ = client
    .handle_stream(StreamId::new(7), &[0x02], &mut sc)
    .unwrap();

  // Open client push stream ps1 (push_id=0) with dynamic 200 response blocked on entry 0.
  let ps1 = StreamId::new(15);
  let resp_200_fs = [0x02u8, 0x00, 0xd9, 0x80]; // RIC=1, :status 200 (static 25), dyn 0
  let mut ps1_wire = std::vec![0x01u8, 0x00]; // push stream type + push_id 0
  let mut pfh = [0u8; 16];
  let pn = frame::encode_header(FrameType::Headers, resp_200_fs.len() as u64, &mut pfh).unwrap();
  ps1_wire.extend_from_slice(&pfh[..pn]);
  ps1_wire.extend_from_slice(&resp_200_fs);
  {
    let mut f = client.handle_stream(ps1, &ps1_wire, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.poll_event(), Some(Event::PushStream(ps1)));
  assert_eq!(client.push_id_of(ps1), Some(0));

  // Unblock ps1 via encoder stream -> queues Event::StreamUnblocked(ps1).
  let mut enc1 = Vec::new();
  qpack::push_set_capacity(&mut enc1, 4096).unwrap();
  qpack::push_insert_literal(&mut enc1, b"x-push-dyn", b"ok").unwrap();
  let _ = client
    .handle_stream(StreamId::new(7), &enc1, &mut sc)
    .unwrap();
  // Replay ps1 directly BEFORE calling poll_event(), then FIN it so ps1 retires!
  {
    let mut f = client.handle_stream(ps1, &[], &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.handle_stream_fin(ps1), Ok(()));
  assert!(client.stream_is_gone(ps1));
  // poll_event() MUST NOT deliver a stale Event::StreamUnblocked(ps1)!
  assert_eq!(client.poll_event(), None);

  // Push stream ps2 (push_id=1) carries only dynamic 103 Early Hints (RIC=2)
  // + FIN (not taken while blocked) -> unblock + replay + FIN again -> MessageError,
  // retires ps2 and frees its uni slot with NO STOP_SENDING!
  let ps2 = StreamId::new(19);
  // EncRIC for RIC=2 (MaxEntries=128, FullRange=256) is 3; :status 103 is static 24 (0xd8).
  let resp_103_fs = [0x03u8, 0x00, 0xd8, 0x80];
  let mut ps2_wire = std::vec![0x01u8, 0x01]; // push stream type + push_id 1
  let pn2 = frame::encode_header(FrameType::Headers, resp_103_fs.len() as u64, &mut pfh).unwrap();
  ps2_wire.extend_from_slice(&pfh[..pn2]);
  ps2_wire.extend_from_slice(&resp_103_fs);
  {
    let mut f = client.handle_stream(ps2, &ps2_wire, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(client.handle_stream_fin(ps2), Err(Error::Blocked));
  let _ = client.poll_event(); // PushStream(ps2, 1)

  let mut enc2 = Vec::new();
  qpack::push_insert_literal(&mut enc2, b"x-early-hint", b"1").unwrap();
  let _ = client
    .handle_stream(StreamId::new(7), &enc2, &mut sc)
    .unwrap();
  assert_eq!(client.poll_event(), Some(Event::StreamUnblocked(ps2)));
  {
    let mut f = client.handle_stream(ps2, &[], &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::Response { interim: true, .. })
    ));
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    client.handle_stream_fin(ps2),
    Err(Error::Protocol(H3Error::MessageError))
  );
  let mut saw_stop_ps2 = false;
  while let Some(tx) = client.poll_transmit() {
    if matches!(tx.kind(), StreamKind::StopSending { id, .. } if id == ps2) {
      saw_stop_ps2 = true;
    }
  }
  assert!(
    !saw_stop_ps2,
    "refused FIN on client push must not send STOP_SENDING"
  );
  assert!(client.stream_is_gone(ps2));
  // Verify both ps1 and ps2 freed their `uni` slots: 2 critical streams (3, 7) occupy
  // 2 of 8 slots, so 6 simultaneous GREASE uni streams must all fit without ExcessiveLoad.
  for k in 0..6u64 {
    let gid = StreamId::new(103 + k * 4);
    let mut f = client.handle_stream(gid, &[0x21], &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  for k in 0..6u64 {
    assert_eq!(client.handle_stream_fin(StreamId::new(103 + k * 4)), Ok(()));
  }

  // An ignored post-GOAWAY push stream emits StreamCancellation:
  let _ = client.goaway().unwrap(); // client GOAWAY push_id = 2
  while client.poll_transmit().is_some() {}
  let ps3 = StreamId::new(23);
  let _ = client.handle_stream(ps3, &[0x01, 0x02], &mut sc).unwrap();
  let mut c_dec_bytes = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(c_dec) {
      c_dec_bytes.extend_from_slice(tx.bytes());
    }
  }
  let mut c_instrs = Vec::new();
  qpack::DecoderStreamDecoder::new()
    .feed(&c_dec_bytes, |i| {
      c_instrs.push(i);
      Ok::<(), ()>(())
    })
    .unwrap();
  assert!(
    c_instrs.contains(&qpack::DecoderInstruction::StreamCancellation(ps3)),
    "post-GOAWAY ignored push stream must emit QPACK StreamCancellation(23), got {c_instrs:?}"
  );
  assert!(!client.is_failed());
}

#[test]
fn qpack_dynamic_split_push_reset_wrap_replay_and_untransmitted_section_ack() {
  let mut sc = [0u8; 4096];

  // 1) Reset during a split Push ID varint must emit QPACK StreamCancellation.
  let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  client.start().unwrap();
  let c_ctrl = StreamId::new(2);
  let c_enc = StreamId::new(6);
  let c_dec = StreamId::new(10);
  client.provide_stream(StreamRole::ControlOut, c_ctrl);
  client.provide_stream(StreamRole::QpackEncOut, c_enc);
  client.provide_stream(StreamRole::QpackDecOut, c_dec);
  while client.poll_transmit().is_some() {}
  client.set_max_push_id(8).unwrap();
  while client.poll_transmit().is_some() {}
  let _ = client
    .handle_stream(StreamId::new(3), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let ps = StreamId::new(15);
  // Push stream type 0x01 + first byte 0x40 of a 2-byte Push ID varint -> PushIdPending.
  let _ = client.handle_stream(ps, &[0x01, 0x40], &mut sc).unwrap();
  client.handle_stream_reset(ps, H3Error::RequestCancelled.code());
  let mut dec_bytes = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(c_dec) {
      dec_bytes.extend_from_slice(tx.bytes());
    }
  }
  let mut instrs = Vec::new();
  qpack::DecoderStreamDecoder::new()
    .feed(&dec_bytes, |i| {
      instrs.push(i);
      Ok::<(), ()>(())
    })
    .unwrap();
  assert!(
    instrs.contains(&qpack::DecoderInstruction::StreamCancellation(ps)),
    "reset during split Push ID must emit StreamCancellation(15), got {instrs:?}"
  );

  // 2) Blocked-stream replay after insert_count wraps FullRange must use the
  //    originally resolved prefix (RIC=1, Base=1), NEVER silently decoding a wrapped entry!
  let mut srv = Connection::<Server, General>::new(Limits::new().with_qpack(64, 4, 64));
  // max_cap = 64 -> MaxEntries = 2, FullRange = 4.
  srv.start().unwrap();
  srv.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  srv.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
  srv.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
  while srv.poll_transmit().is_some() {}
  let _ = srv
    .handle_stream(StreamId::new(2), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let _ = srv
    .handle_stream(StreamId::new(6), &[0x02], &mut sc)
    .unwrap();

  let s0 = StreamId::new(0);
  srv.provide_stream(StreamRole::Request, s0);
  // EncRIC=2 at ic=0 -> RIC=1, Base=1; references dynamic rel 0 (abs 0) + GET/https/example/path.
  let fs = [0x02u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80];
  let mut hdr_frame = Vec::new();
  let mut fh = [0u8; 16];
  let fn_ = frame::encode_header(FrameType::Headers, fs.len() as u64, &mut fh).unwrap();
  hdr_frame.extend_from_slice(&fh[..fn_]);
  hdr_frame.extend_from_slice(&fs);
  {
    let mut f = srv.handle_stream(s0, &hdr_frame, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  // Insert 5 entries (32-byte empty entries fit 2 at a time -> ic=5, dropped=3, entry 0 evicted).
  // Re-parsing EncRIC=2 at ic=5 would compute RIC=5 and silently decode entry 4 instead of failing!
  let mut enc_wrap = Vec::new();
  qpack::push_set_capacity(&mut enc_wrap, 64).unwrap();
  for k in 0..5u8 {
    let val = [b'a' + k];
    qpack::push_insert_literal(&mut enc_wrap, b"x-hdr", &val).unwrap();
  }
  let _ = srv
    .handle_stream(StreamId::new(6), &enc_wrap, &mut sc)
    .unwrap();
  assert_eq!(srv.poll_event(), Some(Event::StreamUnblocked(s0)));
  {
    let mut f = srv.handle_stream(s0, &[], &mut sc).unwrap();
    assert_eq!(
      f.next().err(),
      Some(H3Error::QpackDecompressionFailed),
      "replay after insert_count wrap must use saved RIC=1 (evicted -> QPACK_DECOMPRESSION_FAILED)"
    );
  }
  assert!(srv.is_failed());

  // 3) SectionAck for a dynamic field section still waiting unstarted in TxRing
  //    must be rejected with QPACK_DECODER_STREAM_ERROR even after QpackEncOut flushes!
  let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  let mut svr = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  cli.start().unwrap();
  svr.start().unwrap();
  cli.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  cli.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
  cli.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
  svr.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  svr.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
  svr.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
  while let Some(tx) = cli.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = svr.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  while let Some(tx) = svr.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = cli.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  let r0 = StreamId::new(0);
  let req: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "unstarted-ack.example"),
    (":path", "/check"),
    ("x-unstarted", "hold-in-ring"),
  ];
  cli.open_request(r0, req).unwrap();
  // Poll ONLY QpackEncOut (flushing inserts!) and hold r0 HEADERS unstarted via consume(0)!
  let tx_enc = cli.poll_transmit().unwrap();
  assert_eq!(tx_enc.kind(), StreamKind::Existing(StreamId::new(6)));
  let enc_len = tx_enc.bytes().len();
  cli.consume_transmit(enc_len);
  let tx_hdr = cli.poll_transmit().unwrap();
  assert_eq!(tx_hdr.kind(), StreamKind::Existing(r0));
  cli.consume_transmit(0);
  // Premature SectionAck(r0) before r0 HEADERS left TxRing -> QPACK_DECODER_STREAM_ERROR!
  let mut ack_r0 = Vec::new();
  qpack::push_section_ack(&mut ack_r0, r0).unwrap();
  assert_eq!(
    cli.handle_stream(StreamId::new(11), &ack_r0, &mut sc).err(),
    Some(Error::Protocol(H3Error::QpackDecoderStreamError))
  );
  assert!(cli.is_failed());
}

#[test]
fn qpack_dynamic_purge_completion_deferred_fin_push_leak_and_fairness() {
  let mut sc = [0u8; 4096];

  // Helper to complete setup & SETTINGS exchange between dynamic client and server.
  let setup_pair = || {
    let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    let mut svr = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    cli.start().unwrap();
    svr.start().unwrap();
    cli.provide_stream(StreamRole::ControlOut, StreamId::new(2));
    cli.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
    cli.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
    svr.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    svr.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
    svr.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
    let mut sbuf = [0u8; 4096];
    loop {
      let mut progressed = false;
      while let Some(tx) = cli.poll_transmit() {
        progressed = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let b = tx.bytes().to_vec();
          let mut f = svr.handle_stream(sid, &b, &mut sbuf).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      while let Some(tx) = svr.poll_transmit() {
        progressed = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let b = tx.bytes().to_vec();
          let mut f = cli.handle_stream(sid, &b, &mut sbuf).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      if !progressed {
        break;
      }
    }
    (cli, svr)
  };

  // Implicit full write of polled dynamic HEADERS followed by reset_stream
  // before next poll must still mark the section transmitted so an in-flight
  // peer SectionAck is accepted without failing the connection!
  {
    let (mut cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    let req: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "r2-1.example"),
      (":path", "/implicit-purge"),
      ("x-r2-1", "keep-transmitted"),
    ];
    cli.open_request(s0, req).unwrap();
    // Poll 1: QpackEncOut -> deliver to server.
    let enc_tx = cli.poll_transmit().unwrap();
    assert_eq!(enc_tx.kind(), StreamKind::Existing(StreamId::new(6)));
    let enc_bytes = enc_tx.bytes().to_vec();
    let _ = svr
      .handle_stream(StreamId::new(6), &enc_bytes, &mut sc)
      .unwrap();
    // Poll 2: HEADERS on s0 (implicit full write: no consume_transmit, no 3rd poll!).
    let hdr_tx = cli.poll_transmit().unwrap();
    assert_eq!(hdr_tx.kind(), StreamKind::Existing(s0));
    let hdr_bytes = hdr_tx.bytes().to_vec();
    svr.provide_stream(StreamRole::Request, s0);
    {
      let mut f = svr.handle_stream(s0, &hdr_bytes, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    // Collect server's SectionAck(0) on QpackDecOut (stream 11).
    let mut ack_bytes = Vec::new();
    while let Some(tx) = svr.poll_transmit() {
      if tx.kind() == StreamKind::Existing(StreamId::new(11)) {
        ack_bytes.extend_from_slice(tx.bytes());
      }
    }
    assert!(!ack_bytes.is_empty());
    // Client resets s0 BEFORE polling again -> purge sees head_completed!
    cli.reset_stream(s0, H3Error::RequestCancelled.code());
    // In-flight SectionAck(0) MUST succeed!
    let _ = cli
      .handle_stream(StreamId::new(11), &ack_bytes, &mut sc)
      .unwrap();
    assert!(!cli.is_failed());
  }

  // Polled dynamic HEADERS + unrelated handle_stream + consume_transmit(0)
  // must NOT mark the unstarted section transmitted.
  {
    let (mut cli, _svr) = setup_pair();
    let s0 = StreamId::new(0);
    let req: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "r2-5.example"),
      (":path", "/sib"),
      ("x-r2-5", "provisional"),
    ];
    cli.open_request(s0, req).unwrap();
    // Flush QpackEncOut explicitly.
    let enc_tx = cli.poll_transmit().unwrap();
    assert_eq!(enc_tx.kind(), StreamKind::Existing(StreamId::new(6)));
    let enc_len = enc_tx.bytes().len();
    cli.consume_transmit(enc_len);
    // Poll HEADERS on s0, interleave empty read on QpackDecIn, then consume_transmit(0)!
    let hdr_tx = cli.poll_transmit().unwrap();
    assert_eq!(hdr_tx.kind(), StreamKind::Existing(s0));
    let _ = cli.handle_stream(StreamId::new(11), &[], &mut sc).unwrap();
    cli.consume_transmit(0);
    let mut forged_ack = Vec::new();
    qpack::push_section_ack(&mut forged_ack, s0).unwrap();
    assert_eq!(
      cli
        .handle_stream(StreamId::new(11), &forged_ack, &mut sc)
        .err(),
      Some(Error::Protocol(H3Error::QpackDecoderStreamError))
    );
    assert!(cli.is_failed());
  }

  // Rejected open_request (FieldSectionTooLarge) emits
  // ZERO encoder-stream bytes and leaves encoder dynamic table untouched!
  {
    let (mut cli, _svr) = setup_pair();
    // Drain SetCapacity emitted during peer SETTINGS exchange.
    while cli.poll_transmit().is_some() {}
    let big_cookie = std::string::String::from_utf8(std::vec![b'c'; 3072]).unwrap();
    let oversized: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "r2-7.example"),
      (":path", "/oversized"),
      ("x-secret-id", "must-not-leak"),
      ("cookie", big_cookie.as_str()),
    ];
    assert_eq!(
      cli.open_request(StreamId::new(0), oversized),
      Err(Error::FieldSectionTooLarge)
    );
    assert_eq!(cli.qpack_encoder_table().unwrap().insert_count(), 0);
    assert!(
      cli.poll_transmit().is_none(),
      "rejected open_request must not transmit any encoder-stream instructions"
    );
  }

  // Replay validation errors (missing :status -> MessageError) on blocked
  // client push streams whose FIN is given again after the replay release uni slots
  // with NO STOP_SENDING,
  // and untracked server uni reset before first byte emits StreamCancellation!
  {
    let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    cli.start().unwrap();
    let c_ctrl = StreamId::new(2);
    let c_enc = StreamId::new(6);
    let c_dec = StreamId::new(10);
    cli.provide_stream(StreamRole::ControlOut, c_ctrl);
    cli.provide_stream(StreamRole::QpackEncOut, c_enc);
    cli.provide_stream(StreamRole::QpackDecOut, c_dec);
    while cli.poll_transmit().is_some() {}
    cli.set_max_push_id(24).unwrap();
    while cli.poll_transmit().is_some() {}
    let _ = cli
      .handle_stream(StreamId::new(3), &[0x00, 0x04, 0x00], &mut sc)
      .unwrap();
    let _ = cli
      .handle_stream(StreamId::new(7), &[0x02], &mut sc)
      .unwrap();

    // Reset of untracked server-initiated uni stream 99 before any bytes arrive
    // MUST emit StreamCancellation(99)!
    let untracked_uni = StreamId::new(99);
    cli.handle_stream_reset(untracked_uni, H3Error::RequestCancelled.code());
    let mut dec_bytes = Vec::new();
    while let Some(tx) = cli.poll_transmit() {
      if tx.kind() == StreamKind::Existing(c_dec) {
        dec_bytes.extend_from_slice(tx.bytes());
      }
    }
    let mut dec_instrs = Vec::new();
    qpack::DecoderStreamDecoder::new()
      .feed(&dec_bytes, |i| {
        dec_instrs.push(i);
        Ok::<(), ()>(())
      })
      .unwrap();
    assert!(
      dec_instrs.contains(&qpack::DecoderInstruction::StreamCancellation(
        untracked_uni
      )),
      "pre-first-byte reset of server uni stream must emit StreamCancellation(99), got {dec_instrs:?}"
    );

    // Set decoder capacity 4096.
    let mut set_cap = Vec::new();
    qpack::push_set_capacity(&mut set_cap, 4096).unwrap();
    let _ = cli
      .handle_stream(StreamId::new(7), &set_cap, &mut sc)
      .unwrap();

    // Repeat 18 times (> UNI_CAP = 16!): each push stream blocks on RIC = k+1 with
    // a HEADERS frame missing :status (only dynamic rel 0), receives FIN while
    // blocked (not taken), unblocks, fails validation with MessageError on replay,
    // and then takes the FIN.
    for k in 0..18u64 {
      let ps_id = StreamId::new(15 + k * 4);
      let ric = k + 1;
      let enc_ric = qpack::encode_required_insert_count(ric, 4096).unwrap() as u8;
      // Missing :status -> only dynamic index 0 (0x80).
      let bad_fs = [enc_ric, 0x00, 0x80];
      let mut wire = std::vec![0x01u8];
      let mut vbuf = [0u8; 8];
      let vn = varint::encode(k, &mut vbuf).unwrap();
      wire.extend_from_slice(&vbuf[..vn]);
      let mut fh = [0u8; 16];
      let fn_ = frame::encode_header(FrameType::Headers, bad_fs.len() as u64, &mut fh).unwrap();
      wire.extend_from_slice(&fh[..fn_]);
      wire.extend_from_slice(&bad_fs);
      {
        let mut f = cli.handle_stream(ps_id, &wire, &mut sc).unwrap();
        assert!(f.next().unwrap().is_none());
      }
      assert_eq!(cli.handle_stream_fin(ps_id), Err(Error::Blocked));
      let mut ins = Vec::new();
      let name = std::format!("x-push-{k}");
      qpack::push_insert_literal(&mut ins, name.as_bytes(), b"v").unwrap();
      let _ = cli.handle_stream(StreamId::new(7), &ins, &mut sc).unwrap();
      while cli.poll_event().is_some() {}
      {
        let mut f = cli.handle_stream(ps_id, &[], &mut sc).unwrap();
        assert_eq!(f.next().err(), Some(H3Error::MessageError));
        assert!(f.next().unwrap().is_none());
      }
      // The push was found bad, so the FIN given again is answered `Closed`; it ends
      // the peer's half, so the queued STOP_SENDING is withdrawn.
      assert_eq!(cli.handle_stream_fin(ps_id), Err(Error::Closed));
      while let Some(tx) = cli.poll_transmit() {
        assert!(
          !matches!(tx.kind(), StreamKind::StopSending { id, .. } if id == ps_id),
          "push replay error followed by FIN must not emit STOP_SENDING on push {k}"
        );
      }
      assert!(cli.stream_is_gone(ps_id));
      assert!(!cli.is_failed());
    }
  }

  // What lies behind a blocked section stays with the driver, and is given again in front
  // of a large fresh DATA read.
  {
    let (mut cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    svr.provide_stream(StreamRole::Request, s0);
    // Blocked dynamic HEADERS (RIC=1, Base=1) + a small DATA frame.
    let fs = [0x02u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80];
    let mut first_read = Vec::new();
    let mut fh = [0u8; 16];
    let fn_ = frame::encode_header(FrameType::Headers, fs.len() as u64, &mut fh).unwrap();
    first_read.extend_from_slice(&fh[..fn_]);
    first_read.extend_from_slice(&fs);
    let end = first_read.len();
    let dn1 = frame::encode_header(FrameType::Data, 4, &mut fh).unwrap();
    first_read.extend_from_slice(&fh[..dn1]);
    first_read.extend_from_slice(b"head");
    {
      let mut f = svr.handle_stream(s0, &first_read, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
      assert_eq!(f.taken(), end);
    }
    // Unblock stream 0 via client encoder stream (stream 6).
    let mut enc_wire = Vec::new();
    qpack::push_set_capacity(&mut enc_wire, 4096).unwrap();
    qpack::push_insert_literal(&mut enc_wire, b"x-r2-8", b"ok").unwrap();
    let _ = svr
      .handle_stream(StreamId::new(6), &enc_wire, &mut sc)
      .unwrap();
    assert_eq!(svr.poll_event(), Some(Event::StreamUnblocked(s0)));
    // Go on with a 131072-byte (128 KiB) fresh DATA frame!
    let fresh_len = 131_072usize;
    let mut big_fresh = first_read.split_off(end);
    let dn2 = frame::encode_header(FrameType::Data, fresh_len as u64, &mut fh).unwrap();
    big_fresh.extend_from_slice(&fh[..dn2]);
    big_fresh.extend(core::iter::repeat_n(b'B', fresh_len));
    let mut got_req = false;
    let mut got_body = Vec::new();
    {
      let mut f = svr.handle_stream(s0, &big_fresh, &mut sc).unwrap();
      while let Some(frame) = f.next().unwrap() {
        match frame {
          Frame::Request(mut hs) => {
            got_req = true;
            while hs.next().unwrap().is_some() {}
          }
          Frame::Data(chunk) => got_body.extend_from_slice(chunk.payload()),
          _ => {}
        }
      }
    }
    assert!(got_req);
    assert_eq!(got_body.len(), 4 + fresh_len);
    assert_eq!(&got_body[..4], b"head");
    assert!(got_body[4..].iter().all(|&b| b == b'B'));
    let _ = &mut cli;
  }

  // Continuous peer insertions generating QpackDecOut feedback on every
  // poll MUST NOT starve writable application traffic queued in TxRing!
  {
    let (_cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    svr.provide_stream(StreamRole::Request, s0);
    let req_fs = [0x00u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a'];
    let mut req_frame = Vec::new();
    let mut fh = [0u8; 16];
    let fn_ = frame::encode_header(FrameType::Headers, req_fs.len() as u64, &mut fh).unwrap();
    req_frame.extend_from_slice(&fh[..fn_]);
    req_frame.extend_from_slice(&req_fs);
    {
      let mut f = svr.handle_stream(s0, &req_frame, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    // Queue response HEADERS + DATA on s0 in TxRing; drain QpackEncOut first so
    // only TxRing (s0) competes with continuous QpackDecOut (stream 11) feedback!
    let resp: &[(&str, &str)] = &[(":status", "200")];
    svr.send_response(s0, resp, true).unwrap();
    svr
      .send_data_on(s0, crate::backend::copy_from_slice(b"app-payload"))
      .unwrap();
    // Set decoder capacity on peer encoder stream (stream 6).
    let mut init_cap = Vec::new();
    qpack::push_set_capacity(&mut init_cap, 4096).unwrap();
    let _ = svr
      .handle_stream(StreamId::new(6), &init_cap, &mut sc)
      .unwrap();
    // Before every poll_transmit, peer feeds a fresh insert so QpackDecOut (11)
    // ALWAYS has a pending InsertCountIncrement!
    let mut saw_ring_s0 = false;
    for step in 0..8u8 {
      let mut ins = Vec::new();
      let name = std::format!("x-flood-{step}");
      qpack::push_insert_literal(&mut ins, name.as_bytes(), b"1").unwrap();
      let _ = svr.handle_stream(StreamId::new(6), &ins, &mut sc).unwrap();
      let tx = svr.poll_transmit().unwrap();
      if tx.kind() == StreamKind::Existing(s0) {
        saw_ring_s0 = true;
        break;
      }
      let len = tx.bytes().len();
      svr.consume_transmit(len);
    }
    assert!(
      saw_ring_s0,
      "continuous QpackDecOut feedback must yield a guaranteed turn to writable TxRing"
    );
  }
}

#[test]
fn qpack_dynamic_deferred_ack_cancel_before_abort_and_scheduler_fairness() {
  let mut sc = [0u8; 4096];

  let setup_pair = || {
    let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    let mut svr = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    cli.start().unwrap();
    svr.start().unwrap();
    cli.provide_stream(StreamRole::ControlOut, StreamId::new(2));
    cli.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
    cli.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
    svr.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    svr.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
    svr.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
    let mut sbuf = [0u8; 4096];
    loop {
      let mut progressed = false;
      while let Some(tx) = cli.poll_transmit() {
        progressed = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let b = tx.bytes().to_vec();
          let mut f = svr.handle_stream(sid, &b, &mut sbuf).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      while let Some(tx) = svr.poll_transmit() {
        progressed = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let b = tx.bytes().to_vec();
          let mut f = cli.handle_stream(sid, &b, &mut sbuf).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      if !progressed {
        break;
      }
    }
    (cli, svr)
  };

  // Matching SectionAck during unconsumed polled HEADERS
  // followed by partial consume_transmit(1) fails connection with QpackDecoderStreamError!
  {
    let (mut cli, _svr) = setup_pair();
    let s0 = StreamId::new(0);
    let req: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "r3-1.example"),
      (":path", "/short-write"),
      ("x-r3-1", "defer-section-ack"),
    ];
    cli.open_request(s0, req).unwrap();
    // Flush QpackEncOut explicitly.
    let enc_tx = cli.poll_transmit().unwrap();
    assert_eq!(enc_tx.kind(), StreamKind::Existing(StreamId::new(6)));
    let enc_len = enc_tx.bytes().len();
    cli.consume_transmit(enc_len);
    // Poll HEADERS on s0 (provisional), receive matching SectionAck(s0), then short-write 1 byte!
    let hdr_tx = cli.poll_transmit().unwrap();
    assert_eq!(hdr_tx.kind(), StreamKind::Existing(s0));
    assert!(hdr_tx.bytes().len() > 2);
    let mut ack0 = Vec::new();
    qpack::push_section_ack(&mut ack0, s0).unwrap();
    let _ = cli
      .handle_stream(StreamId::new(11), &ack0, &mut sc)
      .unwrap();
    cli.consume_transmit(1);
    assert_eq!(
      cli.poll_event(),
      Some(Event::ConnError(H3Error::QpackDecoderStreamError))
    );
    assert!(cli.is_failed());
  }

  // Peer StreamCancellation(s0) arriving before QUIC abort disables
  // dynamic references on s0 so server response uses static encoding (RIC=0)
  // and pins ZERO dynamic entries!
  {
    let (_cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    svr.provide_stream(StreamRole::Request, s0);
    let req_fs = [0x00u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a'];
    let mut req_frame = Vec::new();
    let mut fh = [0u8; 16];
    let fn_ = frame::encode_header(FrameType::Headers, req_fs.len() as u64, &mut fh).unwrap();
    req_frame.extend_from_slice(&fh[..fn_]);
    req_frame.extend_from_slice(&req_fs);
    {
      let mut f = svr.handle_stream(s0, &req_frame, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    // Client sends QPACK StreamCancellation(s0) BEFORE QUIC RESET_STREAM(s0).
    let mut cancel0 = Vec::new();
    qpack::push_stream_cancellation(&mut cancel0, s0).unwrap();
    let _ = svr
      .handle_stream(StreamId::new(10), &cancel0, &mut sc)
      .unwrap();
    // Server now sends a response with a custom header on s0 -> MUST encode statically!
    let resp: &[(&str, &str)] = &[(":status", "200"), ("x-after-cancel", "no-dynamic-ref")];
    svr.send_response(s0, resp, true).unwrap();
    assert_eq!(svr.qpack_encoder_table().unwrap().insert_count(), 0);
    let mut saw_hdr = false;
    while let Some(tx) = svr.poll_transmit() {
      if tx.kind() == StreamKind::Existing(s0) {
        saw_hdr = true;
        // Frame header (2 bytes: type 0x01 + short len), then QPACK prefix [0x00, 0x00].
        assert_eq!(tx.bytes().get(2..4), Some(&[0x00, 0x00][..]));
      }
    }
    assert!(saw_hdr);
  }

  // Continuous short positive writes on QpackEncOut must NOT starve
  // writable QpackDecOut feedback!
  {
    let (_cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    svr.provide_stream(StreamRole::Request, s0);
    let req_fs = [0x00u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a'];
    let mut req_frame = Vec::new();
    let mut fh = [0u8; 16];
    let fn_ = frame::encode_header(FrameType::Headers, req_fs.len() as u64, &mut fh).unwrap();
    req_frame.extend_from_slice(&fh[..fn_]);
    req_frame.extend_from_slice(&req_fs);
    {
      let mut f = svr.handle_stream(s0, &req_frame, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    // Queue a dynamic response generating > 20 bytes on QpackEncOut (stream 7)
    // AND feed an inbound insert generating InsertCountIncrement on QpackDecOut (stream 11).
    let resp: &[(&str, &str)] = &[
      (":status", "200"),
      (
        "x-long-enc-header-name",
        "x-long-enc-header-value-0123456789",
      ),
    ];
    svr.send_response(s0, resp, true).unwrap();
    let mut ins = Vec::new();
    qpack::push_set_capacity(&mut ins, 4096).unwrap();
    qpack::push_insert_literal(&mut ins, b"x-peer-dec", b"1").unwrap();
    let _ = svr.handle_stream(StreamId::new(6), &ins, &mut sc).unwrap();

    // Feed 1-byte positive writes on QpackEncOut: QpackDecOut (stream 11) MUST
    // get a guaranteed turn within 4 polls!
    let mut saw_dec = false;
    for _ in 0..6 {
      let tx = svr.poll_transmit().unwrap();
      if tx.kind() == StreamKind::Existing(StreamId::new(11)) {
        saw_dec = true;
        break;
      }
      svr.consume_transmit(1);
    }
    assert!(
      saw_dec,
      "continuous positive QpackEncOut writes must yield a guaranteed turn to QpackDecOut"
    );
  }

  // Repeated stalled GOAWAY (consume_transmit(0)) combined with continuous
  // QpackDecOut feedback must NOT defeat QPACK_TX_BURST or starve writable TxRing!
  {
    let (_cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    svr.provide_stream(StreamRole::Request, s0);
    let req_fs = [0x00u8, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a'];
    let mut req_frame = Vec::new();
    let mut fh = [0u8; 16];
    let fn_ = frame::encode_header(FrameType::Headers, req_fs.len() as u64, &mut fh).unwrap();
    req_frame.extend_from_slice(&fh[..fn_]);
    req_frame.extend_from_slice(&req_fs);
    {
      let mut f = svr.handle_stream(s0, &req_frame, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    let resp: &[(&str, &str)] = &[(":status", "200")];
    svr.send_response(s0, resp, true).unwrap();
    let _ = svr.goaway().unwrap();
    let mut init_cap = Vec::new();
    qpack::push_set_capacity(&mut init_cap, 4096).unwrap();
    let _ = svr
      .handle_stream(StreamId::new(6), &init_cap, &mut sc)
      .unwrap();

    let mut saw_ring_s0 = false;
    for step in 0..16u8 {
      let mut ins = Vec::new();
      let name = std::format!("x-goaway-flood-{step}");
      qpack::push_insert_literal(&mut ins, name.as_bytes(), b"1").unwrap();
      let _ = svr.handle_stream(StreamId::new(6), &ins, &mut sc).unwrap();
      let tx = svr.poll_transmit().unwrap();
      match tx.kind() {
        StreamKind::Existing(id) if id == StreamId::new(3) => {
          // Stall GOAWAY on ControlOut with zero progress every time!
          svr.consume_transmit(0);
        }
        StreamKind::Existing(id) if id == s0 => {
          saw_ring_s0 = true;
          break;
        }
        _ => {
          let len = tx.bytes().len();
          svr.consume_transmit(len);
        }
      }
    }
    assert!(
      saw_ring_s0,
      "repeated stalled GOAWAY + continuous QpackDecOut must still yield a turn to writable TxRing"
    );
  }
}

#[test]
fn blocked_stream_returns_blocked_and_replays_200kib_body() {
  let mut sc = [0u8; 4096];
  let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  let mut svr = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  cli.start().unwrap();
  svr.start().unwrap();
  cli.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  cli.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
  cli.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
  svr.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  svr.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
  svr.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
  while let Some(tx) = cli.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = svr.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  while let Some(tx) = svr.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = cli.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }

  let s0 = StreamId::new(0);
  let req: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "fb.example"),
    (":path", "/upload"),
    ("x-fb-key", "fb-dynamic-value"),
  ];
  cli.open_request(s0, req).unwrap();
  let mut enc_wire = Vec::new();
  let mut hdr_wire = Vec::new();
  while let Some(tx) = cli.poll_transmit() {
    if tx.kind() == StreamKind::Existing(StreamId::new(6)) {
      enc_wire.extend_from_slice(tx.bytes());
    } else if tx.kind() == StreamKind::Existing(s0) {
      hdr_wire.extend_from_slice(tx.bytes());
    }
  }
  assert!(!enc_wire.is_empty() && !hdr_wire.is_empty());

  // Build 1 KiB initial body behind the blocked head + 200 KiB offered while blocked.
  let initial_payload = std::vec![b'A'; 1024];
  let extra_payload = std::vec![b'B'; 200 * 1024];
  let mut first_read = hdr_wire;
  let mut fh = [0u8; 16];
  let hn = frame::encode_header(FrameType::Data, initial_payload.len() as u64, &mut fh).unwrap();
  first_read.extend_from_slice(&fh[..hn]);
  first_read.extend_from_slice(&initial_payload);

  let mut blocked_wire = Vec::new();
  let hn2 = frame::encode_header(FrameType::Data, extra_payload.len() as u64, &mut fh).unwrap();
  blocked_wire.extend_from_slice(&fh[..hn2]);
  blocked_wire.extend_from_slice(&extra_payload);

  svr.provide_stream(StreamRole::Request, s0);
  let taken = {
    let mut f = svr.handle_stream(s0, &first_read, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
    f.taken()
  };
  let mut rest = first_read.split_off(taken);
  assert_eq!(rest.len(), hn + initial_payload.len());
  assert!(!svr.is_failed());
  assert!(svr.poll_transmit().is_none());

  // Every later read while blocked returns Err(Error::Blocked) and takes nothing.
  for chunk in blocked_wire.chunks(16 * 1024) {
    assert_eq!(
      svr.handle_stream(s0, chunk, &mut sc).err(),
      Some(Error::Blocked)
    );
  }
  assert!(!svr.is_failed());
  assert!(svr.poll_transmit().is_none());

  // Deliver the encoder-stream inserts -> Event::StreamUnblocked(s0).
  {
    let mut f = svr
      .handle_stream(StreamId::new(6), &enc_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(svr.poll_event(), Some(Event::StreamUnblocked(s0)));

  // Offer what was not taken and the 200 KiB again, and verify the full request + 201 KiB
  // body arrive.
  rest.extend_from_slice(&blocked_wire);
  let mut saw_req = false;
  let mut got_hdr = std::string::String::new();
  let mut got_body = Vec::new();
  for chunk in rest.chunks(16 * 1024) {
    let mut f = svr.handle_stream(s0, chunk, &mut sc).unwrap();
    while let Some(frame) = f.next().unwrap() {
      match frame {
        Frame::Request(mut hdrs) => {
          saw_req = true;
          while let Some(p) = hdrs.next().unwrap() {
            if p.name() == "x-fb-key" {
              got_hdr = std::string::String::from_utf8_lossy(p.value()).into_owned();
            }
          }
        }
        Frame::Data(d) => got_body.extend_from_slice(d.payload()),
        other => panic!("unexpected frame: {:?}", core::mem::discriminant(&other)),
      }
    }
  }
  assert!(saw_req);
  assert_eq!(got_hdr, "fb-dynamic-value");
  assert_eq!(got_body.len(), initial_payload.len() + extra_payload.len());
  assert_eq!(&got_body[..initial_payload.len()], &initial_payload[..]);
  assert_eq!(&got_body[initial_payload.len()..], &extra_payload[..]);
}

#[test]
fn unrelated_stream_reset_and_cancel_push_preserve_provisional_ack() {
  let mut sc = [0u8; 4096];
  let setup_pair = || {
    let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    let mut svr = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    cli.start().unwrap();
    svr.start().unwrap();
    cli.provide_stream(StreamRole::ControlOut, StreamId::new(2));
    cli.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
    cli.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
    svr.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    svr.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
    svr.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
    let mut sbuf = [0u8; 4096];
    loop {
      let mut progressed = false;
      while let Some(tx) = cli.poll_transmit() {
        progressed = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let b = tx.bytes().to_vec();
          let mut f = svr.handle_stream(sid, &b, &mut sbuf).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      while let Some(tx) = svr.poll_transmit() {
        progressed = true;
        if let StreamKind::Existing(sid) = tx.kind() {
          let b = tx.bytes().to_vec();
          let mut f = cli.handle_stream(sid, &b, &mut sbuf).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      if !progressed {
        break;
      }
    }
    (cli, svr)
  };

  // Triggers 1 & 2: local reset_stream and peer handle_stream_reset on unrelated
  // stream s4 while s0's dynamic HEADERS is polled in-flight (implicit full write).
  for peer_reset in [false, true] {
    let (mut cli, mut svr) = setup_pair();
    let s0 = StreamId::new(0);
    let s4 = StreamId::new(4);
    let req0: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "fa.example"),
      (":path", "/s0"),
      ("x-fa-0", "val-0"),
    ];
    cli.open_request(s4, &GET_REQUEST[..]).unwrap();
    while let Some(tx) = cli.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        if sid == s4 {
          svr.provide_stream(StreamRole::Request, s4);
        }
        let mut f = svr.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }
    cli.open_request(s0, req0).unwrap();
    // Flush QpackEncOut explicitly, then poll HEADERS(s0) with implicit full write.
    let enc_tx = cli.poll_transmit().unwrap();
    assert_eq!(enc_tx.kind(), StreamKind::Existing(StreamId::new(6)));
    let enc_bytes = enc_tx.bytes().to_vec();
    cli.consume_transmit(enc_bytes.len());
    let _ = svr
      .handle_stream(StreamId::new(6), &enc_bytes, &mut sc)
      .unwrap();
    let hdr_tx = cli.poll_transmit().unwrap();
    assert_eq!(hdr_tx.kind(), StreamKind::Existing(s0));
    let hdr_bytes = hdr_tx.bytes().to_vec();
    svr.provide_stream(StreamRole::Request, s0);
    {
      let mut f = svr.handle_stream(s0, &hdr_bytes, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    let mut ack_bytes = Vec::new();
    while let Some(tx) = svr.poll_transmit() {
      if tx.kind() == StreamKind::Existing(StreamId::new(11)) {
        ack_bytes.extend_from_slice(tx.bytes());
      }
    }
    assert!(!ack_bytes.is_empty());
    // Feed SectionAck(s0) while s0's HEADERS is still the provisional Ring head -> deferred.
    let _ = cli
      .handle_stream(StreamId::new(11), &ack_bytes, &mut sc)
      .unwrap();
    assert!(!cli.is_failed());
    // Trigger unrelated stream reset on s4 before polling again: must NOT fail!
    if peer_reset {
      cli.handle_stream_reset(s4, H3Error::RequestCancelled.code());
    } else {
      cli.reset_stream(s4, H3Error::RequestCancelled.code());
    }
    assert!(
      !cli.is_failed(),
      "unrelated stream reset (peer_reset={peer_reset}) must preserve provisional ack"
    );
  }

  // Trigger 3: server receives inbound CANCEL_PUSH while a dynamic response on
  // unrelated stream s0 is the provisional Ring head with a deferred SectionAck.
  {
    let (mut cli, mut svr) = setup_pair();
    cli.set_max_push_id(4).unwrap();
    // Every transmit goes to its own stream: MAX_PUSH_ID to the control stream, and
    // anything else queued beside it (an encoder Set Capacity) to its own stream.
    let mut saw_max_push_id = false;
    while let Some(tx) = cli.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        saw_max_push_id |= sid == StreamId::new(2);
        let b = tx.bytes().to_vec();
        let mut f = svr.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }
    assert!(saw_max_push_id);
    assert_eq!(svr.peer_max_push_id(), Some(4));
    let s0 = StreamId::new(0);
    cli.open_request(s0, &GET_REQUEST[..]).unwrap();
    svr.provide_stream(StreamRole::Request, s0);
    let mut saw_req = false;
    while let Some(tx) = cli.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = svr.handle_stream(sid, &b, &mut sc).unwrap();
        while let Some(frame) = f.next().unwrap() {
          if matches!(frame, Frame::Request(_)) {
            saw_req = true;
          }
        }
      }
    }
    assert!(saw_req, "server must receive GET request on s0");
    svr.send_push_promise(s0, 0, PUSH_PROMISE_GET).unwrap();
    svr.open_push_stream(StreamId::new(15), 0).unwrap();
    while let Some(tx) = svr.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = cli.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }
    let resp: &[(&str, &str)] = &[(":status", "200"), ("x-fa-resp", "server-val")];
    svr.send_response(s0, resp, true).unwrap();
    let enc_tx = svr.poll_transmit().unwrap();
    assert_eq!(enc_tx.kind(), StreamKind::Existing(StreamId::new(7)));
    let enc_bytes = enc_tx.bytes().to_vec();
    svr.consume_transmit(enc_bytes.len());
    let _ = cli
      .handle_stream(StreamId::new(7), &enc_bytes, &mut sc)
      .unwrap();
    let resp_tx = svr.poll_transmit().unwrap();
    assert_eq!(resp_tx.kind(), StreamKind::Existing(s0));
    let resp_bytes = resp_tx.bytes().to_vec();
    {
      let mut f = cli.handle_stream(s0, &resp_bytes, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Response { .. })));
    }
    let mut ack_bytes = Vec::new();
    while let Some(tx) = cli.poll_transmit() {
      if tx.kind() == StreamKind::Existing(StreamId::new(10)) {
        ack_bytes.extend_from_slice(tx.bytes());
      }
    }
    assert!(!ack_bytes.is_empty());
    let _ = svr
      .handle_stream(StreamId::new(10), &ack_bytes, &mut sc)
      .unwrap();
    assert!(!svr.is_failed());
    let mut cancel0 = [0u8; 16];
    let cn = frame::encode_cancel_push(0, &mut cancel0).unwrap();
    let _ = svr
      .handle_stream(StreamId::new(2), &cancel0[..cn], &mut sc)
      .unwrap();
    assert!(
      !svr.is_failed(),
      "inbound CANCEL_PUSH must preserve provisional ack for unrelated response"
    );
  }
}

#[test]
fn concurrent_push_streams_and_late_cancelled_streams() {
  let mut sc = [0u8; 512];
  let resp_200 = [0x01u8, 0x03, 0x00, 0x00, 0xd9]; // HEADERS(:status=200)

  // 1) 14 concurrent open push streams on a default client succeed cleanly
  //    (push streams leave the 16-slot uni table once their header is parsed).
  {
    let (mut cli, _svr) = setup_general_pair_for_push();
    cli.set_max_push_id(63).unwrap();
    while cli.poll_transmit().is_some() {}
    for i in 0..14u64 {
      let sid = StreamId::new(15 + i * 4);
      let mut wire = Vec::from([0x01u8, i as u8]);
      wire.extend_from_slice(&resp_200);
      let mut f = cli.handle_stream(sid, &wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Response { .. })));
      assert!(f.next().unwrap().is_none());
    }
    assert!(!cli.is_failed());
  }

  // 2) 64 open push streams succeed; a 65th concurrent push stream (for a
  //    cancelled push ID after window advancement) is refused with STOP_SENDING
  //    without closing the connection.
  {
    let (mut cli, _svr) = setup_general_pair_for_push();
    cli.set_max_push_id(63).unwrap();
    while cli.poll_transmit().is_some() {}
    let req_id = StreamId::new(0);
    cli.open_request(req_id, &GET_REQUEST[..]).unwrap();
    while cli.poll_transmit().is_some() {}
    // Promise and cancel push_id 0 before its stream arrives so retired_below -> 1.
    let pp0 = push_promise_frame(0, PUSH_PROMISE_GET);
    {
      let mut f = cli.handle_stream(req_id, &pp0, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::PushPromise(ref pp)) if pp.push_id() == 0
      ));
    }
    cli.cancel_push(0).unwrap();
    while cli.poll_transmit().is_some() {}
    cli.set_max_push_id(64).unwrap();
    while cli.poll_transmit().is_some() {}

    // Open all 64 push streams for push IDs 1..=64 concurrently!
    for i in 1..=64u64 {
      let sid = StreamId::new(15 + i * 4);
      let mut wire = Vec::new();
      let mut hdr = [0u8; 16];
      wire.push(0x01);
      let n = varint::encode(i, &mut hdr).unwrap();
      wire.extend_from_slice(&hdr[..n]);
      wire.extend_from_slice(&resp_200);
      let mut f = cli.handle_stream(sid, &wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Response { .. })));
      assert!(f.next().unwrap().is_none());
    }
    assert!(!cli.is_failed());

    // 65th concurrent push stream (late stream for cancelled push_id 0): refused with STOP_SENDING.
    let sid65 = StreamId::new(15 + 65 * 4);
    {
      let mut f = cli
        .handle_stream(sid65, &[0x01, 0x00, 0x00, 0x02, b'x', b'y'], &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    assert!(!cli.is_failed());
    assert_eq!(
      cli.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: sid65,
        code: H3Error::RequestCancelled.code()
      })
    );
    // Late bytes on the refused 65th stream are absorbed without error.
    {
      let mut f = cli
        .handle_stream(sid65, &[0x00, 0x01, b'z'], &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    assert!(!cli.is_failed());
  }

  // 3) 14 late streams of cancelled pushes + follow-up chunks: all refused with
  //    STOP_SENDING, zero uni slots leaked, connection stays live.
  {
    let (mut cli, _svr) = setup_general_pair_for_push();
    cli.set_max_push_id(20).unwrap();
    while cli.poll_transmit().is_some() {}
    let req_id = StreamId::new(0);
    cli.open_request(req_id, &GET_REQUEST[..]).unwrap();
    while cli.poll_transmit().is_some() {}
    for i in 0..14u64 {
      let pp = push_promise_frame(i, PUSH_PROMISE_GET);
      let mut f = cli.handle_stream(req_id, &pp, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::PushPromise(_))));
      drop(f);
      cli.cancel_push(i).unwrap();
      while cli.poll_transmit().is_some() {}
    }
    let mut stop_count = 0usize;
    for i in 0..14u64 {
      let sid = StreamId::new(15 + i * 4);
      {
        let preamble = [0x01, i as u8];
        let mut f = cli.handle_stream(sid, &preamble, &mut sc).unwrap();
        assert!(f.next().unwrap().is_none());
      }
      // Follow-up late chunk on each refused push stream.
      {
        let mut f = cli
          .handle_stream(sid, &[0x00, 0x02, b'o', b'k'], &mut sc)
          .unwrap();
        assert!(f.next().unwrap().is_none());
      }
      while let Some(tx) = cli.poll_transmit() {
        if matches!(tx.kind(), StreamKind::StopSending { id, code } if id == sid && code == H3Error::RequestCancelled.code())
        {
          stop_count += 1;
        }
      }
    }
    assert_eq!(stop_count, 14);
    assert!(!cli.is_failed());
    // A 15th valid push stream still opens cleanly (uni table has free slots!).
    let sid14 = StreamId::new(15 + 14 * 4);
    let mut wire = Vec::from([0x01u8, 14u8]);
    wire.extend_from_slice(&resp_200);
    {
      let mut f = cli.handle_stream(sid14, &wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Response { .. })));
    }
    assert!(!cli.is_failed());
  }
}

#[test]
fn qpack_string_bound_and_blocked_stream_limit() {
  // A legal 16,385-byte insert at 65,536 table capacity succeeds on the wire.
  let mut sc = [0u8; 4096];
  let mut cli = Connection::<Client, General>::new(Limits::new().with_qpack(65_536, 4, 65_536));
  cli.start().unwrap();
  let _ = cli
    .handle_stream(StreamId::new(3), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let mut enc_wire = Vec::from([0x02u8]);
  qpack::push_set_capacity(&mut enc_wire, 65_536).unwrap();
  let long_val = std::vec![b'v'; 16_385];
  qpack::push_insert_literal(&mut enc_wire, b"x-big", &long_val).unwrap();
  {
    let mut f = cli
      .handle_stream(StreamId::new(7), &enc_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert!(!cli.is_failed());
  assert_eq!(cli.qpack_decoder_table().unwrap().insert_count(), 1);
}

#[test]
fn unpushable_promise_cancels_push_and_keeps_request_while_missing_pseudo_refuses_push() {
  let mut sc = [0u8; 512];
  let (mut cli, _svr) = setup_general_pair_for_push();
  cli.set_max_push_id(10).unwrap();
  while cli.poll_transmit().is_some() {}
  let req_id = StreamId::new(0);
  cli.open_request(req_id, &GET_REQUEST[..]).unwrap();
  while cli.poll_transmit().is_some() {}

  // 1) Well-formed but unpushable promises: POST, GET with content-length: 0,
  //    and GET without :authority. None may reset req_id; each queues
  //    CANCEL_PUSH and causes its push stream to be refused with STOP_SENDING.
  let post_promise: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/submit"),
  ];
  let cl_promise: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/with-body"),
    ("content-length", "0"),
  ];
  let no_auth_promise: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/no-authority"),
    ("host", "example.com"),
  ];
  let resp_200 = [0x01u8, 0x03, 0x00, 0x00, 0xd9]; // HEADERS(:status=200)
  let mut wire = push_promise_frame(0, post_promise);
  wire.extend_from_slice(&push_promise_frame(1, cl_promise));
  wire.extend_from_slice(&push_promise_frame(2, no_auth_promise));
  wire.extend_from_slice(&resp_200);
  {
    let mut f = cli.handle_stream(req_id, &wire, &mut sc).unwrap();
    // Unpushable promises are skipped; the request's own 200 response arrives intact!
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
    assert!(f.next().unwrap().is_none());
  }
  assert!(!cli.is_failed());

  // Client MUST emit CANCEL_PUSH(0), CANCEL_PUSH(1), CANCEL_PUSH(2) on ControlOut (stream 2).
  let mut ctrl_bytes = Vec::new();
  while let Some(tx) = cli.poll_transmit() {
    assert_eq!(tx.kind(), StreamKind::Existing(StreamId::new(2)));
    ctrl_bytes.extend_from_slice(tx.bytes());
  }
  let mut expected_ctrl = Vec::new();
  for pid in 0..3u64 {
    let mut tmp = [0u8; 16];
    let n = frame::encode_cancel_push(pid, &mut tmp).unwrap();
    expected_ctrl.extend_from_slice(&tmp[..n]);
  }
  assert_eq!(ctrl_bytes, expected_ctrl);

  // Arriving push streams for push_id 0, 1, 2 MUST be refused with STOP_SENDING.
  for pid in 0..3u64 {
    let psid = StreamId::new(15 + pid * 4);
    let mut pwire = Vec::from([0x01u8, pid as u8]);
    pwire.extend_from_slice(&resp_200);
    {
      let mut f = cli.handle_stream(psid, &pwire, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(
      cli.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending {
        id: psid,
        code: H3Error::RequestCancelled.code()
      })
    );
    assert_eq!(cli.poll_event(), None);
  }

  // 2) Malformed promise lacking a mandatory pseudo-header (:method missing):
  //    stays a stream error (H3_MESSAGE_ERROR) on req 4, AND still records
  //    push_id 3 as refused + queues CANCEL_PUSH(3) so its push stream is rejected!
  let req4 = StreamId::new(4);
  cli.open_request(req4, &GET_REQUEST[..]).unwrap();
  while cli.poll_transmit().is_some() {}
  let missing_method: &[(&str, &str)] = &[
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/bad"),
  ];
  let bad_pp = push_promise_frame(3, missing_method);
  {
    let mut f = cli.handle_stream(req4, &bad_pp, &mut sc).unwrap();
    assert_eq!(f.next().err(), Some(H3Error::MessageError));
  }
  assert!(!cli.is_failed());
  let mut saw_cancel3 = false;
  let mut expected_c3 = [0u8; 16];
  let c3_len = frame::encode_cancel_push(3, &mut expected_c3).unwrap();
  while let Some(tx) = cli.poll_transmit() {
    if tx.kind() == StreamKind::Existing(StreamId::new(2)) && tx.bytes() == &expected_c3[..c3_len] {
      saw_cancel3 = true;
    }
  }
  assert!(
    saw_cancel3,
    "malformed promise must still queue CANCEL_PUSH(3)"
  );
  let psid3 = StreamId::new(31);
  {
    let mut f = cli.handle_stream(psid3, &[0x01, 0x03], &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    cli.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: psid3,
      code: H3Error::RequestCancelled.code()
    })
  );
  assert_eq!(cli.poll_event(), None);
}

#[test]
fn server_push_stream_reset_sends_cancel_push_and_client_retires_unpromised_push() {
  let mut sc = [0u8; 512];
  let (mut cli, mut svr) = setup_general_pair_for_push();
  let req_id = StreamId::new(0);
  cli.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = cli.poll_transmit().unwrap().bytes().to_vec();
  svr.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = svr.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }
  cli.set_max_push_id(63).unwrap();
  let max_wire = cli.poll_transmit().unwrap().bytes().to_vec();
  let _ = svr
    .handle_stream(StreamId::new(2), &max_wire, &mut sc)
    .unwrap();
  let _ = svr.poll_event();

  // Server promises push_id 0, transmits promise, opens push stream 15, then
  // resets stream 15 locally: MUST emit BOTH RESET_STREAM(15) AND CANCEL_PUSH(0)!
  svr.send_push_promise(req_id, 0, PUSH_PROMISE_GET).unwrap();
  let pp0_wire = svr.poll_transmit().unwrap().bytes().to_vec();
  let psid = StreamId::new(15);
  svr.open_push_stream(psid, 0).unwrap();
  while svr.poll_transmit().is_some() {}
  svr.reset_stream(psid, H3Error::RequestCancelled.code());
  let mut saw_reset = false;
  let mut ctrl_cancel = Vec::new();
  while let Some(tx) = svr.poll_transmit() {
    match tx.kind() {
      StreamKind::ResetStream { id, code } if id == psid => {
        assert_eq!(code, H3Error::RequestCancelled.code());
        saw_reset = true;
      }
      StreamKind::Existing(id) if id == StreamId::new(3) => {
        ctrl_cancel.extend_from_slice(tx.bytes());
      }
      other => panic!("unexpected transmit: {other:?}"),
    }
  }
  assert!(saw_reset, "server must reset push stream 15");
  let mut expected_c0 = [0u8; 16];
  let c0_len = frame::encode_cancel_push(0, &mut expected_c0).unwrap();
  assert_eq!(
    ctrl_cancel,
    &expected_c0[..c0_len],
    "server resetting a push stream must also send CANCEL_PUSH(0)"
  );

  // Client receives promise 0, then CANCEL_PUSH(0) (push stream header was lost
  // to RESET_STREAM): client retires push_id 0 and can advance MAX_PUSH_ID to 64!
  {
    let mut f = cli.handle_stream(req_id, &pp0_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::PushPromise(_))));
  }
  {
    let mut f = cli
      .handle_stream(StreamId::new(3), &ctrl_cancel, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(cli.poll_event(), Some(Event::CancelPush(0)));
  assert_eq!(cli.set_max_push_id(64), Ok(()));
  while cli.poll_transmit().is_some() {}

  // Client receives push stream 19 for push_id 1 WITHOUT its promise (promise
  // lost), stream FINs: push_id 1 retires immediately so MAX_PUSH_ID(65) succeeds!
  let resp_200 = [0x01u8, 0x03, 0x00, 0x00, 0xd9];
  let mut ps1_wire = Vec::from([0x01u8, 0x01u8]);
  ps1_wire.extend_from_slice(&resp_200);
  {
    let mut f = cli
      .handle_stream(StreamId::new(19), &ps1_wire, &mut sc)
      .unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Response { .. })));
  }
  let _ = cli.handle_stream_fin(StreamId::new(19));
  let _ = cli.poll_event(); // PushStream(19)
  assert_eq!(cli.set_max_push_id(65), Ok(()));
}

#[test]
fn polled_push_promise_inbound_read_consume_zero_still_withdraws_on_goaway_and_reset() {
  // A polled transmit that is then not written was not sent:
  // PUSH_PROMISE polled -> unrelated inbound read -> consume_transmit(0) ->
  // (a) GOAWAY must withdraw both promise and push stream,
  // (b) request reset must withdraw both promise and push stream.
  let mut sc = [0u8; 512];
  for case in ["goaway", "reset"] {
    let (mut cli, mut svr) = setup_general_pair_for_push();
    let req_id = StreamId::new(0);
    cli.open_request(req_id, &GET_REQUEST[..]).unwrap();
    let req_wire = cli.poll_transmit().unwrap().bytes().to_vec();
    svr.provide_stream(StreamRole::Request, req_id);
    {
      let mut f = svr.handle_stream(req_id, &req_wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    cli.set_max_push_id(5).unwrap();
    let max_wire = cli.poll_transmit().unwrap().bytes().to_vec();
    let _ = svr
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    let _ = svr.poll_event();

    svr.send_push_promise(req_id, 0, PUSH_PROMISE_GET).unwrap();
    let push_sid = StreamId::new(15);
    svr.open_push_stream(push_sid, 0).unwrap();

    // Poll PUSH_PROMISE(0), interleave an unrelated inbound read, then consume_transmit(0)!
    let polled = svr.poll_transmit().unwrap();
    assert_eq!(polled.kind(), StreamKind::Existing(req_id));
    let _ = svr.handle_stream(StreamId::new(2), &[], &mut sc).unwrap();
    svr.consume_transmit(0);

    if case == "goaway" {
      let goaway1 = goaway_frame(1);
      let _ = svr
        .handle_stream(StreamId::new(2), &goaway1, &mut sc)
        .unwrap();
    } else {
      svr.handle_stream_reset(req_id, H3Error::RequestCancelled.code());
    }

    let mut saw_push_reset = false;
    while let Some(tx) = svr.poll_transmit() {
      assert_ne!(
        tx.kind(),
        StreamKind::Existing(req_id),
        "unstarted PUSH_PROMISE must be withdrawn on {case}"
      );
      assert_ne!(
        tx.kind(),
        StreamKind::Existing(push_sid),
        "dependent push stream must be withdrawn on {case}"
      );
      if tx.kind()
        == (StreamKind::ResetStream {
          id: push_sid,
          code: H3Error::RequestCancelled.code(),
        })
      {
        saw_push_reset = true;
      }
    }
    assert!(
      saw_push_reset,
      "dependent push stream must receive RESET_STREAM on {case}"
    );
    assert_eq!(
      svr.open_push_stream(StreamId::new(19), 0),
      Err(Error::Protocol(H3Error::IdError))
    );
  }

  // Sibling: client MAX_PUSH_ID polled -> unrelated inbound read -> consume_transmit(0)
  // MUST NOT permanently raise local_max_push_id!
  {
    let (mut cli, _svr) = setup_general_pair_for_push();
    cli.set_max_push_id(2).unwrap();
    let polled = cli.poll_transmit().unwrap();
    assert_eq!(polled.kind(), StreamKind::Existing(StreamId::new(2)));
    let _ = cli.handle_stream(StreamId::new(3), &[], &mut sc).unwrap();
    cli.consume_transmit(0);
    assert_eq!(
      cli
        .handle_stream(StreamId::new(15), &[0x01, 0x00], &mut sc)
        .err(),
      Some(Error::Protocol(H3Error::IdError))
    );
  }
}

#[test]
fn empty_server_recv_buf_lazy_push_tracker_and_redacted_push_promise() {
  let mut sc = [0u8; 512];
  let (mut cli, mut svr) = setup_general_pair_for_push();
  let req_id = StreamId::new(0);
  cli.open_request(req_id, &GET_REQUEST[..]).unwrap();
  let req_wire = cli.poll_transmit().unwrap().bytes().to_vec();
  svr.provide_stream(StreamRole::Request, req_id);
  {
    let mut f = svr.handle_stream(req_id, &req_wire, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
  }

  // Receiving client MAX_PUSH_ID on a server that has not pushed MUST NOT
  // allocate PushTracker, while still exposing peer_max_push_id().
  cli.set_max_push_id(8).unwrap();
  let max_wire = cli.poll_transmit().unwrap().bytes().to_vec();
  {
    let mut f = svr
      .handle_stream(StreamId::new(2), &max_wire, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(svr.peer_max_push_id(), Some(8));
  assert!(
    !svr.has_push_tracker(),
    "inbound MAX_PUSH_ID must not allocate PushTracker before server pushes (N5)"
  );

  // First push allocates PushTracker, and open_push_stream takes a 0-byte recv buffer.
  svr.send_push_promise(req_id, 0, PUSH_PROMISE_GET).unwrap();
  assert!(svr.has_push_tracker());
  let pp_wire = svr.poll_transmit().unwrap().bytes().to_vec();
  let push_sid = StreamId::new(15);
  svr.open_push_stream(push_sid, 0).unwrap();
  assert_eq!(
    svr.stream_held_capacity(push_sid),
    Some(0),
    "server push stream must allocate no receive buffer (F-U)"
  );

  // Frame::PushPromise carries PushPromise struct with redacted Debug.
  {
    let mut f = cli.handle_stream(req_id, &pp_wire, &mut sc).unwrap();
    let Some(Frame::PushPromise(pp)) = f.next().unwrap() else {
      panic!("expected Frame::PushPromise");
    };
    assert_eq!(pp.push_id(), 0);
    let dbg = std::format!("{pp:?}");
    assert!(dbg.contains("push_id: 0"), "unexpected Debug: {dbg}");
    assert!(
      !dbg.contains("example.com"),
      "Debug must redact headers: {dbg}"
    );
    let mut hs = pp.into_headers();
    assert!(hs.next().unwrap().is_some());
  }
}

// ── Tunnels, datagrams, and capsules ─────────────────────────────────────────

#[test]
fn open_connect_tunnel_rejects_headers_and_send_trailers_while_403_allows_trailers() {
  // General mode: once a CONNECT stream receives/sends a 2xx final response,
  // inbound HEADERS fails the connection with H3_FRAME_UNEXPECTED on both live
  // and drop paths, and outbound `send_trailers` is refused with
  // `Error::Protocol(H3Error::FrameUnexpected)`.
  let connect_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
  ];
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let s_open = StreamId::new(0);
  h.client.open_request(s_open, connect_req).unwrap();
  h.pump();
  h.server
    .send_response(s_open, &[(":status", "200")][..], true)
    .unwrap();
  h.pump();

  // Both sides refuse outbound send_trailers on the open CONNECT tunnel.
  assert_eq!(
    h.client.send_trailers(s_open, &[("x-tr", "1")][..]),
    Err(Error::Protocol(H3Error::FrameUnexpected))
  );
  assert_eq!(
    h.server.send_trailers(s_open, &[("x-tr", "1")][..]),
    Err(Error::Protocol(H3Error::FrameUnexpected))
  );

  // Non-2xx CONNECT rejection (403) is an ordinary HTTP error response, NOT an
  // open tunnel, so `send_trailers` on the server side stays allowed!
  let s_rej = StreamId::new(4);
  h.client.open_request(s_rej, connect_req).unwrap();
  h.pump();
  h.server
    .send_response(s_rej, &[(":status", "403")][..], true)
    .unwrap();
  h.server
    .send_trailers(s_rej, &[("x-reason", "denied")][..])
    .expect("trailers allowed on non-2xx CONNECT response");
  h.pump();
  assert!(!h.client.is_failed());
  assert!(!h.server.is_failed());

  // Inbound HEADERS on the open CONNECT stream fails the connection with H3_FRAME_UNEXPECTED
  // on both live and drop paths (server receiving client HEADERS, client receiving server HEADERS).
  let tr = valid_trailers_frame();
  let mut sc = [0u8; 512];
  {
    let mut frames = h.server.handle_stream(s_open, &tr, &mut sc).unwrap();
    assert_eq!(frames.next().err(), Some(H3Error::FrameUnexpected));
  }
  assert!(h.server.is_failed());
  assert_eq!(
    h.server.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );

  // Drop path on the client side also fails with H3_FRAME_UNEXPECTED.
  {
    let _frames = h.client.handle_stream(s_open, &tr, &mut sc).unwrap();
  }
  assert!(h.client.is_failed());
  assert_eq!(
    h.client.poll_event(),
    Some(Event::ConnError(H3Error::FrameUnexpected))
  );
}

#[test]
fn connection_enforces_capsule_rules_on_connect_udp_and_connect_ip() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();

  // Outbound client request with forbidden content-length or content-type is rejected.
  for bad in [("content-length", "0"), ("content-type", "text/plain")] {
    let req: &[(&str, &str)] = &[
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "https"),
      (":authority", "proxy.example"),
      (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
      bad,
    ];
    assert_eq!(
      h.client.open_request(StreamId::new(0), req),
      Err(Error::Protocol(H3Error::MessageError)),
      "outbound connect-udp with {bad:?} must fail"
    );
  }

  // Valid connect-ip request succeeds; server cannot send 204/205/206 or 200+content-length/type,
  // but CAN send 403+content-type (error response).
  let ip_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "connect-ip"),
    (":scheme", "https"),
    (":authority", "vpn.example"),
    (":path", "/ip"),
  ];
  let s0 = StreamId::new(0);
  h.client.open_request(s0, ip_req).unwrap();
  h.pump();

  for bad_status in ["204", "205", "206"] {
    assert_eq!(
      h.server
        .send_response(s0, &[(":status", bad_status)][..], true),
      Err(Error::Protocol(H3Error::MessageError)),
      "outbound connect-ip {bad_status} must fail"
    );
  }
  for bad_hdr in [
    ("content-length", "0"),
    ("content-type", "application/octet-stream"),
  ] {
    assert_eq!(
      h.server
        .send_response(s0, &[(":status", "200"), bad_hdr][..], true),
      Err(Error::Protocol(H3Error::MessageError)),
      "outbound connect-ip 200 with {bad_hdr:?} must fail"
    );
  }
  // 403 with content-type and content-length is a valid HTTP error response.
  h.server
    .send_response(
      s0,
      &[
        (":status", "403"),
        ("content-type", "text/plain"),
        ("content-length", "6"),
      ][..],
      true,
    )
    .expect("non-2xx error response may carry content-type/content-length");
  h.pump();
  assert!(!h.client.is_failed());
  assert!(!h.server.is_failed());

  // Inbound check: server receiving connect-udp with content-type resets stream with MessageError.
  let s_in = StreamId::new(4);
  h.server.provide_stream(StreamRole::Request, s_in);
  let bad_in_req = request_headers_frame(
    &[
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "https"),
      (":authority", "proxy.example"),
      (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
      ("content-type", "application/octet-stream"),
    ][..],
  );
  let mut sc = [0u8; 512];
  {
    let mut f = h.server.handle_stream(s_in, &bad_in_req, &mut sc).unwrap();
    assert_eq!(f.next().err(), Some(H3Error::MessageError));
  }
  assert!(!h.server.is_failed());
  assert_eq!(
    h.server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s_in,
      code: H3Error::MessageError.code(),
    })
  );

  // Inbound check: client receiving 204 on connect-ip resets stream with MessageError.
  let s_c = StreamId::new(8);
  h.client.open_request(s_c, ip_req).unwrap();
  drain_transmits(&mut h.client);
  let bad_resp = request_headers_frame(&[(":status", "204")][..]);
  {
    let mut f = h.client.handle_stream(s_c, &bad_resp, &mut sc).unwrap();
    assert_eq!(f.next().err(), Some(H3Error::MessageError));
  }
  assert!(!h.client.is_failed());
  assert_eq!(
    h.client.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s_c,
      code: H3Error::MessageError.code(),
    })
  );
}

#[test]
fn unknown_protocol_drops_datagrams_until_final_response_or_opt_in() {
  let mut h = Harness::<General>::new();
  h.client.enable_h3_datagram(1200).unwrap();
  h.server.enable_h3_datagram(1200).unwrap();
  h.client.set_peer_max_datagram_size(Some(1200));
  h.server.set_peer_max_datagram_size(Some(1200));
  h.exchange_settings();

  let ext_req: &[(&str, &str)] = &[
    (":method", "CONNECT"),
    (":protocol", "my-custom-ext"),
    (":scheme", "https"),
    (":authority", "ext.example"),
    (":path", "/ext"),
  ];

  // Stream 0: unknown :protocol drops datagrams silently before final response
  // (no reset!), then opts in via enable_stream_datagrams -> datagrams delivered.
  let s0 = StreamId::new(0);
  h.client.open_request(s0, ext_req).unwrap();
  h.pump();
  // Server received HEADERS for unknown :protocol; early datagram MUST be dropped
  // silently (Ok(None), no RESET_STREAM queued).
  assert_eq!(h.server.handle_datagram(b"\x00early-ext"), Ok(None));
  assert!(h.server.poll_transmit().is_none());
  assert!(!h.server.is_failed());

  // Opt in via enable_stream_datagrams and send 200 -> datagrams now delivered.
  h.server.enable_stream_datagrams(s0).unwrap();
  h.server
    .send_response(s0, &[(":status", "200")][..], true)
    .unwrap();
  h.pump();
  let got = h
    .server
    .handle_datagram(b"\x00live-ext")
    .unwrap()
    .expect("opted-in datagram delivered");
  assert_eq!(got.stream_id(), s0);
  assert_eq!(got.payload(), b"live-ext");

  // Stream 4: unknown :protocol WITHOUT enable_stream_datagrams drops before 200,
  // and once 200 is sent/received without opt-in it transitions to Disabled and
  // aborts subsequent datagrams with RESET_STREAM(H3_DATAGRAM_ERROR).
  let s4 = StreamId::new(4);
  h.client.open_request(s4, ext_req).unwrap();
  h.pump();
  assert_eq!(h.server.handle_datagram(b"\x01pre-200"), Ok(None));
  assert!(h.server.poll_transmit().is_none());
  h.server
    .send_response(s4, &[(":status", "200")][..], true)
    .unwrap();
  h.pump();
  assert_eq!(h.server.handle_datagram(b"\x01post-200"), Ok(None));
  assert!(!h.server.is_failed());
  assert_eq!(
    h.server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s4,
      code: H3Error::DatagramError.code(),
    })
  );
}

// ── QPACK and public API ─────────────────────────────────────────────────────

#[test]
fn nine_priority_updates_in_one_read_are_all_kept() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();

  // Open 9 tracked client request streams (0, 4, ..., 32) on the server
  // (pumping as we go so we do not overflow the 8-slot TxRing).
  for i in 0..9u64 {
    let sid = StreamId::new(i * 4);
    h.client.open_request(sid, &GET_REQUEST[..]).unwrap();
    h.pump();
  }

  // Craft 9 PRIORITY_UPDATE frames for streams 0, 4, ..., 32 in ONE read, one more than
  // there are places for events.
  let mut burst = Vec::new();
  let mut fbuf = [0u8; 32];
  for i in 0..9u64 {
    let urgency = (i % 8) as u8;
    let inc = i % 2 == 1;
    let prio = Priority::new(urgency, inc).unwrap();
    let n = frame::encode_priority_update(
      PriorityTarget::Request(StreamId::new(i * 4)),
      prio,
      &mut fbuf,
    )
    .unwrap();
    burst.extend_from_slice(&fbuf[..n]);
  }

  // Eight are taken, and the ninth when their events are polled.
  let mut sc = [0u8; 256];
  let mut rest = burst.as_slice();
  for updates in [8, 1] {
    let taken = {
      let mut f = h
        .server
        .handle_stream(StreamId::new(2), rest, &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
      f.taken()
    };
    assert_eq!(taken == rest.len(), updates == 1);
    rest = &rest[taken..];
    let mut ev_count = 0usize;
    while let Some(ev) = h.server.poll_event() {
      assert!(matches!(ev, Event::PriorityUpdate(_)));
      ev_count += 1;
    }
    assert_eq!(ev_count, updates);
  }
  assert!(!h.server.is_failed());
  for i in 0..9u64 {
    let sid = StreamId::new(i * 4);
    let expected = Priority::new((i % 8) as u8, i % 2 == 1).unwrap();
    assert_eq!(
      h.server.stream_priority(sid),
      Some(expected),
      "tracked stream {i} must have its latest priority"
    );
  }
}

#[test]
fn origin_info_describes_received_frame_including_trailing_empty_frame() {
  let mut client = Connection::<Client, General>::new(Limits::new());
  client.start().unwrap();
  let mut sc = [0u8; 256];
  let mut fbuf = [0u8; 128];

  // Frame 1: one origin ("https://one.example", len 19 -> encoded 21 bytes).
  let n1 = origin::encode_origin_frame(["https://one.example"], &mut fbuf).unwrap();
  let mut wire1 = Vec::from([0x00u8, 0x04, 0x00]);
  wire1.extend_from_slice(&fbuf[..n1]);
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &wire1, &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  assert_eq!(
    client.poll_event(),
    Some(Event::Origin(OriginInfo::new(1, 21)))
  );
  assert_eq!(
    client.peer_origins().unwrap().collect::<Vec<_>>(),
    ["https://one.example"]
  );

  // Frame 2: empty ORIGIN frame (`0c 00`) -> Event::Origin reports count=0,
  // encoded_len=0, is_empty() == true, while peer_origins() preserves Frame 1!
  let n2 = origin::encode_origin_frame(core::iter::empty::<&str>(), &mut fbuf).unwrap();
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &fbuf[..n2], &mut sc)
      .unwrap();
    assert!(f.next().unwrap().is_none());
  }
  let ev = client.poll_event();
  assert_eq!(ev, Some(Event::Origin(OriginInfo::new(0, 0))));
  if let Some(Event::Origin(info)) = ev {
    assert!(info.is_empty());
    assert!(info.is_complete());
  }
  assert_eq!(
    client.peer_origins().unwrap().collect::<Vec<_>>(),
    ["https://one.example"]
  );
}

#[test]
fn connection_never_indexed_forwarding_sensitive_names_and_zero_encoder_capacity() {
  use crate::headers::HeaderField;

  // Client enables both decoder & encoder (4096); proxy/server enables decoder (4096)
  // and disables encoder inserts (encoder_max_table_capacity = 0).
  let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 0));
  client.start().unwrap();
  server.start().unwrap();

  let mut c_ctrl_in = None;
  let mut s_ctrl_in = None;
  let mut c_enc_out = None;
  let mut s_enc_out = None;
  let mut c_dec_out = None;
  let mut s_dec_out = None;
  let mut sc = [0u8; 512];

  // Exchange setup streams.
  while let Some(tx) = client.poll_transmit() {
    let kind = tx.kind();
    let bytes = tx.bytes().to_vec();
    match kind {
      StreamKind::OpenUni(StreamRole::ControlOut) => {
        client.provide_stream(StreamRole::ControlOut, StreamId::new(2));
        s_ctrl_in = Some(StreamId::new(2));
        let _ = server
          .handle_stream(StreamId::new(2), &bytes, &mut sc)
          .unwrap();
      }
      StreamKind::OpenUni(StreamRole::QpackEncOut) => {
        client.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
        c_enc_out = Some(StreamId::new(6));
        let _ = server
          .handle_stream(StreamId::new(6), &bytes, &mut sc)
          .unwrap();
      }
      StreamKind::OpenUni(StreamRole::QpackDecOut) => {
        client.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
        c_dec_out = Some(StreamId::new(10));
        let _ = server
          .handle_stream(StreamId::new(10), &bytes, &mut sc)
          .unwrap();
      }
      _ => {}
    }
  }
  while let Some(tx) = server.poll_transmit() {
    let kind = tx.kind();
    let bytes = tx.bytes().to_vec();
    match kind {
      StreamKind::OpenUni(StreamRole::ControlOut) => {
        server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
        c_ctrl_in = Some(StreamId::new(3));
        let _ = client
          .handle_stream(StreamId::new(3), &bytes, &mut sc)
          .unwrap();
      }
      StreamKind::OpenUni(StreamRole::QpackEncOut) => {
        server.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
        s_enc_out = Some(StreamId::new(7));
        let _ = client
          .handle_stream(StreamId::new(7), &bytes, &mut sc)
          .unwrap();
      }
      StreamKind::OpenUni(StreamRole::QpackDecOut) => {
        server.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
        s_dec_out = Some(StreamId::new(11));
        let _ = client
          .handle_stream(StreamId::new(11), &bytes, &mut sc)
          .unwrap();
      }
      _ => {}
    }
  }
  assert!(c_ctrl_in.is_some() && s_ctrl_in.is_some() && c_dec_out.is_some() && s_dec_out.is_some());
  assert!(c_enc_out.is_some() && s_enc_out.is_some());

  // Server has encoder_max_table_capacity = 0 -> active encoder capacity MUST be 0!
  assert_eq!(server.qpack_encoder_table().unwrap().capacity(), 0);
  assert_eq!(client.qpack_encoder_table().unwrap().capacity(), 4096);

  // Client sends request with explicit N=1 `x-api-key`, sensitive `authorization`,
  // and normal `x-tag` (only `x-tag` is inserted into the dynamic table!).
  let req = [
    HeaderField::new(":method", b"GET"),
    HeaderField::new(":scheme", b"https"),
    HeaderField::new(":authority", b"api.example"),
    HeaderField::new(":path", b"/v1/items"),
    HeaderField::never_indexed("x-api-key", b"tok-secret-123"),
    HeaderField::new("authorization", b"Bearer secret-456"),
    HeaderField::new("x-tag", b"cacheable"),
  ];
  let sid = StreamId::new(0);
  client.open_request(sid, &req[..]).unwrap();

  let mut req_wire = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    let kind = tx.kind();
    let bytes = tx.bytes().to_vec();
    match kind {
      StreamKind::Existing(id) if id == c_enc_out.unwrap() => {
        let _ = server.handle_stream(id, &bytes, &mut sc).unwrap();
      }
      StreamKind::Existing(id) if id == sid => req_wire.extend_from_slice(&bytes),
      _ => {}
    }
  }

  // Server decodes dynamically and observes never_index == true on x-api-key & authorization,
  // and false on x-tag; dynamic table never inserted x-api-key or authorization!
  server.provide_stream(StreamRole::Request, sid);
  let mut saw_api_key_ni = false;
  let mut saw_auth_ni = false;
  let mut saw_tag_ni = true;
  {
    let mut frames = server.handle_stream(sid, &req_wire, &mut sc).unwrap();
    let Some(Frame::Request(mut hs)) = frames.next().unwrap() else {
      panic!("expected Request");
    };
    while let Some(p) = hs.next().unwrap() {
      if p.name() == "x-api-key" {
        saw_api_key_ni = p.never_index();
      } else if p.name() == "authorization" {
        saw_auth_ni = p.never_index();
      } else if p.name() == "x-tag" {
        saw_tag_ni = p.never_index();
      }
    }
  }
  assert!(
    saw_api_key_ni,
    "x-api-key must arrive with never_index == true"
  );
  assert!(
    saw_auth_ni,
    "authorization must arrive with never_index == true"
  );
  assert!(!saw_tag_ni, "x-tag is normal indexable field");

  // Server sends response with `set-cookie` and `x-resp-normal`: with encoder cap = 0,
  // server MUST insert nothing (insert_count == 0) and mark `set-cookie` N=1!
  let resp = [
    HeaderField::new(":status", b"200"),
    HeaderField::new("set-cookie", b"s=999"),
    HeaderField::new("x-resp-normal", b"abc"),
  ];
  server.send_response(sid, &resp[..], true).unwrap();
  assert_eq!(server.qpack_encoder_table().unwrap().insert_count(), 0);
  let mut resp_wire = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    let kind = tx.kind();
    let bytes = tx.bytes().to_vec();
    if kind == StreamKind::Existing(sid) {
      resp_wire.extend_from_slice(&bytes);
    }
  }
  let mut saw_set_cookie_ni = false;
  {
    let mut frames = client.handle_stream(sid, &resp_wire, &mut sc).unwrap();
    let Some(Frame::Response {
      interim: false,
      mut headers,
    }) = frames.next().unwrap()
    else {
      panic!("expected Response");
    };
    while let Some(p) = headers.next().unwrap() {
      if p.name() == "set-cookie" {
        saw_set_cookie_ni = p.never_index();
      }
    }
  }
  assert!(
    saw_set_cookie_ni,
    "set-cookie must arrive with never_index == true"
  );
}

#[test]
fn connection_static_path_enforces_max_field_section_lines() {
  // A static-only General server does not take a 513-line static field section, and keeps
  // the connection alive.
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let sid = StreamId::new(0);
  h.server.provide_stream(StreamRole::Request, sid);

  // 513 static lines (:method: GET = 0xd1): 515 bytes encoded, and one line more than
  // MAX_DECODED_FIELD_LINES.
  let mut qpack = std::vec![0x00u8, 0x00];
  qpack.resize(2 + 513, 0xd1);
  let frame = headers_frame_from_qpack(&qpack);
  let mut sc = [0u8; 256];
  {
    let mut frames = h.server.handle_stream(sid, &frame, &mut sc).unwrap();
    assert!(matches!(frames.next(), Ok(Some(Frame::HeadersTooLarge))));
    assert!(matches!(frames.next(), Ok(None)));
  }
  assert!(!h.server.is_failed());
  assert!(h.server.poll_transmit().is_none());
}

fn data_frame_bytes(payload: &[u8]) -> Vec<u8> {
  let mut hdr = [0u8; 16];
  let n = crate::frame::encode_header(
    crate::frame::FrameType::Data,
    payload.len() as u64,
    &mut hdr,
  )
  .expect("data header");
  let mut out = Vec::with_capacity(n + payload.len());
  out.extend_from_slice(&hdr[..n]);
  out.extend_from_slice(payload);
  out
}

fn data_header_only(declared_len: u64) -> Vec<u8> {
  let mut hdr = [0u8; 16];
  let n = crate::frame::encode_header(crate::frame::FrameType::Data, declared_len, &mut hdr)
    .expect("data header");
  hdr[..n].to_vec()
}

#[test]
fn inbound_content_length_short_exact_long_single_multi_trailers_both_roles() {
  let mut sc = [0u8; 1024];

  // 1) Client receiving responses: exact (1 frame & multi-frame, with & without trailers),
  //    short (at FIN and at trailers), long (fails from DATA header BEFORE any payload).
  for with_trailers in [false, true] {
    for multi_frame in [false, true] {
      // Exact body (5 bytes) succeeds cleanly.
      let mut h = general_client_after_open(StreamId::new(0));
      let mut wire = request_headers_frame(&[(":status", "200"), ("content-length", "5")][..]);
      if multi_frame {
        wire.extend_from_slice(&data_frame_bytes(b"he"));
        wire.extend_from_slice(&data_frame_bytes(b"llo"));
      } else {
        wire.extend_from_slice(&data_frame_bytes(b"hello"));
      }
      if with_trailers {
        wire.extend_from_slice(&request_headers_frame(&[("x-sig", "ok")][..]));
      }
      let mut body = Vec::new();
      let mut saw_trailers = false;
      {
        let mut f = h
          .client
          .handle_stream(StreamId::new(0), &wire, &mut sc)
          .unwrap();
        while let Some(frame) = f.next().unwrap() {
          match frame {
            Frame::Data(d) => body.extend_from_slice(d.payload()),
            Frame::Trailers(_) => saw_trailers = true,
            _ => {}
          }
        }
      }
      assert_eq!(h.client.handle_stream_fin(StreamId::new(0)), Ok(()));
      assert_eq!(body, b"hello");
      assert_eq!(saw_trailers, with_trailers);
      assert!(!h.client.is_failed());
      assert!(h.client.poll_transmit().is_none());

      // Short body (3 of 5 bytes): fails at trailers OR at FIN with stream-scoped MessageError.
      let mut h = general_client_after_open(StreamId::new(0));
      let sibling = StreamId::new(4);
      h.client.open_request(sibling, &GET_REQUEST[..]).unwrap();
      let _ = drain_transmits(&mut h.client);
      let mut wire = request_headers_frame(&[(":status", "200"), ("content-length", "5")][..]);
      if multi_frame {
        wire.extend_from_slice(&data_frame_bytes(b"h"));
        wire.extend_from_slice(&data_frame_bytes(b"el"));
      } else {
        wire.extend_from_slice(&data_frame_bytes(b"hel"));
      }
      if with_trailers {
        wire.extend_from_slice(&request_headers_frame(&[("x-sig", "ok")][..]));
      }
      let mut got_err = None;
      {
        let mut f = h
          .client
          .handle_stream(StreamId::new(0), &wire, &mut sc)
          .unwrap();
        loop {
          match f.next() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
              got_err = Some(e);
              break;
            }
          }
        }
      }
      if with_trailers {
        assert_eq!(got_err, Some(H3Error::MessageError));
      } else {
        assert_eq!(got_err, None);
        assert_eq!(
          h.client.handle_stream_fin(StreamId::new(0)),
          Err(Error::Protocol(H3Error::MessageError))
        );
      }
      assert!(
        !h.client.is_failed(),
        "stream error leaves connection alive"
      );
      assert!(!h.client.stream_is_gone(sibling));
      assert_eq!(
        h.client.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: StreamId::new(0),
          code: H3Error::MessageError.code(),
        })
      );

      // Long body: header declares bytes passing Content-Length (5). Fails from the
      // frame header BEFORE any payload bytes of that overflowing frame are handed out!
      let mut h = general_client_after_open(StreamId::new(0));
      let mut wire = request_headers_frame(&[(":status", "200"), ("content-length", "5")][..]);
      if multi_frame {
        wire.extend_from_slice(&data_frame_bytes(b"hel"));
        // Second frame header declares 4 bytes (3 + 4 = 7 > 5), even with payload present!
        wire.extend_from_slice(&data_frame_bytes(b"lo!!"));
      } else {
        // Header-only 6-byte DATA frame (0 payload bytes arrived yet) MUST fail immediately!
        wire.extend_from_slice(&data_header_only(6));
      }
      let mut body = Vec::new();
      let mut err = None;
      {
        let mut f = h
          .client
          .handle_stream(StreamId::new(0), &wire, &mut sc)
          .unwrap();
        loop {
          match f.next() {
            Ok(Some(Frame::Data(d))) => body.extend_from_slice(d.payload()),
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
              err = Some(e);
              break;
            }
          }
        }
      }
      assert_eq!(err, Some(H3Error::MessageError));
      if multi_frame {
        assert_eq!(
          body, b"hel",
          "no bytes of the overflowing second DATA frame may be handed out"
        );
      } else {
        assert!(
          body.is_empty(),
          "0 bytes handed out before header rejection"
        );
      }
      assert!(!h.client.is_failed());
      assert_eq!(
        h.client.poll_transmit().map(|t| t.kind()),
        Some(StreamKind::ResetStream {
          id: StreamId::new(0),
          code: H3Error::MessageError.code(),
        })
      );
    }
  }

  // 2) Server receiving requests: exact, short (FIN & trailers), long (header-before-payload).
  for case in ["exact", "short_fin", "short_trailers", "long_header"] {
    let mut s = general_server_handshaking_with_peer_settings();
    let sid = StreamId::new(0);
    let sibling = StreamId::new(4);
    s.provide_stream(StreamRole::Request, sid);
    s.provide_stream(StreamRole::Request, sibling);

    let mut wire = request_headers_frame(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "api.example"),
        (":path", "/upload"),
        ("content-length", "4"),
      ][..],
    );
    match case {
      "exact" => {
        wire.extend_from_slice(&data_frame_bytes(b"ab"));
        wire.extend_from_slice(&data_frame_bytes(b"cd"));
        wire.extend_from_slice(&request_headers_frame(&[("x-end", "1")][..]));
      }
      "short_fin" => {
        wire.extend_from_slice(&data_frame_bytes(b"ab"));
      }
      "short_trailers" => {
        wire.extend_from_slice(&data_frame_bytes(b"ab"));
        wire.extend_from_slice(&request_headers_frame(&[("x-end", "1")][..]));
      }
      "long_header" => {
        wire.extend_from_slice(&data_frame_bytes(b"ab"));
        wire.extend_from_slice(&data_frame_bytes(b"cdef"));
      }
      _ => unreachable!(),
    }
    let mut body = Vec::new();
    let mut err = None;
    {
      let mut f = s.handle_stream(sid, &wire, &mut sc).unwrap();
      loop {
        match f.next() {
          Ok(Some(Frame::Data(d))) => body.extend_from_slice(d.payload()),
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(e) => {
            err = Some(e);
            break;
          }
        }
      }
    }
    match case {
      "exact" => {
        assert_eq!(err, None);
        assert_eq!(s.handle_stream_fin(sid), Ok(()));
        assert_eq!(body, b"abcd");
        assert!(!s.is_failed());
        assert!(s.poll_transmit().is_none());
      }
      "short_fin" => {
        assert_eq!(err, None);
        assert_eq!(
          s.handle_stream_fin(sid),
          Err(Error::Protocol(H3Error::MessageError))
        );
        assert!(!s.is_failed());
        assert!(!s.stream_is_gone(sibling));
        assert_eq!(
          s.poll_transmit().map(|t| t.kind()),
          Some(StreamKind::ResetStream {
            id: sid,
            code: H3Error::MessageError.code(),
          })
        );
      }
      "short_trailers" => {
        assert_eq!(err, Some(H3Error::MessageError));
        assert!(!s.is_failed());
        assert!(!s.stream_is_gone(sibling));
      }
      "long_header" => {
        assert_eq!(err, Some(H3Error::MessageError));
        assert_eq!(
          body, b"ab",
          "overflowing request DATA frame payload must not be delivered"
        );
        assert!(!s.is_failed());
        assert!(!s.stream_is_gone(sibling));
      }
      _ => unreachable!(),
    }
  }
}

#[test]
fn content_length_duplicates_malformed_and_above_2_pow_53() {
  let mut sc = [0u8; 1024];

  // Equal duplicate Content-Length on inbound counts as one.
  {
    let mut h = general_client_after_open(StreamId::new(0));
    let mut wire = request_headers_frame(
      &[
        (":status", "200"),
        ("content-length", "3"),
        ("content-length", "03"),
      ][..],
    );
    wire.extend_from_slice(&data_frame_bytes(b"xyz"));
    let mut body = Vec::new();
    {
      let mut f = h
        .client
        .handle_stream(StreamId::new(0), &wire, &mut sc)
        .unwrap();
      while let Some(frame) = f.next().unwrap() {
        if let Frame::Data(d) = frame {
          body.extend_from_slice(d.payload());
        }
      }
    }
    assert_eq!(h.client.handle_stream_fin(StreamId::new(0)), Ok(()));
    assert_eq!(body, b"xyz");
    assert!(!h.client.is_failed());
    assert!(h.client.poll_transmit().is_none());
  }

  // Conflicting or unreadable Content-Length values are rejected with stream-scoped MessageError.
  let bad_sections: &[&[(&str, &str)]] = &[
    &[
      (":status", "200"),
      ("content-length", "3"),
      ("content-length", "4"),
    ],
    &[(":status", "200"), ("content-length", "")],
    &[(":status", "200"), ("content-length", "abc")],
    &[(":status", "200"), ("content-length", "-5")],
    &[(":status", "200"), ("content-length", "+5")],
    &[(":status", "200"), ("content-length", "5, 5")],
    &[
      (":status", "200"),
      ("content-length", "99999999999999999999999999"),
    ],
  ];
  for &hdrs in bad_sections {
    let mut h = general_client_after_open(StreamId::new(0));
    let wire = request_headers_frame(hdrs);
    {
      let mut f = h
        .client
        .handle_stream(StreamId::new(0), &wire, &mut sc)
        .unwrap();
      assert_eq!(f.next().err(), Some(H3Error::MessageError), "hdrs={hdrs:?}");
    }
    assert!(!h.client.is_failed());
  }

  // Length above 2^53 (`1 << 54 = 18_014_398_509_481_984`):
  // (a) DATA frame header declaring `(1 << 54) + 1` fails immediately from header.
  let big_cl: u64 = 1u64 << 54;
  let big_cl_str = std::format!("{big_cl}");
  {
    let mut h = general_client_after_open(StreamId::new(0));
    let mut wire =
      request_headers_frame(&[(":status", "200"), ("content-length", big_cl_str.as_str())][..]);
    wire.extend_from_slice(&data_header_only(big_cl + 1));
    {
      let mut f = h
        .client
        .handle_stream(StreamId::new(0), &wire, &mut sc)
        .unwrap();
      assert!(matches!(f.next(), Ok(Some(Frame::Response { .. }))));
      assert_eq!(f.next().err(), Some(H3Error::MessageError));
    }
    assert!(!h.client.is_failed());
  }
  // (b) Short body (5 bytes + FIN) against `Content-Length > 2^53` fails at FIN.
  {
    let mut h = general_client_after_open(StreamId::new(0));
    let mut wire =
      request_headers_frame(&[(":status", "200"), ("content-length", big_cl_str.as_str())][..]);
    wire.extend_from_slice(&data_frame_bytes(b"short"));
    {
      let mut f = h
        .client
        .handle_stream(StreamId::new(0), &wire, &mut sc)
        .unwrap();
      while f.next().unwrap().is_some() {}
    }
    assert_eq!(
      h.client.handle_stream_fin(StreamId::new(0)),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert!(!h.client.is_failed());
    assert_eq!(
      h.client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: StreamId::new(0),
        code: H3Error::MessageError.code(),
      })
    );
  }
}

#[test]
fn content_length_exceptions_head_204_304_and_accepted_connect() {
  let mut sc = [0u8; 1024];

  // 1) HEAD response: Content-Length: 1000 with 0 DATA + FIN (and optional trailers) succeeds;
  //    any non-empty DATA fails immediately with MessageError.
  {
    let mut h = Harness::<General>::new();
    h.exchange_settings();
    let s0 = StreamId::new(0);
    let head_req: &[(&str, &str)] = &[
      (":method", "HEAD"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/big"),
    ];
    h.client.open_request(s0, head_req).unwrap();
    h.client.finish(s0).unwrap();
    h.pump();

    // Server sends 200 with Content-Length: 1000, refuses non-empty DATA, allows trailers + finish.
    h.server
      .send_response(
        s0,
        &[(":status", "200"), ("content-length", "1000")][..],
        true,
      )
      .unwrap();
    assert_eq!(
      h.server
        .send_data_on(s0, crate::backend::copy_from_slice(b"x")),
      Err(Error::Protocol(H3Error::MessageError))
    );
    h.server.send_trailers(s0, &[("x-tr", "ok")][..]).unwrap();
    h.server.finish(s0).unwrap();
    h.pump();
    assert!(!h.client.is_failed());
    assert!(!h.server.is_failed());
    assert!(h.client.poll_transmit().is_none());

    // Client receiving non-empty DATA on HEAD 200 fails with MessageError.
    let s4 = StreamId::new(4);
    h.client.open_request(s4, head_req).unwrap();
    let _ = drain_transmits(&mut h.client);
    let mut bad_head = request_headers_frame(&[(":status", "200"), ("content-length", "10")][..]);
    bad_head.extend_from_slice(&data_header_only(1));
    {
      let mut f = h.client.handle_stream(s4, &bad_head, &mut sc).unwrap();
      assert!(matches!(f.next(), Ok(Some(Frame::Response { .. }))));
      assert_eq!(f.next().err(), Some(H3Error::MessageError));
    }
    assert!(!h.client.is_failed());
  }

  // 2) 204 and 304 responses: 0 DATA + FIN succeeds (even with inbound CL); non-empty DATA
  //    or trailers fail with MessageError. Outbound 204 rejects CL; outbound 304 permits CL.
  for status in ["204", "304"] {
    let mut h = Harness::<General>::new();
    h.exchange_settings();
    let s0 = StreamId::new(0);
    h.client.open_request(s0, &GET_REQUEST[..]).unwrap();
    h.client.finish(s0).unwrap();
    h.pump();

    if status == "204" {
      assert_eq!(
        h.server
          .send_response(s0, &[(":status", "204"), ("content-length", "0")][..], true),
        Err(Error::Protocol(H3Error::MessageError))
      );
      h.server
        .send_response(s0, &[(":status", "204")][..], true)
        .unwrap();
    } else {
      h.server
        .send_response(
          s0,
          &[(":status", "304"), ("content-length", "999")][..],
          true,
        )
        .unwrap();
    }
    assert_eq!(
      h.server
        .send_data_on(s0, crate::backend::copy_from_slice(b"a")),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert_eq!(
      h.server.send_trailers(s0, &[("x-tr", "1")][..]),
      Err(Error::Protocol(H3Error::MessageError))
    );
    h.server.finish(s0).unwrap();
    h.pump();
    assert!(!h.client.is_failed());
    assert!(!h.server.is_failed());

    // Inbound trailers or non-empty DATA on 204/304 rejected with MessageError.
    let s4 = StreamId::new(4);
    h.client.open_request(s4, &GET_REQUEST[..]).unwrap();
    let _ = drain_transmits(&mut h.client);
    let mut with_tr = request_headers_frame(&[(":status", status), ("content-length", "5")][..]);
    with_tr.extend_from_slice(&request_headers_frame(&[("x-tr", "1")][..]));
    {
      let mut f = h.client.handle_stream(s4, &with_tr, &mut sc).unwrap();
      assert!(matches!(f.next(), Ok(Some(Frame::Response { .. }))));
      assert_eq!(f.next().err(), Some(H3Error::MessageError));
    }
    assert!(!h.client.is_failed());

    let s8 = StreamId::new(8);
    h.client.open_request(s8, &GET_REQUEST[..]).unwrap();
    let _ = drain_transmits(&mut h.client);
    let mut with_data = request_headers_frame(&[(":status", status), ("content-length", "5")][..]);
    with_data.extend_from_slice(&data_header_only(1));
    {
      let mut f = h.client.handle_stream(s8, &with_data, &mut sc).unwrap();
      assert!(matches!(f.next(), Ok(Some(Frame::Response { .. }))));
      assert_eq!(f.next().err(), Some(H3Error::MessageError));
    }
    assert!(!h.client.is_failed());
  }

  // 3) Accepted CONNECT vs refused CONNECT:
  //    - Accepted 200: outbound CL refused; inbound CL ignored per RFC 9110 §9.3.6 and
  //      arbitrary tunnel DATA (> CL) succeeds.
  //    - Refused 403: Content-Length IS enforced on the error response!
  {
    let mut h = Harness::<General>::new();
    h.exchange_settings();
    let s0 = StreamId::new(0);
    let conn_req: &[(&str, &str)] = &[(":method", "CONNECT"), (":authority", "tunnel.example:443")];
    h.client.open_request(s0, conn_req).unwrap();
    h.pump();

    // Server cannot attach Content-Length to 200 CONNECT acceptance.
    assert_eq!(
      h.server
        .send_response(s0, &[(":status", "200"), ("content-length", "5")][..], true),
      Err(Error::Protocol(H3Error::MessageError))
    );
    h.server
      .send_response(s0, &[(":status", "200")][..], true)
      .unwrap();
    h.server
      .send_data_on(s0, crate::backend::copy_from_slice(b"tunnel-payload-bytes"))
      .unwrap();
    h.pump();
    assert!(!h.client.is_failed());
    assert!(!h.server.is_failed());

    // Client receiving 200 + Content-Length: 2 (raw wire) on CONNECT ignores CL and accepts 10B DATA.
    let s4 = StreamId::new(4);
    h.client.open_request(s4, conn_req).unwrap();
    let _ = drain_transmits(&mut h.client);
    let mut wire = request_headers_frame(&[(":status", "200"), ("content-length", "2")][..]);
    wire.extend_from_slice(&data_frame_bytes(b"0123456789"));
    let mut got = Vec::new();
    {
      let mut f = h.client.handle_stream(s4, &wire, &mut sc).unwrap();
      while let Some(frame) = f.next().unwrap() {
        if let Frame::Data(d) = frame {
          got.extend_from_slice(d.payload());
        }
      }
    }
    assert_eq!(h.client.handle_stream_fin(s4), Ok(()));
    assert_eq!(got, b"0123456789");
    assert!(!h.client.is_failed());

    // Refused CONNECT (403 with Content-Length: 6): NOT accepted, so short body fails at FIN!
    let s8 = StreamId::new(8);
    h.client.open_request(s8, conn_req).unwrap();
    let _ = drain_transmits(&mut h.client);
    let mut wire403 = request_headers_frame(&[(":status", "403"), ("content-length", "6")][..]);
    wire403.extend_from_slice(&data_frame_bytes(b"no"));
    {
      let mut f = h.client.handle_stream(s8, &wire403, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
    assert_eq!(
      h.client.handle_stream_fin(s8),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert!(!h.client.is_failed());
    assert_eq!(
      h.client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: s8,
        code: H3Error::MessageError.code(),
      })
    );
  }
}

#[test]
fn drop_path_and_qpack_blocked_stream_enforce_content_length() {
  let mut sc = [0u8; 4096];

  // 1) Undrained `Frames` drop path: catches long DATA header, short trailers, and short FIN.
  for case in ["drop_long", "drop_short_trailers", "drop_short_fin"] {
    let mut h = general_client_after_open(StreamId::new(0));
    let mut wire = request_headers_frame(&[(":status", "200"), ("content-length", "5")][..]);
    match case {
      "drop_long" => wire.extend_from_slice(&data_header_only(6)),
      "drop_short_trailers" => {
        wire.extend_from_slice(&data_frame_bytes(b"abc"));
        wire.extend_from_slice(&request_headers_frame(&[("x-t", "1")][..]));
      }
      "drop_short_fin" => wire.extend_from_slice(&data_frame_bytes(b"abc")),
      _ => unreachable!(),
    }
    {
      let _undrained = h
        .client
        .handle_stream(StreamId::new(0), &wire, &mut sc)
        .unwrap();
    }
    if case == "drop_short_fin" {
      assert_eq!(
        h.client.handle_stream_fin(StreamId::new(0)),
        Err(Error::Protocol(H3Error::MessageError))
      );
    }
    assert!(!h.client.is_failed(), "case={case}");
    assert_eq!(
      h.client.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream {
        id: StreamId::new(0),
        code: H3Error::MessageError.code(),
      }),
      "drop path must reset stream with MessageError ({case})"
    );
  }

  // 2) Stream blocked on dynamic QPACK in between: short FIN (refused `Blocked` first,
  //    then judged after the unblock) & long DATA after unblock.
  for overflow in [false, true] {
    let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
    client.start().unwrap();
    server.start().unwrap();

    let (c_ctrl, c_enc, c_dec) = (StreamId::new(2), StreamId::new(6), StreamId::new(10));
    let (s_ctrl, s_enc, s_dec) = (StreamId::new(3), StreamId::new(7), StreamId::new(11));
    client.provide_stream(StreamRole::ControlOut, c_ctrl);
    client.provide_stream(StreamRole::QpackEncOut, c_enc);
    client.provide_stream(StreamRole::QpackDecOut, c_dec);
    server.provide_stream(StreamRole::ControlOut, s_ctrl);
    server.provide_stream(StreamRole::QpackEncOut, s_enc);
    server.provide_stream(StreamRole::QpackDecOut, s_dec);

    while let Some(tx) = client.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }
    while let Some(tx) = server.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = client.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }

    let sid = StreamId::new(0);
    server.provide_stream(StreamRole::Request, sid);
    let req: &[(&str, &str)] = &[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "qpack-cl.example"),
      (":path", "/blocked"),
      ("x-dyn-key", "dyn-val-1"),
      ("content-length", "5"),
    ];
    client.open_request(sid, req).unwrap();
    let mut held_enc = Vec::new();
    let mut hdr_wire = Vec::new();
    while let Some(tx) = client.poll_transmit() {
      if let StreamKind::Existing(id) = tx.kind() {
        for seg in tx.segments() {
          if id == c_enc {
            held_enc.extend_from_slice(seg);
          } else if id == sid {
            hdr_wire.extend_from_slice(seg);
          }
        }
      }
    }
    assert!(!held_enc.is_empty());

    // Coalesce blocked HEADERS with either short 3-byte DATA (+ FIN) or
    // overflowing 6-byte DATA!
    let mut wire = hdr_wire;
    if overflow {
      wire.extend_from_slice(&data_frame_bytes(b"123456"));
    } else {
      wire.extend_from_slice(&data_frame_bytes(b"123"));
    }
    let taken = {
      let mut f = server.handle_stream(sid, &wire, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
      f.taken()
    };
    if !overflow {
      assert_eq!(server.handle_stream_fin(sid), Err(Error::Blocked));
    }
    assert_eq!(server.qpack_blocked_streams(), 1);

    // Deliver dynamic table insert -> Event::StreamUnblocked(sid).
    {
      let mut f = server.handle_stream(c_enc, &held_enc, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(server.poll_event(), Some(Event::StreamUnblocked(sid)));

    // What was not taken: overflow fails before delivering any of the 6 bytes; short
    // delivers its 3 bytes and is refused at the FIN given after them.
    let mut got_data = Vec::new();
    let mut replay_err = None;
    {
      let mut f = server.handle_stream(sid, &wire[taken..], &mut sc).unwrap();
      loop {
        match f.next() {
          Ok(Some(Frame::Data(d))) => got_data.extend_from_slice(d.payload()),
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(e) => {
            replay_err = Some(e);
            break;
          }
        }
      }
    }
    if overflow {
      assert_eq!(replay_err, Some(H3Error::MessageError));
      assert!(got_data.is_empty());
    } else {
      assert_eq!(replay_err, None);
      assert_eq!(got_data, b"123");
      // The refused end is reported to the caller.
      assert_eq!(
        server.handle_stream_fin(sid),
        Err(Error::Protocol(H3Error::MessageError))
      );
    }
    assert!(!server.is_failed());
    let mut saw_reset = false;
    while let Some(tx) = server.poll_transmit() {
      if tx.kind()
        == (StreamKind::ResetStream {
          id: sid,
          code: H3Error::MessageError.code(),
        })
      {
        saw_reset = true;
      }
    }
    assert!(
      saw_reset,
      "blocked stream must reset with MessageError (overflow={overflow})"
    );
  }
}

#[test]
fn outbound_content_length_refusals_for_requests_responses_and_pushed_responses() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();

  // 1) Outbound request: duplicate/bad CL refused; short trailers/finish & long DATA refused.
  let s0 = StreamId::new(0);
  assert_eq!(
    h.client.open_request(
      s0,
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "api.example"),
        (":path", "/"),
        ("content-length", "5"),
        ("content-length", "5"),
      ][..]
    ),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    h.client.open_request(
      s0,
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "api.example"),
        (":path", "/"),
        ("content-length", "nope"),
      ][..]
    ),
    Err(Error::Protocol(H3Error::MessageError))
  );
  h.client
    .open_request(
      s0,
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "api.example"),
        (":path", "/"),
        ("content-length", "5"),
      ][..],
    )
    .unwrap();
  h.client
    .send_data_on(s0, crate::backend::copy_from_slice(b"abc"))
    .unwrap();
  assert_eq!(
    h.client
      .send_data_on(s0, crate::backend::copy_from_slice(b"def")),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    h.client.send_trailers(s0, &[("x-t", "1")][..]),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    h.client.finish(s0),
    Err(Error::Protocol(H3Error::MessageError))
  );
  // Sending exact remaining 2 bytes succeeds, outbound CL in trailers refused, clean trailers + finish succeed.
  h.client
    .send_data_on(s0, crate::backend::copy_from_slice(b"de"))
    .unwrap();
  assert_eq!(
    h.client.send_trailers(s0, &[("content-length", "5")][..]),
    Err(Error::Protocol(H3Error::MessageError))
  );
  h.client.send_trailers(s0, &[("x-t", "1")][..]).unwrap();
  h.client.finish(s0).unwrap();
  h.pump();

  // 2) Outbound response: 1xx with CL refused; duplicate CL refused; long DATA & short finish refused.
  assert_eq!(
    h.server.send_response(
      s0,
      &[(":status", "103"), ("content-length", "0")][..],
      false
    ),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    h.server.send_response(
      s0,
      &[
        (":status", "200"),
        ("content-length", "4"),
        ("content-length", "4")
      ][..],
      true
    ),
    Err(Error::Protocol(H3Error::MessageError))
  );
  h.server
    .send_response(s0, &[(":status", "200"), ("content-length", "4")][..], true)
    .unwrap();
  assert_eq!(
    h.server.finish(s0),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    h.server
      .send_data_on(s0, crate::backend::copy_from_slice(b"12345")),
    Err(Error::Protocol(H3Error::MessageError))
  );
  h.server
    .send_data_on(s0, crate::backend::copy_from_slice(b"1234"))
    .unwrap();
  h.server.finish(s0).unwrap();
  h.pump();
  assert!(!h.client.is_failed());
  assert!(!h.server.is_failed());

  // 3) Outbound & inbound PUSHED responses (both GET with Content-Length AND HEAD exception).
  h.client.set_max_push_id(3).unwrap();
  let s4 = StreamId::new(4);
  h.client.open_request(s4, &GET_REQUEST[..]).unwrap();
  h.pump();

  // Push 0: promised GET -> Content-Length: 4 enforced on server send AND client recv.
  h.server
    .send_push_promise(
      s4,
      0,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/app.js"),
      ][..],
    )
    .unwrap();
  // Push 1: promised HEAD -> bodiless pushed response exempt from Content-Length: 500!
  h.server
    .send_push_promise(
      s4,
      1,
      &[
        (":method", "HEAD"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/meta"),
      ][..],
    )
    .unwrap();
  h.pump();

  let p0 = StreamId::new(15);
  h.server.open_push_stream(p0, 0).unwrap();
  h.server
    .send_response(p0, &[(":status", "200"), ("content-length", "4")][..], true)
    .unwrap();
  assert_eq!(
    h.server
      .send_data_on(p0, crate::backend::copy_from_slice(b"12345")),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    h.server.finish(p0),
    Err(Error::Protocol(H3Error::MessageError))
  );
  h.server
    .send_data_on(p0, crate::backend::copy_from_slice(b"1234"))
    .unwrap();
  h.server.finish(p0).unwrap();

  let p1 = StreamId::new(19);
  h.server.open_push_stream(p1, 1).unwrap();
  h.server
    .send_response(
      p1,
      &[(":status", "200"), ("content-length", "500")][..],
      true,
    )
    .unwrap();
  assert_eq!(
    h.server
      .send_data_on(p1, crate::backend::copy_from_slice(b"x")),
    Err(Error::Protocol(H3Error::MessageError))
  );
  h.server.finish(p1).unwrap();
  // Deliver the server's push streams directly without Harness::flush calling
  // `provide_stream(Request, push_sid)` on unidirectional server-uni streams.
  let mut sc = [0u8; 2048];
  while let Some(tx) = h.server.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let fin = tx.fin();
      let mut flat = Vec::with_capacity(tx.len());
      for seg in tx.segments() {
        flat.extend_from_slice(seg);
      }
      {
        let mut f = h.client.handle_stream(sid, &flat, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
      if fin {
        let _ = h.client.handle_stream_fin(sid);
      }
    }
  }
  assert!(!h.client.is_failed());
  assert!(!h.server.is_failed());
}

#[test]
fn obs_text_field_values_roundtrip_static_and_dynamic_and_invalid_tokens_rejected() {
  use crate::headers::HeaderField;

  let mut sc = [0u8; 4096];
  let obs_val: &[u8] = &[b'W', b'/', b'"', 0x80, 0x9f, 0xfe, 0xff, b'"'];

  // 1) Static & dynamic round-trip with obs-text field values in both directions.
  for dynamic in [false, true] {
    let (table, blocked) = if dynamic { (4096, 4) } else { (0, 0) };
    let limits = Limits::new().with_qpack(table, blocked, table);
    let mut client = Connection::<Client, General>::new(limits);
    let mut server = Connection::<Server, General>::new(limits);
    client.start().unwrap();
    server.start().unwrap();

    let (c_ctrl, c_enc, c_dec) = (StreamId::new(2), StreamId::new(6), StreamId::new(10));
    let (s_ctrl, s_enc, s_dec) = (StreamId::new(3), StreamId::new(7), StreamId::new(11));
    client.provide_stream(StreamRole::ControlOut, c_ctrl);
    client.provide_stream(StreamRole::QpackEncOut, c_enc);
    client.provide_stream(StreamRole::QpackDecOut, c_dec);
    server.provide_stream(StreamRole::ControlOut, s_ctrl);
    server.provide_stream(StreamRole::QpackEncOut, s_enc);
    server.provide_stream(StreamRole::QpackDecOut, s_dec);

    while let Some(tx) = client.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }
    while let Some(tx) = server.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = client.handle_stream(sid, &b, &mut sc).unwrap();
        while f.next().unwrap().is_some() {}
      }
    }

    let sid = StreamId::new(0);
    server.provide_stream(StreamRole::Request, sid);
    let req = [
      HeaderField::new(":method", b"GET"),
      HeaderField::new(":scheme", b"https"),
      HeaderField::new(":authority", b"obs.example"),
      HeaderField::new(":path", b"/item"),
      HeaderField::new("if-none-match", obs_val),
    ];
    client.open_request(sid, &req[..]).unwrap();

    let mut got_req_obs = Vec::new();
    while let Some(tx) = client.poll_transmit() {
      if let StreamKind::Existing(id) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = server.handle_stream(id, &b, &mut sc).unwrap();
        while let Some(frame) = f.next().unwrap() {
          if let Frame::Request(mut hs) = frame {
            while let Some(p) = hs.next().unwrap() {
              if p.name() == "if-none-match" {
                got_req_obs = p.value().to_vec();
              }
            }
          }
        }
      }
    }
    assert_eq!(got_req_obs, obs_val, "dynamic={dynamic}");

    let resp: [(&str, &[u8]); 2] = [(":status", b"200"), ("etag", obs_val)];
    server.send_response(sid, &resp[..], true).unwrap();
    let mut got_resp_obs = Vec::new();
    while let Some(tx) = server.poll_transmit() {
      if let StreamKind::Existing(id) = tx.kind() {
        let b = tx.bytes().to_vec();
        let mut f = client.handle_stream(id, &b, &mut sc).unwrap();
        while let Some(frame) = f.next().unwrap() {
          if let Frame::Response {
            interim: false,
            mut headers,
          } = frame
          {
            while let Some(p) = headers.next().unwrap() {
              if p.name() == "etag" {
                got_resp_obs = p.value().to_vec();
              }
            }
          }
        }
      }
    }
    assert_eq!(got_resp_obs, obs_val, "dynamic={dynamic}");
    assert!(!client.is_failed());
    assert!(!server.is_failed());
  }

  // 2) Invalid field names (non-token, empty) and invalid field values (CTL, leading/trailing OWS) rejected.
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  for bad in [
    ("", b"ok".as_slice()),
    ("bad name", b"ok".as_slice()),
    ("x-ctl", b"a\r\nb".as_slice()),
    ("x-nul", b"a\0b".as_slice()),
    ("x-lead", b" ok".as_slice()),
    ("x-trail", b"ok\t".as_slice()),
  ] {
    let req: [(&str, &[u8]); 4] = [
      (":method", b"GET"),
      (":scheme", b"https"),
      (":path", b"/"),
      bad,
    ];
    assert_eq!(
      h.client.open_request(StreamId::new(0), &req[..]),
      Err(Error::Protocol(H3Error::MessageError)),
      "bad header {bad:?} must be refused"
    );
  }
}

mod qpack_loop_properties {
  use super::*;
  use crate::headers::HeaderField;
  use proptest::prelude::*;
  use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    string::String,
    vec::Vec,
  };

  type ExpectedFields = Vec<(String, Vec<u8>, bool)>;

  fn build_request_headers(seed_a: u8, seed_b: u8) -> ExpectedFields {
    let methods: [&str; 2] = ["GET", "POST"];
    let authorities: [&str; 2] = ["a.example", "b.example"];
    let paths: [&str; 4] = ["/", "/items", "/search?q=1", "/assets/app.js"];
    let dyn_names: [&str; 4] = ["x-dyn-a", "x-dyn-b", "x-dyn-c", "x-dyn-d"];
    let long_val: Vec<u8> = std::vec![b'v'; 64];
    let obs_val: Vec<u8> = std::vec![b'o', b'b', b's', 0x80, 0xfe, 0xff];

    let mut out: ExpectedFields = Vec::with_capacity(8);
    out.push((
      String::from(":method"),
      methods[usize::from(seed_a & 1)].as_bytes().to_vec(),
      false,
    ));
    out.push((String::from(":scheme"), b"https".to_vec(), false));
    out.push((
      String::from(":authority"),
      authorities[usize::from((seed_a >> 1) & 1)]
        .as_bytes()
        .to_vec(),
      false,
    ));
    out.push((
      String::from(":path"),
      paths[usize::from((seed_a >> 2) & 3)].as_bytes().to_vec(),
      false,
    ));

    let extra_count = usize::from(seed_b & 3) + 1;
    for i in 0..extra_count {
      let tag = seed_a.wrapping_add(seed_b.wrapping_mul(u8::try_from(i + 1).unwrap_or(1)));
      match tag % 7 {
        0 | 1 => {
          let name = dyn_names[usize::from(tag >> 3) & 3];
          let val = std::format!("val-{}", tag & 7).into_bytes();
          out.push((String::from(name), val, false));
        }
        2 => {
          let name = dyn_names[usize::from(tag >> 2) & 3];
          out.push((String::from(name), long_val.clone(), false));
        }
        3 => {
          out.push((
            String::from("accept"),
            b"application/octet-stream".to_vec(),
            false,
          ));
        }
        4 => {
          out.push((
            String::from("x-secret"),
            std::format!("tok-{}", tag & 15).into_bytes(),
            true,
          ));
        }
        5 => {
          let (name, val): (&str, &[u8]) = if (tag & 1) == 0 {
            ("authorization", b"Bearer secret-token")
          } else {
            ("cookie", b"sid=42")
          };
          out.push((String::from(name), val.to_vec(), false));
        }
        _ => {
          out.push((String::from("x-obs"), obs_val.clone(), false));
        }
      }
    }
    out
  }

  fn build_trailer_headers(seed: u8) -> ExpectedFields {
    let mut out = Vec::with_capacity(2);
    out.push((
      String::from("x-trl"),
      std::format!("t-{}", seed & 7).into_bytes(),
      false,
    ));
    if (seed & 8) != 0 {
      out.push((
        String::from("x-secret"),
        std::format!("sig-{}", seed & 3).into_bytes(),
        true,
      ));
    } else if (seed & 16) != 0 {
      out.push((String::from("x-obs"), std::vec![b'z', 0x81, 0xff], false));
    }
    out
  }

  fn expected_never_index(name: &str, explicit_ni: bool) -> bool {
    explicit_ni
      || matches!(
        name,
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
      )
  }

  fn as_header_fields(fields: &ExpectedFields) -> Vec<HeaderField<'_>> {
    fields
      .iter()
      .map(|(n, v, ni)| HeaderField::with_never_index(n.as_str(), v.as_slice(), *ni))
      .collect()
  }

  struct LoopHarness {
    client: Connection<Client, General>,
    server: Connection<Server, General>,
    c_ctrl: StreamId,
    c_enc: StreamId,
    c_dec: StreamId,
    s_dec: StreamId,
    net_c_enc: VecDeque<u8>,
    net_s_dec: VecDeque<u8>,
    net_c_req: BTreeMap<u64, VecDeque<u8>>,
    net_c_fin: BTreeSet<u64>,
    client_open_send: BTreeSet<u64>,
    server_live: BTreeSet<u64>,
    server_blocked: BTreeSet<u64>,
    unblocked_queue: VecDeque<u64>,
    dead: BTreeSet<u64>,
    sent_req: BTreeMap<u64, ExpectedFields>,
    sent_trl: BTreeMap<u64, ExpectedFields>,
    decoded_req: BTreeMap<u64, ExpectedFields>,
    decoded_trl: BTreeMap<u64, ExpectedFields>,
    next_sid: u64,
    client_unpolled_resets: usize,
    server_unpolled_resets: usize,
    sc: [u8; 4096],
  }

  impl LoopHarness {
    fn new(table_cap: usize, max_blocked: u64, enc_cap: usize) -> Self {
      let mut sc = [0u8; 4096];
      let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(
        table_cap,
        max_blocked,
        enc_cap,
      ));
      let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(
        table_cap,
        max_blocked,
        enc_cap,
      ));
      client.start().expect("client start");
      server.start().expect("server start");

      let (c_ctrl, c_enc, c_dec) = (StreamId::new(2), StreamId::new(6), StreamId::new(10));
      let (s_ctrl, s_enc, s_dec) = (StreamId::new(3), StreamId::new(7), StreamId::new(11));
      client.provide_stream(StreamRole::ControlOut, c_ctrl);
      client.provide_stream(StreamRole::QpackEncOut, c_enc);
      client.provide_stream(StreamRole::QpackDecOut, c_dec);
      server.provide_stream(StreamRole::ControlOut, s_ctrl);
      server.provide_stream(StreamRole::QpackEncOut, s_enc);
      server.provide_stream(StreamRole::QpackDecOut, s_dec);

      while let Some(tx) = client.poll_transmit() {
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut flat = Vec::with_capacity(tx.len());
          for seg in tx.segments() {
            flat.extend_from_slice(seg);
          }
          let mut f = server
            .handle_stream(sid, &flat, &mut sc)
            .expect("client setup stream");
          while f.next().expect("client setup frame").is_some() {}
        }
      }
      while let Some(tx) = server.poll_transmit() {
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut flat = Vec::with_capacity(tx.len());
          for seg in tx.segments() {
            flat.extend_from_slice(seg);
          }
          let mut f = client
            .handle_stream(sid, &flat, &mut sc)
            .expect("server setup stream");
          while f.next().expect("server setup frame").is_some() {}
        }
      }
      assert!(!client.is_failed() && !server.is_failed());

      Self {
        client,
        server,
        c_ctrl,
        c_enc,
        c_dec,
        s_dec,
        net_c_enc: VecDeque::new(),
        net_s_dec: VecDeque::new(),
        net_c_req: BTreeMap::new(),
        net_c_fin: BTreeSet::new(),
        client_open_send: BTreeSet::new(),
        server_live: BTreeSet::new(),
        server_blocked: BTreeSet::new(),
        unblocked_queue: VecDeque::new(),
        dead: BTreeSet::new(),
        sent_req: BTreeMap::new(),
        sent_trl: BTreeMap::new(),
        decoded_req: BTreeMap::new(),
        decoded_trl: BTreeMap::new(),
        next_sid: 0,
        client_unpolled_resets: 0,
        server_unpolled_resets: 0,
        sc,
      }
    }

    fn drain_server_events(&mut self) {
      while let Some(ev) = self.server.poll_event() {
        match ev {
          Event::ConnError(e) => panic!("unexpected server ConnError: {e:?}"),
          Event::StreamUnblocked(sid) => {
            let id = sid.get();
            self.server_blocked.remove(&id);
            if !self.dead.contains(&id) {
              self.unblocked_queue.push_back(id);
            }
          }
          _ => {}
        }
      }
    }

    fn drain_client_events(&mut self) {
      while let Some(ev) = self.client.poll_event() {
        if let Event::ConnError(e) = ev {
          panic!("unexpected client ConnError: {e:?}");
        }
      }
    }

    fn feed_server_request(&mut self, sid_u64: u64, chunk: &[u8]) -> usize {
      let sid = StreamId::new(sid_u64);
      let taken = match self.server.handle_stream(sid, chunk, &mut self.sc) {
        Ok(mut frames) => {
          while let Some(frame) = frames.next().expect("server request frame must decode") {
            match frame {
              Frame::Request(mut hs) => {
                let mut got = Vec::new();
                while let Some(p) = hs.next().expect("request header pair") {
                  got.push((String::from(p.name()), p.value().to_vec(), p.never_index()));
                }
                self.decoded_req.insert(sid_u64, got);
              }
              Frame::Trailers(mut hs) => {
                let mut got = Vec::new();
                while let Some(p) = hs.next().expect("trailer header pair") {
                  got.push((String::from(p.name()), p.value().to_vec(), p.never_index()));
                }
                self.decoded_trl.insert(sid_u64, got);
              }
              Frame::Data(_) => {}
              _ => panic!("unexpected frame variant on server request stream"),
            }
          }
          frames.taken()
        }
        Err(Error::Blocked) => {
          self.server_blocked.insert(sid_u64);
          0
        }
        Err(e) => panic!("unexpected server handle_stream error on stream {sid_u64}: {e:?}"),
      };
      if self.server.is_stream_blocked(sid) {
        self.server_blocked.insert(sid_u64);
      }
      self.drain_server_events();
      taken
    }

    fn poll_client(&mut self, partial: Option<u8>) -> bool {
      let Some(tx) = self.client.poll_transmit() else {
        return false;
      };
      let kind = tx.kind();
      let fin = tx.fin();
      let mut flat = Vec::with_capacity(tx.len());
      for seg in tx.segments() {
        flat.extend_from_slice(seg);
      }
      match kind {
        StreamKind::Existing(sid) => {
          let (take, explicit_consume) = match partial {
            Some(sel) if !flat.is_empty() => {
              let mode = usize::from(sel) % (flat.len() + 2);
              if mode == flat.len() + 1 {
                (flat.len(), false)
              } else {
                (mode, true)
              }
            }
            _ => (flat.len(), !flat.is_empty()),
          };
          if sid == self.c_enc {
            self.net_c_enc.extend(&flat[..take]);
          } else if sid != self.c_ctrl && sid != self.c_dec && !self.dead.contains(&sid.get()) {
            self
              .net_c_req
              .entry(sid.get())
              .or_default()
              .extend(&flat[..take]);
            if take == flat.len() && fin {
              self.net_c_fin.insert(sid.get());
            }
          }
          if explicit_consume {
            self.client.consume_transmit(take);
          }
        }
        StreamKind::ResetStream { id, code } => {
          self.client_unpolled_resets = self.client_unpolled_resets.saturating_sub(1);
          let id_u64 = id.get();
          self.dead.insert(id_u64);
          self.net_c_req.remove(&id_u64);
          self.net_c_fin.remove(&id_u64);
          self.server_blocked.remove(&id_u64);
          if self.server_live.remove(&id_u64) {
            self.server.handle_stream_reset(id, code);
            self.drain_server_events();
          }
        }
        StreamKind::StopSending { .. } => {}
        other => panic!("unexpected client transmit kind: {other:?}"),
      }
      self.drain_client_events();
      true
    }

    fn poll_server(&mut self, partial: Option<u8>) -> bool {
      let Some(tx) = self.server.poll_transmit() else {
        return false;
      };
      let kind = tx.kind();
      let mut flat = Vec::with_capacity(tx.len());
      for seg in tx.segments() {
        flat.extend_from_slice(seg);
      }
      match kind {
        StreamKind::Existing(sid) => {
          let (take, explicit_consume) = match partial {
            Some(sel) if !flat.is_empty() => {
              let mode = usize::from(sel) % (flat.len() + 2);
              if mode == flat.len() + 1 {
                (flat.len(), false)
              } else {
                (mode, true)
              }
            }
            _ => (flat.len(), !flat.is_empty()),
          };
          if sid == self.s_dec {
            self.net_s_dec.extend(&flat[..take]);
          }
          if explicit_consume {
            self.server.consume_transmit(take);
          }
        }
        StreamKind::ResetStream { id, code } => {
          self.server_unpolled_resets = self.server_unpolled_resets.saturating_sub(1);
          self.dead.insert(id.get());
          self.client_open_send.remove(&id.get());
          self.client.handle_stream_reset(id, code);
          self.drain_client_events();
        }
        StreamKind::StopSending { .. } => {}
        other => panic!("unexpected server transmit kind: {other:?}"),
      }
      true
    }

    fn step(&mut self, op: u8, a: u8, b: u8) {
      match op % 10 {
        0..=2 => {
          if self.sent_req.len() < 16 {
            let sid_u64 = self.next_sid;
            let sid = StreamId::new(sid_u64);
            let fields = build_request_headers(a, b);
            let hf = as_header_fields(&fields);
            match self.client.open_request(sid, &hf[..]) {
              Ok(()) => {
                self.next_sid += 4;
                self.server.provide_stream(StreamRole::Request, sid);
                self.sent_req.insert(sid_u64, fields);
                self.client_open_send.insert(sid_u64);
                self.server_live.insert(sid_u64);
              }
              Err(Error::WouldBlock) => {}
              Err(e) => panic!("unexpected open_request error: {e:?}"),
            }
          }
        }
        3 => {
          if !self.client_open_send.is_empty() {
            let idx = usize::from(a) % self.client_open_send.len();
            let sid_u64 = *self.client_open_send.iter().nth(idx).unwrap();
            let sid = StreamId::new(sid_u64);
            if (b & 1) == 0 {
              let _ = self
                .client
                .send_data_on(sid, crate::backend::copy_from_slice(b"body"));
            } else {
              let trl = build_trailer_headers(b);
              let hf = as_header_fields(&trl);
              match self.client.send_trailers(sid, &hf[..]) {
                Ok(()) => {
                  self.sent_trl.insert(sid_u64, trl);
                  self.client_open_send.remove(&sid_u64);
                  let _ = self.client.finish(sid);
                }
                Err(Error::WouldBlock) => {}
                Err(e) => panic!("unexpected send_trailers error: {e:?}"),
              }
            }
          }
        }
        4 | 5 => {
          let _ = self.poll_client(Some(a));
        }
        6 => {
          if !self.net_c_enc.is_empty() {
            let k = (usize::from(a) % self.net_c_enc.len()) + 1;
            let chunk: Vec<u8> = self.net_c_enc.drain(..k).collect();
            {
              let mut f = self
                .server
                .handle_stream(self.c_enc, &chunk, &mut self.sc)
                .expect("server QpackEncIn must succeed");
              while f.next().expect("server QpackEncIn frame").is_some() {}
            }
            self.drain_server_events();
          }
        }
        7 => {
          if let Some(sid_u64) = self.unblocked_queue.pop_front() {
            if !self.dead.contains(&sid_u64) && self.server_live.contains(&sid_u64) {
              let _ = self.feed_server_request(sid_u64, &[]);
            }
          } else {
            let ready: Vec<u64> = self
              .net_c_req
              .iter()
              .filter(|(id, buf)| {
                !buf.is_empty() && !self.dead.contains(*id) && !self.server_blocked.contains(*id)
              })
              .map(|(&id, _)| id)
              .collect();
            if !ready.is_empty() {
              let sid_u64 = ready[usize::from(a) % ready.len()];
              let len = self.net_c_req.get(&sid_u64).map_or(0, VecDeque::len);
              let k = (usize::from(b) % len) + 1;
              let chunk: Vec<u8> = self
                .net_c_req
                .get(&sid_u64)
                .unwrap()
                .iter()
                .take(k)
                .copied()
                .collect();
              let taken = self.feed_server_request(sid_u64, &chunk);
              if taken > 0
                && let Some(q) = self.net_c_req.get_mut(&sid_u64)
              {
                q.drain(..taken);
              }
            } else if let Some(&sid_u64) = self.net_c_fin.iter().find(|&&id| {
              !self.dead.contains(&id)
                && self.server_live.contains(&id)
                && self.net_c_req.get(&id).is_none_or(VecDeque::is_empty)
            }) {
              // A FIN behind a blocked head is not taken: keep it for after the unblock.
              if self.server.handle_stream_fin(StreamId::new(sid_u64)) != Err(Error::Blocked) {
                self.net_c_fin.remove(&sid_u64);
              }
              self.drain_server_events();
            }
          }
        }
        8 => {
          let _ = self.poll_server(Some(a));
          if !self.net_s_dec.is_empty() {
            let k = (usize::from(b) % self.net_s_dec.len()) + 1;
            let chunk: Vec<u8> = self.net_s_dec.drain(..k).collect();
            {
              let mut f = self
                .client
                .handle_stream(self.s_dec, &chunk, &mut self.sc)
                .expect("client QpackDecIn must succeed");
              while f.next().expect("client QpackDecIn frame").is_some() {}
            }
            self.drain_client_events();
          }
        }
        _ => {
          if self.client_unpolled_resets + self.server_unpolled_resets < 2 {
            if (b & 1) == 0 && !self.client_open_send.is_empty() {
              let idx = usize::from(a) % self.client_open_send.len();
              let sid_u64 = *self.client_open_send.iter().nth(idx).unwrap();
              self.client_open_send.remove(&sid_u64);
              self.dead.insert(sid_u64);
              self
                .client
                .reset_stream(StreamId::new(sid_u64), H3Error::RequestCancelled.code());
              self.client_unpolled_resets += 1;
              self.drain_client_events();
            } else if !self.server_live.is_empty() {
              let idx = usize::from(a) % self.server_live.len();
              let sid_u64 = *self.server_live.iter().nth(idx).unwrap();
              self.server_live.remove(&sid_u64);
              self.server_blocked.remove(&sid_u64);
              self.client_open_send.remove(&sid_u64);
              self.net_c_req.remove(&sid_u64);
              self.net_c_fin.remove(&sid_u64);
              self.dead.insert(sid_u64);
              self
                .server
                .reset_stream(StreamId::new(sid_u64), H3Error::RequestCancelled.code());
              self.server_unpolled_resets += 1;
              self.drain_server_events();
            }
          }
        }
      }
      assert!(!self.client.is_failed(), "client failed during loop");
      assert!(!self.server.is_failed(), "server failed during loop");
    }

    fn quiesce_and_verify(&mut self) {
      for _ in 0..4000 {
        let mut progress = false;
        while self.poll_client(None) {
          progress = true;
        }
        while self.poll_server(None) {
          progress = true;
        }
        if !self.net_c_enc.is_empty() {
          let chunk: Vec<u8> = self.net_c_enc.drain(..).collect();
          {
            let mut f = self
              .server
              .handle_stream(self.c_enc, &chunk, &mut self.sc)
              .expect("quiesce QpackEncIn");
            while f.next().expect("quiesce QpackEncIn frame").is_some() {}
          }
          self.drain_server_events();
          progress = true;
        }
        while let Some(sid_u64) = self.unblocked_queue.pop_front() {
          if !self.dead.contains(&sid_u64) && self.server_live.contains(&sid_u64) {
            let _ = self.feed_server_request(sid_u64, &[]);
            progress = true;
          }
        }
        let sids: Vec<u64> = self.net_c_req.keys().copied().collect();
        for sid_u64 in sids {
          if self.dead.contains(&sid_u64) || self.server_blocked.contains(&sid_u64) {
            continue;
          }
          let chunk: Vec<u8> = self
            .net_c_req
            .get(&sid_u64)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default();
          if chunk.is_empty() {
            continue;
          }
          let taken = self.feed_server_request(sid_u64, &chunk);
          if taken > 0 {
            if let Some(q) = self.net_c_req.get_mut(&sid_u64) {
              q.drain(..taken);
            }
            progress = true;
          }
        }
        let fins: Vec<u64> = self.net_c_fin.iter().copied().collect();
        for sid_u64 in fins {
          if !self.dead.contains(&sid_u64)
            && self.server_live.contains(&sid_u64)
            && self.net_c_req.get(&sid_u64).is_none_or(VecDeque::is_empty)
            && self.server.handle_stream_fin(StreamId::new(sid_u64)) != Err(Error::Blocked)
          {
            self.net_c_fin.remove(&sid_u64);
            self.drain_server_events();
            progress = true;
          }
        }
        if !self.net_s_dec.is_empty() {
          let chunk: Vec<u8> = self.net_s_dec.drain(..).collect();
          {
            let mut f = self
              .client
              .handle_stream(self.s_dec, &chunk, &mut self.sc)
              .expect("quiesce QpackDecIn");
            while f.next().expect("quiesce QpackDecIn frame").is_some() {}
          }
          self.drain_client_events();
          progress = true;
        }
        if !progress {
          break;
        }
      }

      assert!(!self.client.is_failed(), "client failed after quiescence");
      assert!(!self.server.is_failed(), "server failed after quiescence");
      assert_eq!(
        self.server.qpack_blocked_streams(),
        0,
        "no blocked streams may remain after quiescence"
      );

      for (sid, expected) in &self.sent_req {
        if self.dead.contains(sid) {
          continue;
        }
        let got = self
          .decoded_req
          .get(sid)
          .unwrap_or_else(|| panic!("non-reset request {sid} was never decoded"));
        assert_eq!(got.len(), expected.len(), "request {sid} field count");
        for ((gn, gv, gni), (en, ev, eni)) in got.iter().zip(expected.iter()) {
          assert_eq!(gn, en, "request {sid} field name");
          assert_eq!(gv, ev, "request {sid} field value");
          if expected_never_index(en, *eni) {
            assert!(
              *gni,
              "request {sid} sensitive/never-indexed field {en} lost N=1"
            );
          }
        }
      }
      for (sid, expected) in &self.sent_trl {
        if self.dead.contains(sid) {
          continue;
        }
        let got = self
          .decoded_trl
          .get(sid)
          .unwrap_or_else(|| panic!("non-reset trailers on {sid} were never decoded"));
        assert_eq!(got.len(), expected.len(), "trailers {sid} field count");
        for ((gn, gv, gni), (en, ev, eni)) in got.iter().zip(expected.iter()) {
          assert_eq!(gn, en, "trailers {sid} field name");
          assert_eq!(gv, ev, "trailers {sid} field value");
          if expected_never_index(en, *eni) {
            assert!(
              *gni,
              "trailers {sid} sensitive/never-indexed field {en} lost N=1"
            );
          }
        }
      }

      let enc = self
        .client
        .qpack_encoder_table()
        .expect("client dynamic encoder table");
      let dec = self
        .server
        .qpack_decoder_table()
        .expect("server dynamic decoder table");
      assert_eq!(
        enc.total_refs(),
        0,
        "leaked encoder dynamic-table references after quiescence"
      );
      assert_eq!(
        enc.insert_count(),
        dec.insert_count(),
        "encoder and decoder insert counts diverged"
      );
      assert_eq!(
        enc.known_received_count(),
        enc.insert_count(),
        "known_received_count did not catch up to insert_count"
      );
      let enc_snap = enc.entries_snapshot();
      let dec_snap = dec.entries_snapshot();
      assert_eq!(
        enc_snap, dec_snap,
        "encoder and decoder live tables diverged"
      );
      for (name, _) in &enc_snap {
        assert!(
          name != b"authorization" && name != b"cookie" && name != b"x-secret",
          "sensitive or never-indexed header entered dynamic table: {:?}",
          core::str::from_utf8(name)
        );
      }
    }
  }

  fn run_qpack_loop_schedule(
    table_cap: usize,
    max_blocked: u64,
    enc_cap: usize,
    steps: &[(u8, u8, u8)],
  ) {
    let mut h = LoopHarness::new(table_cap, max_blocked, enc_cap);
    for &(op, a, b) in steps {
      h.step(op, a, b);
    }
    h.quiesce_and_verify();
  }

  #[test]
  fn deterministic_qpack_loop_stress() {
    let seed_count: u64 = if cfg!(miri) { 2 } else { 48 };
    let step_count: usize = if cfg!(miri) { 12 } else { 48 };
    for seed in 0..seed_count {
      let mut state = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
      let mut next_u8 = || -> u8 {
        state = state
          .wrapping_mul(6_364_136_223_846_793_005)
          .wrapping_add(1_442_695_040_888_963_407);
        u8::try_from((state >> 33) & 0xff).unwrap_or(0)
      };
      let table_cap = 128 + usize::from(next_u8() & 0x7f) * 3;
      let max_blocked = u64::from(next_u8() % 6);
      let enc_cap = match next_u8() % 3 {
        0 => 0,
        1 => table_cap / 2,
        _ => table_cap,
      };
      let mut steps = Vec::with_capacity(step_count);
      for _ in 0..step_count {
        steps.push((next_u8(), next_u8(), next_u8()));
      }
      run_qpack_loop_schedule(table_cap, max_blocked, enc_cap, &steps);
    }
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 2 } else { 256 }))]

    #[test]
    fn qpack_encoder_decoder_connection_loop(
      table_cap in 128usize..=512usize,
      max_blocked in 0u64..=6u64,
      enc_mode in 0u8..=2u8,
      steps in proptest::collection::vec((any::<u8>(), any::<u8>(), any::<u8>()), 1..=(if cfg!(miri) { 12 } else { 40 })),
    ) {
      let enc_cap = match enc_mode {
        0 => 0,
        1 => table_cap / 2,
        _ => table_cap,
      };
      run_qpack_loop_schedule(table_cap, max_blocked, enc_cap, &steps);
    }
  }
}

// A refused end of stream is visible: `handle_stream_fin` answers whether the message
// was whole, takes nothing while QPACK blocks the stream, and still records the
// connection error of a FIN that cuts a frame.

/// A client with dynamic QPACK and push enabled up to 8 that has read the server's
/// control SETTINGS (stream 3) and encoder stream preamble (stream 7).
fn fin_verdict_dynamic_client() -> Connection<Client, General> {
  let mut c = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  c.start().unwrap();
  c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
  c.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
  c.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
  drain_transmits(&mut c);
  c.set_max_push_id(8).unwrap();
  drain_transmits(&mut c);
  let mut sc = [0u8; 256];
  let _ = c
    .handle_stream(StreamId::new(3), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let _ = c.handle_stream(StreamId::new(7), &[0x02], &mut sc).unwrap();
  c
}

/// A server with dynamic QPACK that has read the client's control SETTINGS (stream
/// 2) and encoder stream preamble (stream 6), with request stream 0 registered.
fn fin_verdict_dynamic_server() -> Connection<Server, General> {
  let mut s = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 4, 4096));
  s.start().unwrap();
  s.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  s.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
  s.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
  drain_transmits(&mut s);
  let mut sc = [0u8; 256];
  let _ = s
    .handle_stream(StreamId::new(2), &[0x00, 0x04, 0x00], &mut sc)
    .unwrap();
  let _ = s.handle_stream(StreamId::new(6), &[0x02], &mut sc).unwrap();
  s.provide_stream(StreamRole::Request, StreamId::new(0));
  s
}

/// The encoder-stream bytes that insert `content-length: 5` as dynamic entry 0.
fn fin_verdict_insert_content_length() -> Vec<u8> {
  let mut enc = Vec::new();
  qpack::push_set_capacity(&mut enc, 4096).unwrap();
  qpack::push_insert_literal(&mut enc, b"content-length", b"5").unwrap();
  enc
}

/// Polls events until `Event::StreamUnblocked(id)`.
fn fin_verdict_await_unblocked<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId) {
  for _ in 0..64 {
    match c.poll_event() {
      Some(Event::StreamUnblocked(sid)) if sid == id => return,
      Some(_) => {}
      None => break,
    }
  }
  panic!("no StreamUnblocked({id:?})");
}

/// Feeds `wire` (a final head referencing the not-yet-inserted dynamic entry
/// `content-length: 5`, then `body`) on client stream `id`, gives the FIN while the head
/// is blocked, unblocks it, gives what was not taken, and returns the verdict of the FIN
/// given again.
fn fin_verdict_blocked_client_end(push: bool, body: &[u8]) -> Result<(), Error> {
  let mut c = fin_verdict_dynamic_client();
  let mut sc = [0u8; 512];
  // RIC 1, Base 1, `:status: 200` (static 25), dynamic relative index 0.
  let head = headers_frame_from_qpack(&[0x02, 0x00, 0xd9, 0x80]);
  let (id, mut wire) = if push {
    (StreamId::new(15), std::vec![0x01u8, 0x00])
  } else {
    let s0 = StreamId::new(0);
    c.open_request(s0, &GET_REQUEST[..]).unwrap();
    drain_transmits(&mut c);
    (s0, Vec::new())
  };
  wire.extend_from_slice(&head);
  wire.extend_from_slice(&data_frame_bytes(body));
  let taken = {
    let mut f = c.handle_stream(id, &wire, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
    f.taken()
  };
  // Blocked: the FIN is not taken, and asking again changes nothing.
  assert_eq!(c.handle_stream_fin(id), Err(Error::Blocked));
  assert_eq!(c.handle_stream_fin(id), Err(Error::Blocked));
  assert_eq!(c.qpack_blocked_streams(), 1);
  let enc = fin_verdict_insert_content_length();
  let _ = c.handle_stream(StreamId::new(7), &enc, &mut sc).unwrap();
  fin_verdict_await_unblocked(&mut c, id);
  let mut got = Vec::new();
  {
    let mut f = c.handle_stream(id, &wire[taken..], &mut sc).unwrap();
    assert!(matches!(
      f.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
    while let Some(frame) = f.next().unwrap() {
      if let Frame::Data(d) = frame {
        got.extend_from_slice(d.payload());
      }
    }
  }
  assert_eq!(got, body);
  let verdict = c.handle_stream_fin(id);
  assert!(!c.is_failed());
  verdict
}

/// The server twin of [`fin_verdict_blocked_client_end`] on request stream 0.
fn fin_verdict_blocked_server_end(body: &[u8]) -> Result<(), Error> {
  let mut s = fin_verdict_dynamic_server();
  let mut sc = [0u8; 512];
  let s0 = StreamId::new(0);
  // RIC 1, Base 1: `:method: POST`, `:scheme: https`, `:path: /`, `:authority: a`,
  // then dynamic relative index 0.
  let mut wire = headers_frame_from_qpack(&[0x02, 0x00, 0xd4, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80]);
  wire.extend_from_slice(&data_frame_bytes(body));
  let taken = {
    let mut f = s.handle_stream(s0, &wire, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
    f.taken()
  };
  assert_eq!(s.handle_stream_fin(s0), Err(Error::Blocked));
  assert_eq!(s.qpack_blocked_streams(), 1);
  let enc = fin_verdict_insert_content_length();
  let _ = s.handle_stream(StreamId::new(6), &enc, &mut sc).unwrap();
  fin_verdict_await_unblocked(&mut s, s0);
  let mut got = Vec::new();
  {
    let mut f = s.handle_stream(s0, &wire[taken..], &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    while let Some(frame) = f.next().unwrap() {
      if let Frame::Data(d) = frame {
        got.extend_from_slice(d.payload());
      }
    }
  }
  assert_eq!(got, body);
  let verdict = s.handle_stream_fin(s0);
  assert!(!s.is_failed());
  verdict
}

#[test]
fn fin_verdict_behind_a_blocked_head_is_blocked_then_judged_on_both_roles() {
  let short = Err(Error::Protocol(H3Error::MessageError));
  // Client request stream and client push stream: 3 of 5 body bytes, then all 5.
  assert_eq!(fin_verdict_blocked_client_end(false, b"abc"), short);
  assert_eq!(fin_verdict_blocked_client_end(false, b"abcde"), Ok(()));
  assert_eq!(fin_verdict_blocked_client_end(true, b"abc"), short);
  assert_eq!(fin_verdict_blocked_client_end(true, b"abcde"), Ok(()));
  // Server request stream.
  assert_eq!(fin_verdict_blocked_server_end(b"abc"), short);
  assert_eq!(fin_verdict_blocked_server_end(b"abcde"), Ok(()));
}

/// A client with push enabled up to 8 and request stream 0 open.
fn fin_verdict_push_client() -> Connection<Client, General> {
  let (mut c, _s) = setup_general_pair_for_push();
  c.set_max_push_id(8).unwrap();
  drain_transmits(&mut c);
  c.open_request(StreamId::new(0), &GET_REQUEST[..]).unwrap();
  drain_transmits(&mut c);
  c
}

/// Feeds `wire` on client stream `id` (a request stream, or a push stream whose
/// stream header `wire` carries), drains every frame, and returns the FIN verdict.
fn fin_verdict_after<Ro: Role>(
  c: &mut Connection<Ro, General>,
  id: StreamId,
  wire: &[u8],
) -> Result<(), Error> {
  let mut sc = [0u8; 512];
  {
    let mut f = c.handle_stream(id, wire, &mut sc).unwrap();
    while f.next().unwrap().is_some() {}
  }
  c.handle_stream_fin(id)
}

#[test]
fn fin_verdict_on_client_request_and_push_streams() {
  let s0 = StreamId::new(0);
  let short = Err(Error::Protocol(H3Error::MessageError));
  let mut head_cl5 = request_headers_frame(&[(":status", "200"), ("content-length", "5")][..]);
  let mut short_body = head_cl5.clone();
  short_body.extend_from_slice(&data_frame_bytes(b"abc"));
  head_cl5.extend_from_slice(&data_frame_bytes(b"abcde"));
  let interim_only = request_headers_frame(&[(":status", "100")][..]);

  // Request stream: a short body and a 1xx-only end are refused (and the stream is
  // reset with H3_MESSAGE_ERROR); a whole message is `Ok(())`.
  let mut h = general_client_after_open(s0);
  assert_eq!(fin_verdict_after(&mut h.client, s0, &short_body), short);
  assert_eq!(
    h.client.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: s0,
      code: H3Error::MessageError.code(),
    })
  );
  // A FIN given again on the reset stream: its message can no longer be vouched for.
  assert_eq!(h.client.handle_stream_fin(s0), Err(Error::Closed));
  let mut h = general_client_after_open(s0);
  assert_eq!(fin_verdict_after(&mut h.client, s0, &interim_only), short);
  let mut h = general_client_after_open(s0);
  assert_eq!(fin_verdict_after(&mut h.client, s0, &head_cl5), Ok(()));
  assert!(!h.client.is_failed());
  // A second FIN after an accepted one keeps the verdict or names the spent stream.
  assert!(matches!(
    h.client.handle_stream_fin(s0),
    Ok(()) | Err(Error::Closed)
  ));

  // Client push stream (push ID 0, promise not here yet): the same verdicts, and a
  // refused end sends no STOP_SENDING (the server already ended the stream).
  let push = |n: u8, body: &[u8]| {
    let mut wire = std::vec![0x01u8, n];
    wire.extend_from_slice(body);
    wire
  };
  let ps = StreamId::new(15);
  let mut c = fin_verdict_push_client();
  assert_eq!(fin_verdict_after(&mut c, ps, &push(0, &short_body)), short);
  while let Some(tx) = c.poll_transmit() {
    assert!(!matches!(tx.kind(), StreamKind::StopSending { id, .. } if id == ps));
  }
  assert!(!c.is_failed());
  let mut c = fin_verdict_push_client();
  assert_eq!(
    fin_verdict_after(&mut c, ps, &push(0, &interim_only)),
    short
  );
  let mut c = fin_verdict_push_client();
  assert_eq!(fin_verdict_after(&mut c, ps, &push(0, &head_cl5)), Ok(()));
  assert!(!c.is_failed());

  // A failed connection answers `Closed` on every stream, request and push alike.
  let mut c = fin_verdict_push_client();
  {
    let wire = push(0, &head_cl5);
    let mut sc = [0u8; 512];
    let mut f = c.handle_stream(ps, &wire, &mut sc).unwrap();
    while f.next().unwrap().is_some() {}
  }
  assert_eq!(
    c.handle_stream_fin(StreamId::new(3)),
    Err(Error::Protocol(H3Error::ClosedCriticalStream))
  );
  assert!(c.is_failed());
  assert_eq!(c.handle_stream_fin(ps), Err(Error::Closed));
  assert_eq!(c.handle_stream_fin(s0), Err(Error::Closed));

  // A FIN that cuts a frame is a connection error, and the caller is told so.
  let mut h = general_client_after_open(s0);
  let cut = &head_cl5[..head_cl5.len() - 2];
  assert_eq!(
    fin_verdict_after(&mut h.client, s0, cut),
    Err(Error::Protocol(H3Error::FrameError))
  );
  assert!(h.client.is_failed());
}

#[test]
fn fin_verdict_on_server_request_streams() {
  let s0 = StreamId::new(0);
  let post = |cl: &str, body: &[u8]| {
    let mut wire = request_headers_frame(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "api.example"),
        (":path", "/upload"),
        ("content-length", cl),
      ][..],
    );
    wire.extend_from_slice(&data_frame_bytes(body));
    wire
  };

  // A short body.
  let mut s = general_server_handshaking_with_peer_settings();
  assert_eq!(
    fin_verdict_after(&mut s, s0, &post("4", b"ab")),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert!(!s.is_failed());
  // No head at all.
  let mut s = general_server_handshaking_with_peer_settings();
  assert_eq!(
    s.handle_stream_fin(s0),
    Err(Error::Protocol(H3Error::RequestIncomplete))
  );
  assert!(!s.is_failed());
  // A whole message.
  let mut s = general_server_handshaking_with_peer_settings();
  assert_eq!(fin_verdict_after(&mut s, s0, &post("4", b"abcd")), Ok(()));
  assert!(!s.is_failed());
  // A message a dropped iterator already found bad (DATA past Content-Length): the
  // stream was reset, and its FIN answers `Closed`.
  let mut s = general_server_handshaking_with_peer_settings();
  {
    let wire = post("2", b"abc");
    let mut sc = [0u8; 512];
    let _undrained = s.handle_stream(s0, &wire, &mut sc).unwrap();
  }
  assert_eq!(s.handle_stream_fin(s0), Err(Error::Closed));
  assert!(!s.is_failed());
  // A failed connection.
  let mut s = general_server_handshaking_with_peer_settings();
  {
    let wire = post("4", b"abcd");
    let mut sc = [0u8; 512];
    let mut f = s.handle_stream(s0, &wire, &mut sc).unwrap();
    while f.next().unwrap().is_some() {}
  }
  assert_eq!(
    s.handle_stream_fin(StreamId::new(2)),
    Err(Error::Protocol(H3Error::ClosedCriticalStream))
  );
  assert_eq!(s.handle_stream_fin(s0), Err(Error::Closed));
}

const PUSH_PROMISE_HEAD: &[(&str, &str)] = &[
  (":method", "HEAD"),
  (":scheme", "https"),
  (":authority", "example.com"),
  (":path", "/asset.js"),
];

#[test]
fn pushed_head_answer_whose_promise_comes_later_needs_no_body() {
  let s0 = StreamId::new(0);
  let head_cl500 = request_headers_frame(&[(":status", "200"), ("content-length", "500")][..]);
  let trailers = request_headers_frame(&[("x-t", "1")][..]);
  let push = |n: u8, parts: &[&[u8]]| {
    let mut wire = std::vec![0x01u8, n];
    for p in parts {
      wire.extend_from_slice(p);
    }
    wire
  };

  // The push stream overtakes its HEAD promise: the head says 500 bytes and none come.
  // The end and the trailers are not refused; the promise is taken when it arrives.
  let mut c = fin_verdict_push_client();
  assert_eq!(
    fin_verdict_after(&mut c, StreamId::new(15), &push(0, &[&head_cl500[..]])),
    Ok(())
  );
  assert_eq!(
    fin_verdict_after(
      &mut c,
      StreamId::new(19),
      &push(1, &[&head_cl500[..], &trailers[..]])
    ),
    Ok(())
  );
  {
    let mut sc = [0u8; 512];
    let mut wire = push_promise_frame(0, PUSH_PROMISE_HEAD);
    wire.extend_from_slice(&push_promise_frame(1, PUSH_PROMISE_HEAD));
    let mut f = c.handle_stream(s0, &wire, &mut sc).unwrap();
    while f.next().unwrap().is_some() {}
  }
  assert!(!c.is_failed());

  // The promise said GET and arrived first: the body is needed.
  let mut c = fin_verdict_push_client();
  {
    let mut sc = [0u8; 512];
    let wire = push_promise_frame(0, PUSH_PROMISE_GET);
    let mut f = c.handle_stream(s0, &wire, &mut sc).unwrap();
    while f.next().unwrap().is_some() {}
  }
  assert_eq!(
    fin_verdict_after(&mut c, StreamId::new(15), &push(0, &[&head_cl500[..]])),
    Err(Error::Protocol(H3Error::MessageError))
  );

  // No promise yet, but a body octet came: the body must be whole.
  let mut c = fin_verdict_push_client();
  assert_eq!(
    fin_verdict_after(
      &mut c,
      StreamId::new(15),
      &push(0, &[&head_cl500[..], &data_frame_bytes(b"abc")[..]])
    ),
    Err(Error::Protocol(H3Error::MessageError))
  );
}

fn bytes_contain(hay: &[u8], needle: &[u8]) -> bool {
  hay.windows(needle.len()).any(|w| w == needle)
}

/// A pushing pair: the client allowed push IDs up to `max_push_id` and request
/// stream 0 is open, seen by the server.
fn withdrawn_push_pair(
  max_push_id: u64,
) -> (Connection<Client, General>, Connection<Server, General>) {
  let (mut client, mut server) = setup_general_pair_for_push();
  let mut sc = [0u8; 512];
  client.set_max_push_id(max_push_id).unwrap();
  let s0 = StreamId::new(0);
  client.open_request(s0, &GET_REQUEST[..]).unwrap();
  server.provide_stream(StreamRole::Request, s0);
  while let Some(tx) = client.poll_transmit() {
    if let StreamKind::Existing(sid) = tx.kind() {
      let b = tx.bytes().to_vec();
      let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
      while f.next().unwrap().is_some() {}
    }
  }
  assert_eq!(server.peer_max_push_id(), Some(max_push_id));
  (client, server)
}

/// Polls every server transmit, refusing any on `forbidden`, and returns the bytes
/// written on the server's control stream (3).
fn server_control_bytes(server: &mut Connection<Server, General>, forbidden: StreamId) -> Vec<u8> {
  let mut ctrl = Vec::new();
  while let Some(tx) = server.poll_transmit() {
    assert_ne!(tx.kind(), StreamKind::Existing(forbidden));
    if tx.kind() == StreamKind::Existing(StreamId::new(3)) {
      ctrl.extend_from_slice(tx.bytes());
    }
  }
  ctrl
}

#[test]
fn withdrawn_last_promise_cancels_its_push_id_and_credit_moves_on() {
  let (mut client, mut server) = withdrawn_push_pair(0);
  let s0 = StreamId::new(0);
  // The server queues PUSH_PROMISE(0); the client cancels request 0 before it is
  // written, so the promise is withdrawn.
  server.send_push_promise(s0, 0, PUSH_PROMISE_GET).unwrap();
  server.handle_stream_reset(s0, H3Error::RequestCancelled.code());
  let ctrl = server_control_bytes(&mut server, s0);
  let mut cancel0 = [0u8; 16];
  let cn = frame::encode_cancel_push(0, &mut cancel0).unwrap();
  assert!(
    bytes_contain(&ctrl, &cancel0[..cn]),
    "the spent push ID 0 is cancelled on the wire"
  );
  assert!(!server.is_failed());
  // The client retires push ID 0, so its push credit can move a whole window on.
  let mut sc = [0u8; 512];
  {
    let mut f = client
      .handle_stream(StreamId::new(3), &ctrl, &mut sc)
      .unwrap();
    while f.next().unwrap().is_some() {}
  }
  assert!(!client.is_failed());
  assert_eq!(
    client.set_max_push_id(crate::MAX_TRACKED_PUSHES as u64),
    Ok(())
  );
}

#[test]
fn promise_lent_out_when_peer_goaway_arrives_is_withdrawn_unwritten() {
  let (mut client, mut server) = withdrawn_push_pair(3);
  let s0 = StreamId::new(0);
  server.send_push_promise(s0, 0, PUSH_PROMISE_GET).unwrap();
  {
    let tx = server.poll_transmit().unwrap();
    assert_eq!(tx.kind(), StreamKind::Existing(s0));
  }
  // The client's GOAWAY arrives while the promise is lent out.
  client.goaway().unwrap();
  let mut goaway = Vec::new();
  while let Some(tx) = client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(StreamId::new(2)) {
      goaway.extend_from_slice(tx.bytes());
    }
  }
  assert!(!goaway.is_empty());
  let mut sc = [0u8; 512];
  {
    let mut f = server
      .handle_stream(StreamId::new(2), &goaway, &mut sc)
      .unwrap();
    while f.next().unwrap().is_some() {}
  }
  assert!(server.peer_goaway().is_some());
  // Nothing of the promise was written: it never goes out after the GOAWAY.
  server.consume_transmit(0);
  let ctrl = server_control_bytes(&mut server, s0);
  let mut cancel0 = [0u8; 16];
  let cn = frame::encode_cancel_push(0, &mut cancel0).unwrap();
  assert!(bytes_contain(&ctrl, &cancel0[..cn]));
  assert!(!server.is_failed());
}

#[test]
fn http_request_authority_and_host_enforced_on_server_and_client() {
  let bad_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "https neither :authority nor host",
      &[(":method", "GET"), (":scheme", "https"), (":path", "/")],
    ),
    (
      "http neither :authority nor host",
      &[(":method", "GET"), (":scheme", "http"), (":path", "/")],
    ),
    (
      "HTTPS uppercase neither",
      &[(":method", "GET"), (":scheme", "HTTPS"), (":path", "/")],
    ),
    (
      "empty :authority",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", ""),
        (":path", "/"),
      ],
    ),
    (
      "empty host",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", ""),
      ],
    ),
    (
      "mismatched :authority and host",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "a.example"),
        (":path", "/"),
        ("host", "b.example"),
      ],
    ),
  ];

  // Outbound client refuses malformed requests before emitting any bytes.
  for &(label, req) in bad_cases {
    let mut h = Harness::<General>::new();
    h.exchange_settings();
    assert_eq!(
      h.client.open_request(StreamId::new(0), req),
      Err(Error::Protocol(H3Error::MessageError)),
      "client open_request({label}) must fail with MessageError"
    );
    assert!(
      h.client.poll_transmit().is_none(),
      "client open_request({label}) must send nothing"
    );
    assert!(!h.client.is_failed());
  }

  // Inbound server resets ONLY the malformed stream with H3_MESSAGE_ERROR, keeping the connection open.
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let mut sc = [0u8; 1024];
  let mut qbuf = [0u8; 512];
  for (idx, &(label, req)) in bad_cases.iter().enumerate() {
    let sid = StreamId::new((idx as u64) * 4);
    let _ = h.server.provide_stream(StreamRole::Request, sid);
    let n = crate::qpack::encode_field_section(req.iter().copied(), &mut qbuf).unwrap();
    let mut frame = Vec::new();
    let mut fhdr = [0u8; 16];
    let hn = frame::encode_header(frame::FrameType::Headers, n as u64, &mut fhdr).unwrap();
    frame.extend_from_slice(&fhdr[..hn]);
    frame.extend_from_slice(&qbuf[..n]);
    {
      let mut frames = h.server.handle_stream(sid, &frame, &mut sc).unwrap();
      assert_eq!(
        frames.next().err(),
        Some(H3Error::MessageError),
        "server handle_stream({label}) must return H3_MESSAGE_ERROR"
      );
    }
    assert!(!h.server.is_failed(), "{label} must not fail connection");
    let mut saw_reset = false;
    while let Some(tx) = h.server.poll_transmit() {
      if tx.kind()
        == (StreamKind::ResetStream {
          id: sid,
          code: H3Error::MessageError.code(),
        })
      {
        saw_reset = true;
      }
    }
    assert!(saw_reset, "{label} must emit ResetStream(H3_MESSAGE_ERROR)");
  }

  // Valid shapes succeed on both client and server on the same live connection:
  // host alone, both alike, uppercase HTTPS, and non-http scheme without authority.
  let good_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "host alone",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    ),
    (
      "both alike",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    ),
    (
      "HTTPS uppercase with :authority",
      &[
        (":method", "GET"),
        (":scheme", "HTTPS"),
        (":authority", "example.com"),
        (":path", "/"),
      ],
    ),
    (
      "other scheme without authority",
      &[(":method", "GET"), (":scheme", "urn"), (":path", "/")],
    ),
  ];
  for (i, &(label, req)) in good_cases.iter().enumerate() {
    let sid = StreamId::new(((bad_cases.len() + i) as u64) * 4);
    h.client
      .open_request(sid, req)
      .unwrap_or_else(|e| panic!("client open_request({label}) failed: {e:?}"));
    let mut wire = Vec::new();
    while let Some(tx) = h.client.poll_transmit() {
      if tx.kind() == StreamKind::Existing(sid) {
        wire.extend_from_slice(tx.bytes());
      }
    }
    let _ = h.server.provide_stream(StreamRole::Request, sid);
    {
      let mut frames = h.server.handle_stream(sid, &wire, &mut sc).unwrap();
      assert!(
        matches!(frames.next(), Ok(Some(Frame::Request(_)))),
        "server must accept {label}"
      );
    }
    assert!(!h.server.is_failed());
  }
}

#[test]
fn http_authority_host_octet_boundaries_client_and_server() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let mut sc = [0u8; 2048];
  let mut qbuf = [0u8; 2048];
  let mut next_sid = 0u64;

  for len in [63usize, 64, 65, 200] {
    let equal = "a".repeat(len);
    let mut diff_last = "a".repeat(len - 1);
    diff_last.push('b');
    let prefix = "a".repeat(len - 1);

    // Equal at 63, 64, 65, 200 octets: client sends and server accepts.
    let sid = StreamId::new(next_sid);
    next_sid += 4;
    let eq_req = [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", equal.as_str()),
      (":path", "/"),
      ("host", equal.as_str()),
    ];
    h.client
      .open_request(sid, &eq_req[..])
      .unwrap_or_else(|e| panic!("client equal len={len} failed: {e:?}"));
    let mut wire = Vec::new();
    while let Some(tx) = h.client.poll_transmit() {
      if tx.kind() == StreamKind::Existing(sid) {
        wire.extend_from_slice(tx.bytes());
      }
    }
    let _ = h.server.provide_stream(StreamRole::Request, sid);
    {
      let mut frames = h.server.handle_stream(sid, &wire, &mut sc).unwrap();
      assert!(
        matches!(frames.next(), Ok(Some(Frame::Request(_)))),
        "server must accept equal authority/host len={len}"
      );
    }
    assert!(!h.server.is_failed());

    // Last-octet mismatch and prefix in both directions: rejected on client before
    // send AND stream-reset with H3_MESSAGE_ERROR on server (cached HeaderSet).
    for (label, auth, host) in [
      ("diff_last", equal.as_str(), diff_last.as_str()),
      ("auth_prefix", prefix.as_str(), equal.as_str()),
      ("host_prefix", equal.as_str(), prefix.as_str()),
    ] {
      let bad_req = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", auth),
        (":path", "/"),
        ("host", host),
      ];

      let mut hc = Harness::<General>::new();
      hc.exchange_settings();
      assert_eq!(
        hc.client.open_request(StreamId::new(0), &bad_req[..]),
        Err(Error::Protocol(H3Error::MessageError)),
        "client open_request({label}, len={len}) must fail with MessageError"
      );
      assert!(
        hc.client.poll_transmit().is_none(),
        "client open_request({label}, len={len}) must emit nothing"
      );
      assert!(!hc.client.is_failed());

      let bad_sid = StreamId::new(next_sid);
      next_sid += 4;
      let _ = h.server.provide_stream(StreamRole::Request, bad_sid);
      let n = crate::qpack::encode_field_section(bad_req.iter().copied(), &mut qbuf).unwrap();
      let mut frame = Vec::new();
      let mut fhdr = [0u8; 16];
      let hn = frame::encode_header(frame::FrameType::Headers, n as u64, &mut fhdr).unwrap();
      frame.extend_from_slice(&fhdr[..hn]);
      frame.extend_from_slice(&qbuf[..n]);
      {
        let mut frames = h.server.handle_stream(bad_sid, &frame, &mut sc).unwrap();
        assert_eq!(
          frames.next().err(),
          Some(H3Error::MessageError),
          "server handle_stream({label}, len={len}) must return H3_MESSAGE_ERROR"
        );
      }
      assert!(
        !h.server.is_failed(),
        "server connection must stay open after ({label}, len={len})"
      );
      let mut saw_reset = false;
      while let Some(tx) = h.server.poll_transmit() {
        if tx.kind()
          == (StreamKind::ResetStream {
            id: bad_sid,
            code: H3Error::MessageError.code(),
          })
        {
          saw_reset = true;
        }
      }
      assert!(
        saw_reset,
        "server must emit ResetStream(H3_MESSAGE_ERROR) for ({label}, len={len})"
      );
    }
  }
}

#[test]
fn http_authority_host_264_265_and_extended_connect_client_and_server() {
  let mut h = Harness::<General>::new();
  h.exchange_settings();
  let mut sc = [0u8; 4096];
  let mut qbuf = [0u8; 4096];
  let mut next_sid = 0u64;

  let encode_headers_frame = |pairs: &[(&str, &str)], qbuf: &mut [u8]| -> Vec<u8> {
    let n = crate::qpack::encode_field_section(pairs.iter().copied(), qbuf).unwrap();
    let mut frame = Vec::new();
    let mut fhdr = [0u8; 16];
    let hn = frame::encode_header(frame::FrameType::Headers, n as u64, &mut fhdr).unwrap();
    frame.extend_from_slice(&fhdr[..hn]);
    frame.extend_from_slice(&qbuf[..n]);
    frame
  };

  let auth_264 = "a".repeat(264);
  let mut diff_264 = "a".repeat(263);
  diff_264.push('b');
  let auth_265 = "a".repeat(265);

  // 264 octets equal: client sends and server accepts.
  let eq_264 = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", auth_264.as_str()),
    (":path", "/"),
    ("host", auth_264.as_str()),
  ];
  let sid = StreamId::new(next_sid);
  next_sid += 4;
  h.client.open_request(sid, &eq_264[..]).unwrap();
  let mut wire = Vec::new();
  while let Some(tx) = h.client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(sid) {
      wire.extend_from_slice(tx.bytes());
    }
  }
  let _ = h.server.provide_stream(StreamRole::Request, sid);
  {
    let mut frames = h.server.handle_stream(sid, &wire, &mut sc).unwrap();
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }
  assert!(!h.server.is_failed());

  // 264 octets differing in last octet: rejected on both client and server.
  let bad_264 = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", auth_264.as_str()),
    (":path", "/"),
    ("host", diff_264.as_str()),
  ];
  {
    let mut hc = Harness::<General>::new();
    hc.exchange_settings();
    assert_eq!(
      hc.client.open_request(StreamId::new(0), &bad_264[..]),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert!(hc.client.poll_transmit().is_none());
  }
  let sid = StreamId::new(next_sid);
  next_sid += 4;
  let _ = h.server.provide_stream(StreamRole::Request, sid);
  let frame = encode_headers_frame(&bad_264, &mut qbuf);
  {
    let mut frames = h.server.handle_stream(sid, &frame, &mut sc).unwrap();
    assert_eq!(frames.next().err(), Some(H3Error::MessageError));
  }
  assert!(!h.server.is_failed());
  while h.server.poll_transmit().is_some() {}

  // 265 octets with equal `host`: client outbound window check succeeds, while
  // server decoded-section validation resets ONLY that stream with H3_MESSAGE_ERROR.
  let eq_265 = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", auth_265.as_str()),
    (":path", "/"),
    ("host", auth_265.as_str()),
  ];
  let sid = StreamId::new(next_sid);
  next_sid += 4;
  h.client.open_request(sid, &eq_265[..]).unwrap();
  let mut wire = Vec::new();
  while let Some(tx) = h.client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(sid) {
      wire.extend_from_slice(tx.bytes());
    }
  }
  let _ = h.server.provide_stream(StreamRole::Request, sid);
  {
    let mut frames = h.server.handle_stream(sid, &wire, &mut sc).unwrap();
    assert_eq!(frames.next().err(), Some(H3Error::MessageError));
  }
  assert!(!h.server.is_failed());
  let mut saw_reset = false;
  while let Some(tx) = h.server.poll_transmit() {
    if tx.kind()
      == (StreamKind::ResetStream {
        id: sid,
        code: H3Error::MessageError.code(),
      })
    {
      saw_reset = true;
    }
  }
  assert!(saw_reset, "265-octet authority+host must reset stream");

  // 265 octets without `host`: both client and server accept.
  let no_host_265 = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", auth_265.as_str()),
    (":path", "/"),
  ];
  let sid = StreamId::new(next_sid);
  next_sid += 4;
  h.client.open_request(sid, &no_host_265[..]).unwrap();
  let mut wire = Vec::new();
  while let Some(tx) = h.client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(sid) {
      wire.extend_from_slice(tx.bytes());
    }
  }
  let _ = h.server.provide_stream(StreamRole::Request, sid);
  {
    let mut frames = h.server.handle_stream(sid, &wire, &mut sc).unwrap();
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }
  assert!(!h.server.is_failed());

  // Extended CONNECT (`:protocol=websocket`, `:scheme=https`): equal `host`
  // accepted on client and server; different, empty, duplicate `host` and empty
  // `:authority` rejected on both client (`open_request` + `open_with`) and server.
  let ext_good = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":path", "/chat"),
    (":authority", "example.com"),
    ("host", "example.com"),
  ];
  let sid = StreamId::new(next_sid);
  next_sid += 4;
  h.client.open_request(sid, &ext_good[..]).unwrap();
  let mut wire = Vec::new();
  while let Some(tx) = h.client.poll_transmit() {
    if tx.kind() == StreamKind::Existing(sid) {
      wire.extend_from_slice(tx.bytes());
    }
  }
  let _ = h.server.provide_stream(StreamRole::Request, sid);
  {
    let mut frames = h.server.handle_stream(sid, &wire, &mut sc).unwrap();
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }
  assert!(!h.server.is_failed());

  let mut tunnel_ok = client_after_peer_settings(&[0x08, 0x01]);
  assert_eq!(tunnel_ok.open_with(&ext_good[..]), Ok(()));

  let ext_bad_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "extended CONNECT different host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "a.example"),
        ("host", "b.example"),
      ],
    ),
    (
      "extended CONNECT empty host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com"),
        ("host", ""),
      ],
    ),
    (
      "extended CONNECT duplicate host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com"),
        ("host", "example.com"),
        ("host", "example.com"),
      ],
    ),
    (
      "extended CONNECT empty authority",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", ""),
      ],
    ),
  ];
  for &(label, req) in ext_bad_cases {
    let mut hc = Harness::<General>::new();
    hc.exchange_settings();
    assert_eq!(
      hc.client.open_request(StreamId::new(0), req),
      Err(Error::Protocol(H3Error::MessageError)),
      "General client open_request({label}) must fail"
    );
    assert!(hc.client.poll_transmit().is_none());

    let mut tunnel = client_after_peer_settings(&[0x08, 0x01]);
    assert_eq!(
      tunnel.open_with(req),
      Err(Error::Protocol(H3Error::MessageError)),
      "Tunnel client open_with({label}) must fail"
    );
    assert!(tunnel.poll_transmit().is_none());

    let bad_sid = StreamId::new(next_sid);
    next_sid += 4;
    let _ = h.server.provide_stream(StreamRole::Request, bad_sid);
    let frame = encode_headers_frame(req, &mut qbuf);
    {
      let mut frames = h.server.handle_stream(bad_sid, &frame, &mut sc).unwrap();
      assert_eq!(
        frames.next().err(),
        Some(H3Error::MessageError),
        "server handle_stream({label}) must return H3_MESSAGE_ERROR"
      );
    }
    assert!(!h.server.is_failed());
    let mut saw_reset = false;
    while let Some(tx) = h.server.poll_transmit() {
      if tx.kind()
        == (StreamKind::ResetStream {
          id: bad_sid,
          code: H3Error::MessageError.code(),
        })
      {
        saw_reset = true;
      }
    }
    assert!(saw_reset, "server must reset stream for ({label})");
  }
}

#[test]
fn refused_dynamic_headers_clear_and_trim_qpack_staging() {
  let big_val = "v".repeat(32 * 1024);
  let mut sc = [0u8; 4096];

  // 1 & 2. `write_head`: invalid headers (`check` failure) and full TX ring (`WouldBlock`).
  {
    let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 8, 4096));
    let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 8, 4096));
    client.start().unwrap();
    server.start().unwrap();
    client.provide_stream(StreamRole::ControlOut, StreamId::new(2));
    client.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
    client.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
    server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    server.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
    server.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));

    for _ in 0..4 {
      while let Some(tx) = client.poll_transmit() {
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut f = server.handle_stream(sid, tx.bytes(), &mut sc).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      while let Some(tx) = server.poll_transmit() {
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut f = client.handle_stream(sid, tx.bytes(), &mut sc).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
    }
    assert_eq!(client.qpack_encoder_table().unwrap().capacity(), 4096);

    // Invalid header name rejected by `check(headers)` after staging 32 KiB.
    let bad_req: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "staging.example"),
      (":path", "/bad"),
      ("X-Upper", big_val.as_str()),
    ];
    assert_eq!(
      client.open_request(StreamId::new(0), bad_req),
      Err(Error::Protocol(H3Error::MessageError))
    );
    let (used, cap) = client.qpack_encoder_staged_usage().unwrap();
    assert_eq!(used, 0, "check(headers) refusal must clear staged bytes");
    assert!(
      cap < 32 * 1024,
      "check(headers) refusal must trim staging capacity (got {cap})"
    );

    // Fill the TX ring so `tx.enqueue` returns `WouldBlock` after staging 32 KiB.
    let mut sid_raw = 4u64;
    let mut hit_full = false;
    for _ in 0..128 {
      let sid = StreamId::new(sid_raw);
      sid_raw += 4;
      match client.open_request(sid, &GET_REQUEST[..]) {
        Ok(()) => {}
        Err(Error::WouldBlock) => {
          hit_full = true;
          break;
        }
        Err(other) => panic!("unexpected error while filling TX ring: {other:?}"),
      }
    }
    assert!(hit_full, "TX ring must fill when transmits are not drained");
    let big_req: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "staging.example"),
      (":path", "/full"),
      ("x-big", big_val.as_str()),
    ];
    assert_eq!(
      client.open_request(StreamId::new(sid_raw), big_req),
      Err(Error::WouldBlock)
    );
    let (used, cap) = client.qpack_encoder_staged_usage().unwrap();
    assert_eq!(used, 0, "full TX ring refusal must clear staged bytes");
    assert!(
      cap < 32 * 1024,
      "full TX ring refusal must trim staging capacity (got {cap})"
    );
  }

  // 3. `accept_with`: non-2xx response rejected after staging 32 KiB on a dynamic Tunnel server.
  {
    let mut server = Connection::<Server>::new(Limits::new().with_qpack(4096, 8, 4096));
    server.start().unwrap();
    server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    server.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
    server.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    while server.poll_transmit().is_some() {}

    // Peer settings with QPACK table capacity 4096 (0x01 = 4096), blocked streams 8 (0x07 = 8),
    // and extended CONNECT enabled (0x08 = 1).
    let settings = peer_control_settings(&[0x01, 0x50, 0x00, 0x07, 0x08, 0x08, 0x01]);
    {
      let mut f = server
        .handle_stream(StreamId::new(2), &settings, &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(server.qpack_encoder_table().unwrap().capacity(), 4096);
    deliver_connect_request(&mut server, StreamId::new(0));

    let bad_resp: &[(&str, &str)] = &[(":status", "404"), ("x-big", big_val.as_str())];
    assert_eq!(
      server.accept_with(bad_resp),
      Err(Error::Protocol(H3Error::MessageError))
    );
    let (used, cap) = server.qpack_encoder_staged_usage().unwrap();
    assert_eq!(used, 0, "accept_with refusal must clear staged bytes");
    assert!(
      cap < 32 * 1024,
      "accept_with refusal must trim staging capacity (got {cap})"
    );
  }

  // 4. `send_push_promise`: non-safe/invalid promise rejected by `validator.finish()` after staging.
  {
    let mut client = Connection::<Client, General>::new(Limits::new().with_qpack(4096, 8, 4096));
    let mut server = Connection::<Server, General>::new(Limits::new().with_qpack(4096, 8, 4096));
    client.start().unwrap();
    server.start().unwrap();
    client.provide_stream(StreamRole::ControlOut, StreamId::new(2));
    client.provide_stream(StreamRole::QpackEncOut, StreamId::new(6));
    client.provide_stream(StreamRole::QpackDecOut, StreamId::new(10));
    server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    server.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
    server.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));

    for _ in 0..4 {
      while let Some(tx) = client.poll_transmit() {
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut f = server.handle_stream(sid, tx.bytes(), &mut sc).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
      while let Some(tx) = server.poll_transmit() {
        if let StreamKind::Existing(sid) = tx.kind() {
          let mut f = client.handle_stream(sid, tx.bytes(), &mut sc).unwrap();
          while f.next().unwrap().is_some() {}
        }
      }
    }
    client.set_max_push_id(4).unwrap();
    let s0 = StreamId::new(0);
    server.provide_stream(StreamRole::Request, s0);
    client.open_request(s0, &GET_REQUEST[..]).unwrap();
    while let Some(tx) = client.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let mut b = Vec::new();
        for seg in tx.segments() {
          b.extend_from_slice(seg);
        }
        let mut f = server.handle_stream(sid, &b, &mut sc).unwrap();
        while let Some(frame) = f.next().unwrap() {
          if let Frame::Request(mut hs) = frame {
            while hs.next().unwrap().is_some() {}
          }
        }
      }
    }

    let bad_promise: &[(&str, &str)] = &[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "staging.example"),
      (":path", "/bad-push"),
      ("x-big", big_val.as_str()),
    ];
    assert_eq!(
      server.send_push_promise(s0, 0, bad_promise),
      Err(Error::Protocol(H3Error::MessageError))
    );
    let (used, cap) = server.qpack_encoder_staged_usage().unwrap();
    assert_eq!(used, 0, "send_push_promise refusal must clear staged bytes");
    assert!(
      cap < 32 * 1024,
      "send_push_promise refusal must trim staging capacity (got {cap})"
    );
  }
}
