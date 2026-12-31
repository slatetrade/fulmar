//! Early data: what a client sends before its handshake is over, and what a server gives out.

use super::{
  Ed25519Certs, SERVER_NAME, addr, client_addr, contains_zero_rtt, default_test_limits,
  fast_provider, make_raw_req,
  peer::{BarePeer, encode_data, encode_headers_frame, encode_qpack_literal_section},
};
use crate::{
  ClientOptions, EarlyData, Limits, ServerOptions,
  engine::{
    Client, ClientConfig, Code, ConnId, Engine, Event, RecvMeta, RequestSettings, Server,
    ServerConfig, ShardId, StreamKey, Unreachable,
  },
  quic::{Early, early},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Method, Phase, Request, RequestHead, ResponseHead,
  RetryClass, StatusCode,
};
use fulmar_tls::rustls::{
  client::Resumption,
  server::{NoServerSessionStorage, ServerSessionMemoryCache},
};
use h3_proto::Role;
use std::{net::SocketAddr, sync::Arc, time::Instant};

const SECOND: Duration = Duration::from_secs(1);

fn server_addr() -> SocketAddr {
  addr("192.0.2.2:443")
}

/// One side of a connection, whose datagrams a test has in its hand.
trait Side {
  /// What it has to say at this moment, and to whom.
  fn say(&mut self, now: Instant) -> Vec<(SocketAddr, Vec<u8>)>;
  fn hear(&mut self, now: Instant, from: SocketAddr, datagram: &[u8]);
  fn next(&mut self) -> Option<Instant>;
  fn wake(&mut self, now: Instant);
}

impl<Ro: Role> Side for Engine<Ro> {
  fn say(&mut self, now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut said = Vec::new();
    let mut buf = Vec::with_capacity(2_048);
    while let Some(tx) = self.poll_transmit(now, 1, &mut buf) {
      said.push((tx.destination(), buf.clone()));
    }
    said
  }

  fn hear(&mut self, now: Instant, from: SocketAddr, datagram: &[u8]) {
    self.handle_datagrams(now, &RecvMeta::new(from), datagram);
  }

  fn next(&mut self) -> Option<Instant> {
    self.poll_timeout()
  }

  fn wake(&mut self, now: Instant) {
    self.handle_timeout(now);
  }
}

impl Side for BarePeer {
  fn say(&mut self, now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut said = Vec::new();
    loop {
      self.poll_all();
      let mut buf = Vec::with_capacity(2_048);
      let conn = self.conn.as_mut();
      let Some(tx) = conn.and_then(|conn| conn.poll_transmit(now, 1, &mut buf)) else {
        return said;
      };
      said.push((tx.destination, buf));
    }
  }

  fn hear(&mut self, now: Instant, from: SocketAddr, datagram: &[u8]) {
    self.handle_datagram(now, from, datagram);
  }

  fn next(&mut self) -> Option<Instant> {
    self.poll_timeout()
  }

  fn wake(&mut self, now: Instant) {
    self.handle_timeout(now);
  }
}

/// A client at `ca` and a server hear each other at once, for as long as `long`. `each` runs behind
/// every datagram and every clock of the server.
fn talk<S: Side>(
  (client, ca): (&mut impl Side, SocketAddr),
  server: &mut S,
  now: &mut Instant,
  long: Duration,
  mut each: impl FnMut(&mut S, Instant),
) {
  let end = *now + long;
  for _ in 0..100_000 {
    let there = client.say(*now);
    for (_, datagram) in &there {
      server.hear(*now, ca, datagram);
      each(server, *now);
    }
    let back = server.say(*now);
    for (_, datagram) in back.iter().filter(|(to, _)| *to == ca) {
      client.hear(*now, server_addr(), datagram);
    }
    if !there.is_empty() || !back.is_empty() {
      continue;
    }
    let next = [client.next(), server.next()].into_iter().flatten().min();
    let Some(at) = next.filter(|at| *at <= end) else {
      *now = end;
      return;
    };
    *now = at.max(*now);
    if client.next().is_some_and(|at| at <= *now) {
      client.wake(*now);
    }
    if server.next().is_some_and(|at| at <= *now) {
      server.wake(*now);
      each(server, *now);
    }
  }
  panic!("they never stop");
}

/// A request that an application has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Got {
  name: usize,
  /// What the request says about itself.
  is_early: bool,
  /// It came before its connection did.
  is_before: bool,
}

/// The application of a server. It writes down each request, and answers with 200 and its name.
#[derive(Default)]
struct App {
  connected: Vec<ConnId>,
  got: Vec<Got>,
}

impl App {
  fn run(&mut self, server: &mut Engine<Server>, now: Instant) {
    while let Some(event) = server.poll_event() {
      match event {
        Event::Connected(id) => self.connected.push(id),
        Event::Head(key) => {
          let request = server.take_request(key).expect("it has told of a head");
          let name = name_of(request.head());
          self.got.push(Got {
            name,
            is_early: request.is_early(),
            is_before: !self.connected.contains(&key.conn()),
          });
          let head = ResponseHead::new(answer_of(name));
          let _ = server.respond(now, key, &head, BodyLength::Exact(0), true);
          server.release(now, key);
        }
        Event::Failed(key) => server.release(now, key),
        _ => {}
      }
    }
  }

  /// What became of one request. It came once at most.
  fn of(&self, name: usize) -> Option<Got> {
    let mut all = self.got.iter().filter(|got| got.name == name);
    let got = all.next().copied();
    assert_eq!(all.next(), None, "{name} came twice");
    got
  }

  /// Lets the time go on for a server that hears nothing more, until it has forgotten everybody.
  fn run_out(&mut self, server: &mut Engine<Server>, now: &mut Instant) {
    for _ in 0..10_000 {
      self.run(server, *now);
      let _ = server.say(*now);
      if server.is_empty() {
        let stats = server.stats();
        assert_eq!((stats.connections(), stats.streams()), (0, 0));
        return;
      }
      *now = server.next().expect("a connection has a clock").max(*now);
      server.wake(*now);
    }
    panic!("a connection stays");
  }
}

/// The name of a request is in its path, and in the authority of a CONNECT.
fn head_of(method: &str, name: usize) -> RequestHead {
  let path = format!("/{name}");
  let authority = format!("{name}.example:443");
  match method {
    "CONNECT" => make_raw_req(b"CONNECT", Some(b"https"), authority.as_bytes(), None, None),
    _ => make_raw_req(
      method.as_bytes(),
      Some(b"https"),
      b"localhost",
      Some(path.as_bytes()),
      None,
    ),
  }
}

/// The same in a `HEADERS` frame.
fn head_frame(method: &str, name: usize) -> Vec<u8> {
  let path = format!("/{name}");
  let authority = format!("{name}.example:443");
  let fields: &[(&[u8], &[u8])] = match method {
    "CONNECT" => &[
      (b":method", b"CONNECT"),
      (b":authority", authority.as_bytes()),
    ],
    _ => &[
      (b":method", method.as_bytes()),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", path.as_bytes()),
    ],
  };
  encode_headers_frame(&encode_qpack_literal_section(fields))
}

fn name_of(head: &RequestHead) -> usize {
  let name = if head.method() == &Method::CONNECT {
    head.authority().split('.').next()
  } else {
    head.path().strip_prefix('/')
  };
  name.and_then(|name| name.parse().ok()).expect("a name")
}

fn answer_of(name: usize) -> StatusCode {
  let code = 200 + name % 100;
  StatusCode::new(u16::try_from(code).unwrap()).unwrap()
}

/// A server that takes early data, and what a client needs to send it there.
struct Place {
  certs: Ed25519Certs,
  now: Instant,
  clients: usize,
}

impl Place {
  fn new() -> Self {
    let mut certs = Ed25519Certs::new(fast_provider());
    // For the bare peers. An engine goes by its options alone.
    certs.client.enable_early_data = true;
    certs.server.max_early_data_size = u32::MAX;
    certs.client.resumption = Resumption::in_memory_sessions(8);
    certs.server.session_storage = ServerSessionMemoryCache::new(1_024);
    Self {
      certs,
      now: epoch(),
      clients: 0,
    }
  }

  /// The address of the next client.
  fn address(&mut self) -> SocketAddr {
    self.clients += 1;
    client_addr(self.clients)
  }

  fn server_config(&self, what: EarlyData) -> Arc<ServerConfig> {
    let options = ServerOptions::new(Arc::new(self.certs.server.clone()))
      .with_limits(default_test_limits(true).with_max_request_streams(512))
      .with_early_data(what)
      // That of the TLS configuration, which is the same for all servers of this place.
      .with_session_memory(None)
      .with_secret([7; 32])
      .isolate_panics(false);
    ServerConfig::with_shards(options, 2).unwrap()
  }

  fn server(&self, what: EarlyData) -> Engine<Server> {
    self.shard(&self.server_config(what), 0)
  }

  fn shard(&self, config: &Arc<ServerConfig>, shard: u8) -> Engine<Server> {
    Engine::<Server>::new(config.clone(), ShardId::new(shard), false, self.now).unwrap()
  }

  /// A server that has begun anew: it has the same secret, and remembers no session.
  fn begun_anew(&mut self) -> Engine<Server> {
    self.certs.server.session_storage = ServerSessionMemoryCache::new(1_024);
    self.server(EarlyData::SafeOnly)
  }

  fn client(&self, takes_early: bool) -> Engine<Client> {
    let options = ClientOptions::new(Arc::new(self.certs.client.clone()))
      .with_limits(default_test_limits(false).with_max_queued(1_024))
      .with_early_data(takes_early)
      .isolate_panics(false);
    let config = ClientConfig::new(options).unwrap();
    Engine::<Client>::new(config, false, self.now).unwrap()
  }

  /// A client that may send early data has begun to dial.
  fn dial(&mut self) -> (Engine<Client>, ConnId, SocketAddr) {
    let mut client = self.client(true);
    let conn = client
      .connect(self.now, server_addr(), SERVER_NAME)
      .unwrap();
    (client, conn, self.address())
  }

  /// A client that sends whatever a test wants has begun to dial.
  fn dial_bare(&mut self) -> BarePeer {
    let ca = self.address();
    let mut peer = BarePeer::client(&self.certs, ca);
    let transport = BarePeer::transport_from_limits(Limits::client());
    peer.start_connect(self.now, &self.certs, transport, server_addr());
    peer
  }

  /// The same, with a ticket that allows early data.
  fn dial_bare_early(&mut self, server: &mut Engine<Server>) -> BarePeer {
    self.get_tickets(server);
    let peer = self.dial_bare();
    assert_eq!(state_of(&peer), Early::Open);
    peer
  }

  /// A connection that brings tickets and nothing else.
  fn get_tickets(&mut self, server: &mut Engine<Server>) {
    let mut peer = self.dial_bare();
    let ca = peer.local;
    talk((&mut peer, ca), server, &mut self.now, SECOND, |_, _| {});
    assert!(peer.connected);
    peer.close_app(self.now, Code::NO_ERROR.get());
    talk((&mut peer, ca), server, &mut self.now, SECOND, |_, _| {});
    while server.poll_event().is_some() {}
  }
}

fn state_of(peer: &BarePeer) -> Early {
  early(peer.conn.as_ref().unwrap())
}

/// Whether the engine has given the request a stream. Then it leaves.
fn has_stream(client: &Engine<Client>, key: StreamKey) -> bool {
  stream_of(client, key).is_some()
}

fn stream_of(client: &Engine<Client>, key: StreamKey) -> Option<u64> {
  let streams = &client.get(key.conn).unwrap().streams;
  let stream = streams.get_checked(key.index, key.generation).unwrap();
  stream.id.map(u64::from)
}

fn marked() -> RequestSettings {
  RequestSettings::default().with_early_data(true)
}

/// Starts a request that is whole with its head.
fn start(
  client: &mut Engine<Client>,
  conn: ConnId,
  now: Instant,
  (method, name): (&str, usize),
  settings: RequestSettings,
) -> StreamKey {
  let length = match method {
    "CONNECT" => BodyLength::Unknown,
    _ => BodyLength::Exact(0),
  };
  let head = head_of(method, name);
  client
    .request(now, conn, head, length, true, settings)
    .unwrap()
}

fn trailers() -> Fields {
  let mut fields = Fields::new();
  fields.append("x-end", "1").unwrap();
  fields
}

fn failure(client: &mut Engine<Client>, key: StreamKey) -> (ErrorKind, RetryClass) {
  let failure = client.failure(key).expect("it has failed");
  (failure.error().kind(), failure.error().retry_class())
}

// ============================================================================
// 1. the_table_of_rfc_8470
// ============================================================================

const SAFE: [&str; 4] = ["GET", "HEAD", "OPTIONS", "TRACE"];
const METHODS: [&str; 11] = [
  "GET", "HEAD", "OPTIONS", "TRACE", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "get", "PURGE",
];
const CONTENTS: [&str; 3] = ["none", "empty", "body"];
const YES_OR_NO: [&str; 2] = ["no", "yes"];
const MARKS: [&str; 4] = ["no", "yes", "yes+retry-off", "yes+not-idempotent"];
const STATES: [&str; 5] = [
  "no-keys/handshaking",
  "open",
  "taken",
  "refused",
  "no-keys/connected",
];
const ARRIVALS: [&str; 5] = [
  "whole-before",
  "head-before/end-behind",
  "head-cut/rest-behind",
  "whole-behind",
  "whole-before/handshake-never-ends",
];

/// Whether a request leaves before the handshake is over, and when it leaves.
fn client_row(
  method: &str,
  content: &str,
  trailers: &str,
  mark: &str,
  state: &str,
) -> (&'static str, &'static str) {
  let is_whole = content != "body" && trailers == "no";
  if state == "open" && mark == "yes" && SAFE.contains(&method) && is_whole {
    ("yes", "early")
  } else if matches!(state, "taken" | "refused" | "no-keys/connected") {
    ("no", "ordinary")
  } else {
    ("no", "waits")
  }
}

/// Whether a request is given out before the handshake is over, when it is given out, and what it
/// says about itself.
fn server_row(
  option: &str,
  method: &str,
  content: &str,
  trailers: &str,
  arrival: &str,
) -> (&'static str, &'static str, &'static str) {
  let never_ends = arrival == "whole-before/handshake-never-ends";
  let is_safe = SAFE.contains(&method) && content != "body" && trailers == "no";
  match (option, arrival) {
    ("Refuse", _) if never_ends => ("n/a", "never", "-"),
    ("Refuse", _) => ("n/a", "ordinary", "false"),
    (_, "whole-behind") => ("no", "ordinary", "false"),
    (_, "head-before/end-behind" | "head-cut/rest-behind") => ("no", "waits", "false"),
    _ if is_safe => ("yes", "early", "true"),
    _ if never_ends => ("no", "never", "-"),
    _ => ("no", "waits", "false"),
  }
}

/// The table in the form of the text that it was made from. There an empty body has the note `open`
/// where it counts as none: neither answer does any harm.
fn table_of_rfc_8470() -> String {
  use std::fmt::Write;
  let mut text = String::new();
  for method in METHODS {
    for content in CONTENTS {
      for trailers in YES_OR_NO {
        for mark in MARKS {
          for state in STATES {
            let (early, leaves) = client_row(method, content, trailers, mark, state);
            let rfc = match state {
              "open" if SAFE.contains(&method) => "MAY",
              "open" => "MUST-NOT",
              _ => "-",
            };
            let note = match (early, content) {
              ("yes", "empty") => "open",
              _ => "",
            };
            writeln!(
              text,
              "client method={method:<7} content={content:<5} trailers={trailers:<3} \
               mark={mark:<18} state={state:<19} -> rfc={rfc:<8} early={early:<3} \
               leaves={leaves:<8} {note}"
            )
            .unwrap();
          }
        }
      }
    }
  }
  for option in ["Refuse", "SafeOnly"] {
    for method in METHODS {
      for content in CONTENTS {
        for trailers in YES_OR_NO {
          for arrival in ARRIVALS {
            let (early, out, is_early) = server_row(option, method, content, trailers, arrival);
            let note = match (early, content) {
              ("yes", "empty") => "open",
              _ => "",
            };
            writeln!(
              text,
              "server option={option:<8} method={method:<7} content={content:<5} \
               trailers={trailers:<3} arrival={arrival:<33} -> given_out_early={early:<3} \
               out={out:<8} is_early={is_early:<5} {note}"
            )
            .unwrap();
          }
        }
      }
    }
  }
  text
}

/// Every method, with and without a body and trailers, marked or not, in each state of the
/// handshake: whether a client sends it early, and whether a server gives it out early. The table
/// was made from RFC 8470 alone, before this code was there.
#[test]
fn the_table_of_rfc_8470() {
  let mut digest = 0xcbf2_9ce4_8422_2325_u64;
  let text = table_of_rfc_8470();
  for octet in text.bytes() {
    digest = (digest ^ u64::from(octet)).wrapping_mul(0x0100_0000_01b3);
  }
  assert_eq!(text.lines().count(), 1_980);
  assert_eq!(
    digest, 0x7afb_ed58_1c06_0f7d,
    "the table itself has changed"
  );

  for state in STATES {
    client_against_the_table(state);
  }
  for option in ["Refuse", "SafeOnly"] {
    for arrival in ARRIVALS {
      server_against_the_table(option, arrival);
    }
  }
}

fn client_against_the_table(state: &str) {
  let mut place = Place::new();
  let mut server = place.server(EarlyData::SafeOnly);
  place.get_tickets(&mut server);
  if state == "refused" {
    server = place.begun_anew();
  }
  let mut client = place.client(matches!(state, "open" | "taken" | "refused"));
  let ca = place.address();
  let conn = client
    .connect(place.now, server_addr(), SERVER_NAME)
    .unwrap();
  let mut app = App::default();
  if !matches!(state, "no-keys/handshaking" | "open") {
    talk(
      (&mut client, ca),
      &mut server,
      &mut place.now,
      SECOND,
      |server, now| app.run(server, now),
    );
    assert!(client.is_open(conn), "{state}");
  }
  let now = place.now;
  let quic = &client.get(conn).unwrap().quic;
  assert_eq!(quic.accepted_0rtt(), state == "taken", "{state}");
  let keys = match state {
    "open" => Early::Open,
    "refused" => Early::Refused,
    _ => Early::None,
  };
  assert_eq!(early(quic), keys, "{state}");
  assert_eq!(client.takes_early(conn), state == "open", "{state}");

  let mut rows = Vec::new();
  for method in METHODS {
    for content in CONTENTS {
      for trailers in YES_OR_NO {
        for mark in MARKS {
          rows.push((method, content, trailers, mark));
        }
      }
    }
  }
  let mut keys = Vec::new();
  for (name, &(method, content, has_trailers, mark)) in rows.iter().enumerate() {
    // Its caller calls an order idempotent, and marks it. So the method alone stands against it.
    let request = Request::get("https://localhost/")
      .unwrap()
      .with_early_data(mark != "no")
      .with_retry(mark != "yes+retry-off")
      .with_idempotent(mark != "yes+not-idempotent");
    let settings = RequestSettings::from(request.options());
    let body: &[u8] = if content == "body" { b"body" } else { b"" };
    let is_end = body.is_empty() && has_trailers == "no";
    let length = match method {
      "CONNECT" => BodyLength::Unknown,
      _ => BodyLength::Exact(body.len() as u64),
    };
    let head = head_of(method, name);
    let key = client
      .request(now, conn, head, length, is_end, settings)
      .unwrap();
    // A CONNECT has neither a body nor trailers. Its stream has an end that comes later.
    let is_connect = method == "CONNECT";
    if !body.is_empty() && !is_connect {
      client.send(now, key, Bytes::copy_from_slice(body)).unwrap();
    }
    if !is_end {
      let trailers = (has_trailers == "yes" && !is_connect).then(trailers);
      client.finish(now, key, trailers).unwrap();
    }
    keys.push(key);
  }

  // The server hears this, and its answer does not come through yet.
  let first = client.say(now);
  let left: Vec<bool> = keys.iter().map(|key| has_stream(&client, *key)).collect();
  for (_, datagram) in &first {
    let is_early = contains_zero_rtt(datagram);
    assert!(state == "open" || !is_early, "{state}: early data");
    server.hear(now, ca, datagram);
    app.run(&mut server, now);
  }
  talk(
    (&mut client, ca),
    &mut server,
    &mut place.now,
    5 * SECOND,
    |server, now| app.run(server, now),
  );

  for (name, (&(method, content, trailers, mark), left)) in rows.iter().zip(left).enumerate() {
    let row = format!("{state}: {method}, content {content}, trailers {trailers}, mark {mark}");
    let (early, leaves) = client_row(method, content, trailers, mark, state);
    if leaves != "ordinary" {
      assert_eq!(left, early == "yes", "{row}");
    }
    // A server gives out all that such a client sends early, and everything arrives once.
    let got = Got {
      name,
      is_early: early == "yes",
      is_before: early == "yes",
    };
    assert_eq!(app.of(name), Some(got), "{row}");
  }
}

fn server_against_the_table(option: &str, arrival: &str) {
  let mut place = Place::new();
  let mut server = place.server(EarlyData::SafeOnly);
  let mut peer = place.dial_bare_early(&mut server);
  if option == "Refuse" {
    // It remembers the ticket, which another one has given out.
    server = place.server(EarlyData::Refuse);
  }
  let ca = peer.local;
  let mut app = App::default();

  let mut rows = Vec::new();
  for method in METHODS {
    for content in CONTENTS {
      for trailers in YES_OR_NO {
        // A CONNECT with trailers ends the connection (RFC 9114 section 4.4).
        if method != "CONNECT" || trailers == "no" {
          rows.push((method, content, trailers));
        }
      }
    }
  }
  // What comes before the handshake is over, and behind it.
  let mut parts = Vec::new();
  for (name, &(method, content, has_trailers)) in rows.iter().enumerate() {
    let head = head_frame(method, name);
    let half = head.len() / 2;
    let mut whole = head;
    match content {
      "empty" => whole.extend_from_slice(&encode_data(b"")),
      "body" => whole.extend_from_slice(&encode_data(b"body")),
      _ => {}
    }
    if has_trailers == "yes" {
      let trailers: &[(&[u8], &[u8])] = &[(b"x-end", b"1")];
      whole.extend_from_slice(&encode_headers_frame(&encode_qpack_literal_section(
        trailers,
      )));
    }
    let behind = match arrival {
      "head-cut/rest-behind" => whole.split_off(half),
      "whole-behind" => std::mem::take(&mut whole),
      _ => Vec::new(),
    };
    parts.push((whole, behind));
  }

  peer.open_h3_critical(&[]);
  let mut streams = Vec::new();
  if arrival != "whole-behind" {
    for (before, _) in &parts {
      let id = peer.open_bi().unwrap();
      assert_eq!(peer.write(id, before).unwrap(), before.len());
      if arrival.starts_with("whole-before") {
        peer.finish(id);
      }
      streams.push(id);
    }
  }
  for (_, datagram) in peer.say(place.now) {
    server.hear(place.now, ca, &datagram);
    app.run(&mut server, place.now);
  }
  if arrival == "whole-before/handshake-never-ends" {
    app.run_out(&mut server, &mut place.now);
  } else {
    let mut go_on = |peer: &mut BarePeer, app: &mut App| {
      talk(
        (peer, ca),
        &mut server,
        &mut place.now,
        SECOND,
        |server, now| app.run(server, now),
      );
    };
    go_on(&mut peer, &mut app);
    assert!(peer.connected);
    let is_taken = peer.conn.as_ref().unwrap().accepted_0rtt();
    assert_eq!(is_taken, option == "SafeOnly");
    if !is_taken {
      // All that was sent early is lost, and comes again.
      peer.open_h3_critical(&[]);
      streams.clear();
    }
    for (at, (before, behind)) in parts.iter().enumerate() {
      let id = match streams.get(at) {
        Some(id) => *id,
        None => {
          let id = peer.open_bi().unwrap();
          assert_eq!(peer.write(id, before).unwrap(), before.len());
          id
        }
      };
      assert_eq!(peer.write(id, behind).unwrap(), behind.len());
      peer.finish(id);
    }
    go_on(&mut peer, &mut app);
  }

  for (name, (method, content, trailers)) in rows.into_iter().enumerate() {
    let (early, out, _) = server_row(option, method, content, trailers, arrival);
    let is_early = early == "yes";
    let got = Got {
      name,
      is_early,
      is_before: is_early,
    };
    assert_eq!(
      app.of(name),
      (out != "never").then_some(got),
      "{option}, {arrival}: {method}, content {content}, trailers {trailers}"
    );
  }
}

// ============================================================================
// 2. an_order_never_goes_early
// ============================================================================

/// Methods that are not safe, or that nobody knows.
const ORDERS: [&str; 7] = ["POST", "PUT", "PATCH", "DELETE", "CONNECT", "get", "PURGE"];

/// The engine is told directly that each of these may go early. None does, whatever happens before
/// the handshake is over, and all of them go behind it.
#[test]
fn an_order_never_goes_early() {
  let mut place = Place::new();
  // It takes all early data, and shows each stream.
  let bare_server = |place: &Place| {
    let limits = default_test_limits(true);
    let transport = BarePeer::transport_from_limits(limits);
    BarePeer::server(&place.certs, server_addr(), transport)
  };
  let mut first = bare_server(&place);
  let (mut client, _, ca) = place.dial();
  let now = &mut place.now;
  talk((&mut client, ca), &mut first, now, SECOND, |_, _| {});

  let mut peer = bare_server(&place);
  let (mut client, conn, ca) = place.dial();
  assert!(client.takes_early(conn));
  let mut now = place.now;
  let sample = start(&mut client, conn, now, ("GET", 0), marked());
  let mut orders = Vec::new();
  for (at, method) in ORDERS.into_iter().enumerate() {
    let key = start(&mut client, conn, now, (method, at + 1), marked());
    orders.push((method, key));
  }
  for (what, name) in [("a GET with a body", 8), ("a GET with trailers", 9)] {
    let is_body = name == 8;
    let length = BodyLength::Exact(if is_body { 4 } else { 0 });
    let head = head_of("GET", name);
    let key = client
      .request(now, conn, head, length, false, marked())
      .unwrap();
    if is_body {
      client
        .send(now, key, Bytes::copy_from_slice(b"body"))
        .unwrap();
    }
    let trailers = (!is_body).then(trailers);
    client.finish(now, key, trailers).unwrap();
    orders.push((what, key));
  }

  // The answers of the server are kept back for three seconds, in which the client repeats itself.
  let mut answers = Vec::new();
  let held = now + 3 * SECOND;
  while now <= held {
    for (_, datagram) in client.say(now) {
      peer.hear(now, ca, &datagram);
    }
    answers.extend(peer.say(now));
    assert!(!peer.connected);
    assert!(has_stream(&client, sample), "the GET goes early");
    for (what, key) in &orders {
      assert!(!has_stream(&client, *key), "{what} goes early");
    }
    now = client.next().unwrap().max(now);
    client.wake(now);
  }
  assert_eq!(peer.opened_bi.len(), 1, "the GET alone");

  for (_, datagram) in &answers {
    client.hear(now, server_addr(), datagram);
  }
  talk((&mut client, ca), &mut peer, &mut now, SECOND, |_, _| {});
  assert!(peer.connected);
  assert!(client.get(conn).unwrap().quic.accepted_0rtt());
  assert_eq!(peer.opened_bi.len(), 1 + orders.len());
}

// ============================================================================
// 3. an_order_waits
// ============================================================================

/// How the handshake of a client ends that has sent orders early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
  Well,
  /// The client never says another word.
  Never,
  /// The server stops, and ends this connection with its handshake.
  Stop,
  Shutdown,
  Abort,
  /// The client closes the connection.
  Closed,
}

/// Orders that a client sends early in spite of all. The server keeps them until the handshake is
/// over. If it never is, nobody hears of them, and nothing of them stays.
#[test]
fn an_order_waits() {
  for ends in [
    Ends::Well,
    Ends::Never,
    Ends::Stop,
    Ends::Shutdown,
    Ends::Abort,
    Ends::Closed,
  ] {
    let mut place = Place::new();
    let mut server = place.server(EarlyData::SafeOnly);
    let mut peer = place.dial_bare_early(&mut server);
    let ca = peer.local;
    let mut app = App::default();
    let mut now = place.now;

    peer.open_h3_critical(&[]);
    let mut names = Vec::new();
    for (at, method) in ORDERS.into_iter().enumerate() {
      let id = peer.open_bi().unwrap();
      peer.write(id, &head_frame(method, at + 1)).unwrap();
      peer.finish(id);
      names.push(at + 1);
    }
    // A body behind a safe method, and an end that is not here yet.
    let id = peer.open_bi().unwrap();
    peer.write(id, &head_frame("GET", 8)).unwrap();
    peer.write(id, &encode_data(b"body")).unwrap();
    peer.finish(id);
    let without_end = peer.open_bi().unwrap();
    peer.write(without_end, &head_frame("GET", 9)).unwrap();
    names.extend([8, 9]);

    for (_, datagram) in peer.say(now) {
      server.hear(now, ca, &datagram);
      app.run(&mut server, now);
    }
    let waiting = server.stats().streams();
    assert_eq!(waiting, names.len() as u64, "{ends:?}");
    assert!(app.got.is_empty(), "{ends:?}: {:?}", app.got);

    let conn = the_connection(&server);
    match ends {
      Ends::Well | Ends::Never => {}
      Ends::Stop => server.stop(now),
      Ends::Shutdown => server.shutdown(now, conn),
      Ends::Abort => server.abort(now, conn, Code::INTERNAL_ERROR),
      Ends::Closed => peer.close_app(now, Code::NO_ERROR.get()),
    }
    app.run(&mut server, now);
    assert!(app.got.is_empty(), "{ends:?}: {:?}", app.got);
    if ends == Ends::Never {
      app.run_out(&mut server, &mut now);
      assert!(app.got.is_empty(), "{:?}", app.got);
      continue;
    }

    // Whatever has become of the connection, its client goes on. The end that is missing comes
    // behind the handshake.
    for _ in 0..2 {
      let each = |server: &mut Engine<Server>, now| app.run(server, now);
      talk((&mut peer, ca), &mut server, &mut now, SECOND, each);
      peer.finish(without_end);
    }
    let expected: Vec<usize> = if ends == Ends::Well {
      names
    } else {
      Vec::new()
    };
    let mut got: Vec<usize> = app.got.iter().map(|got| got.name).collect();
    got.sort_unstable();
    assert_eq!(got, expected, "{ends:?}");
    for got in &app.got {
      assert!(!got.is_early && !got.is_before, "{ends:?}: {got:?}");
    }
    app.run_out(&mut server, &mut now);
  }
}

/// Whether a server reads the early data of its only connection.
fn reads_early(server: &Engine<Server>) -> bool {
  let conn = the_connection(server);
  server.get(conn).unwrap().quic.has_0rtt()
}

/// The only connection of a server.
fn the_connection(server: &Engine<Server>) -> ConnId {
  let mut ids = server
    .conns
    .iter()
    .enumerate()
    .filter_map(|(index, (generation, conn))| {
      let generation = *generation;
      conn.as_ref().map(|_| ConnId { index, generation })
    });
  let id = ids.next().expect("a connection");
  assert_eq!(ids.next(), None);
  id
}

// ============================================================================
// 4. is_early_is_right
// ============================================================================

/// What a client sends, in the order in which the server hears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
  /// The beginning of the handshake, and the head up to a cut.
  First,
  /// The rest of the head.
  Rest,
  /// The end of the stream.
  End,
  /// The end of the handshake.
  Finished,
}

/// Every order of the four in which the end of the handshake comes behind its beginning.
fn orders_of_arrival() -> Vec<[Heard; 4]> {
  let all = [Heard::First, Heard::Rest, Heard::End, Heard::Finished];
  let mut orders = Vec::new();
  for a in all {
    for b in all {
      for c in all {
        for d in all {
          let order = [a, b, c, d];
          let at = |what: Heard| order.iter().position(|heard| *heard == what);
          let is_each = all.iter().all(|what| at(*what).is_some());
          if is_each && at(Heard::First) < at(Heard::Finished) {
            orders.push(order);
          }
        }
      }
    }
  }
  assert_eq!(orders.len(), 12);
  orders
}

/// The first flight of a client and the end of its handshake in every order, with the head cut at
/// each octet. A request is early if all of it was there before the handshake was over.
#[test]
fn is_early_is_right() {
  let mut place = Place::new();
  let mut server = place.server(EarlyData::SafeOnly);
  place.get_tickets(&mut server);
  let orders = orders_of_arrival();
  let whole = head_frame("GET", 0).len();
  let mut early_ones = 0;
  for cut in 0..=whole {
    for order in &orders {
      let is_early = one_arrival(&mut place, &mut server, "GET", cut, order);
      early_ones += usize::from(is_early);
    }
  }
  // The first part, then the two others in either order, then the end of the handshake. If nothing
  // is left for the rest of the head, that may come at any moment.
  assert_eq!(early_ones, 2 * whole + 4);

  let whole = head_frame("POST", 0).len();
  for cut in [0, whole / 2, whole] {
    for order in &orders {
      assert!(!one_arrival(&mut place, &mut server, "POST", cut, order));
    }
  }
}

/// Says whether the request was early, which it was exactly if it could be.
fn one_arrival(
  place: &mut Place,
  server: &mut Engine<Server>,
  method: &str,
  cut: usize,
  order: &[Heard; 4],
) -> bool {
  let label = format!("{method}, {cut} octets of the head first, {order:?}");
  let mut peer = place.dial_bare();
  assert_eq!(state_of(&peer), Early::Open, "{label}");
  let ca = peer.local;
  let now = place.now;
  let mut app = App::default();

  peer.open_h3_critical(&[]);
  let head = head_frame(method, 0);
  let (before, rest) = head.split_at(cut);
  let id = peer.open_bi().unwrap();
  peer.write(id, before).unwrap();
  let first = peer.say(now);
  peer.write(id, rest).unwrap();
  let rest = peer.say(now);
  peer.finish(id);
  let end = peer.say(now);

  let mut is_known = false;
  let mut is_finished = false;
  // What has to be there. An empty part is there from the beginning.
  let mut missing = vec![Heard::First, Heard::End];
  if cut < head.len() {
    missing.push(Heard::Rest);
  }
  let mut is_whole_before = false;
  for heard in order {
    let last;
    let datagrams = match heard {
      Heard::First => &first,
      Heard::Rest => &rest,
      Heard::End => &end,
      Heard::Finished => {
        for (to, datagram) in server.say(now) {
          if to == ca {
            peer.hear(now, server_addr(), &datagram);
          }
        }
        assert!(peer.connected, "{label}");
        is_finished = true;
        last = peer.say(now);
        &last
      }
    };
    for (_, datagram) in datagrams {
      server.hear(now, ca, datagram);
      app.run(server, now);
    }
    is_known |= *heard == Heard::First;
    // Nobody keeps early data of a connection that has not begun. It comes again later.
    if is_known && !is_finished {
      missing.retain(|part| part != heard);
      is_whole_before = missing.is_empty();
    }
    let is_early = is_whole_before && method == "GET";
    let got = Got {
      name: 0,
      is_early: true,
      is_before: true,
    };
    if is_early || !is_finished {
      assert_eq!(app.of(0), is_early.then_some(got), "{label}: at {heard:?}");
    }
  }

  // What was lost comes again, and the next one finds new tickets.
  talk(
    (&mut peer, ca),
    server,
    &mut place.now,
    SECOND,
    |server, now| app.run(server, now),
  );
  let is_early = is_whole_before && method == "GET";
  let got = Got {
    name: 0,
    is_early,
    is_before: is_early,
  };
  assert_eq!(app.of(0), Some(got), "{label}");
  peer.close_app(place.now, Code::NO_ERROR.get());
  let now = &mut place.now;
  talk((&mut peer, ca), server, now, SECOND, |server, now| {
    app.run(server, now);
  });
  is_early
}

// ============================================================================
// 5. replayed, and a_copy_that_is_faster
// ============================================================================

/// Somebody records the first flight of a client and sends it again, ten times, from its address
/// and from others: to the same server, to another shard of it, and to one that has begun anew with
/// the same secret. The application sees the request once.
#[test]
fn replayed() {
  let mut place = Place::new();
  let config = place.server_config(EarlyData::SafeOnly);
  let mut server = place.shard(&config, 0);
  let mut other_shard = place.shard(&config, 1);
  place.get_tickets(&mut server);

  let (mut client, conn, ca) = place.dial();
  let mut now = place.now;
  let key = start(&mut client, conn, now, ("GET", 1), marked());
  let flight = client.say(now);
  assert!(
    flight
      .iter()
      .any(|(_, datagram)| contains_zero_rtt(datagram))
  );
  let mut app = App::default();
  for (_, datagram) in &flight {
    server.hear(now, ca, datagram);
    app.run(&mut server, now);
  }
  let once = Got {
    name: 1,
    is_early: true,
    is_before: true,
  };
  assert_eq!(app.got, [once]);
  assert!(reads_early(&server));

  let others: Vec<SocketAddr> = (0..5).map(|_| place.address()).collect();
  let from: Vec<SocketAddr> = [ca; 5].into_iter().chain(others).collect();
  let replay = |server: &mut Engine<Server>, app: &mut App, now: Instant| {
    for from in &from {
      for (_, datagram) in &flight {
        server.hear(now, *from, datagram);
        app.run(server, now);
      }
    }
  };
  let mut begun_anew = place.begun_anew();
  replay(&mut server, &mut app, now);
  for server in [&mut other_shard, &mut begun_anew] {
    replay(server, &mut app, now);
    assert!(!server.say(now).is_empty(), "it has begun a handshake");
    assert!(!reads_early(server));
  }
  assert_eq!(app.got, [once]);

  // The one who has sent it first goes on, and has the answer.
  talk(
    (&mut client, ca),
    &mut server,
    &mut now,
    SECOND,
    |server, now| app.run(server, now),
  );
  let answer = client.take_response(key).expect("an answer");
  assert_eq!(answer.head().status(), answer_of(1));

  // Also when the connection is long gone. Each time a new one begins, whose handshake never ends.
  client.abort(now, conn, Code::NO_ERROR);
  let each = |server: &mut Engine<Server>, _| while server.poll_event().is_some() {};
  talk((&mut client, ca), &mut server, &mut now, SECOND, each);
  for server in [&mut server, &mut other_shard, &mut begun_anew] {
    app.run_out(server, &mut now);
    for _ in 0..10 {
      replay(server, &mut app, now);
      assert!(!reads_early(server));
      app.run_out(server, &mut now);
    }
  }
  assert_eq!(app.got, [once]);
}

/// A copy of the first flight comes to another shard before the original comes to its own. The copy
/// is taken, and the original refused. Its client sends the request once more, behind the
/// handshake: the application sees it twice, once early and once not, and never three times.
#[test]
fn a_copy_that_is_faster() {
  let mut place = Place::new();
  let config = place.server_config(EarlyData::SafeOnly);
  let mut server = place.shard(&config, 0);
  let mut other_shard = place.shard(&config, 1);
  place.get_tickets(&mut server);

  let (mut client, conn, ca) = place.dial();
  let mut now = place.now;
  let key = start(&mut client, conn, now, ("GET", 1), marked());
  let flight = client.say(now);
  let thief = place.address();
  let mut app = App::default();
  for (_, datagram) in &flight {
    other_shard.hear(now, thief, datagram);
    app.run(&mut other_shard, now);
  }
  let copy = Got {
    name: 1,
    is_early: true,
    is_before: true,
  };
  assert_eq!(app.got, [copy]);

  for (_, datagram) in &flight {
    server.hear(now, ca, datagram);
    app.run(&mut server, now);
  }
  let mut go_on = |client: &mut Engine<Client>, app: &mut App, now: &mut Instant| {
    talk((client, ca), &mut server, now, SECOND, |server, now| {
      app.run(server, now);
    });
  };
  go_on(&mut client, &mut app, &mut now);
  assert!(client.is_open(conn));
  assert_eq!(app.got, [copy], "the original was not taken");
  assert_eq!(
    failure(&mut client, key),
    (ErrorKind::Connect, RetryClass::Unknown),
    "somebody may have acted on it"
  );

  let settings = RequestSettings::default();
  let again = start(&mut client, conn, now, ("GET", 1), settings);
  go_on(&mut client, &mut app, &mut now);
  let original = Got {
    name: 1,
    is_early: false,
    is_before: false,
  };
  assert_eq!(app.got, [copy, original]);
  let answer = client.take_response(again).expect("an answer");
  assert_eq!(answer.head().status(), answer_of(1));

  for from in [thief, ca] {
    for (_, datagram) in &flight {
      other_shard.hear(now, from, datagram);
      app.run(&mut other_shard, now);
    }
  }
  app.run_out(&mut other_shard, &mut now);
  assert_eq!(app.got, [copy, original]);
}

/// The first flight comes from two addresses: somebody's copy of one datagram overtakes it, or the
/// client's own address changes behind one. While the handshake goes on the address of the first
/// packet counts alone. So nothing comes out of the other datagrams, and nobody slips in between.
/// If the client is not at that address its handshake never ends, and its requests fail as ones
/// that may have been done.
#[test]
fn a_flight_from_two_addresses() {
  let mut place = Place::new();
  let mut server = place.server(EarlyData::SafeOnly);
  let mut rounds = 0;
  for is_copy in [true, false] {
    for at in 0.. {
      place.get_tickets(&mut server);
      let (mut client, conn, ca) = place.dial();
      let mut now = place.now;
      // Enough of them for several datagrams.
      let keys: Vec<(usize, StreamKey)> = (0..120)
        .map(|name| (name, start(&mut client, conn, now, ("GET", name), marked())))
        .collect();
      let flight = client.say(now);
      if at == flight.len() {
        break;
      }
      rounds += 1;
      let label = format!("copy: {is_copy}, datagram {at}");
      let other = place.address();
      let mut heard = Vec::new();
      for (i, (_, datagram)) in flight.iter().enumerate() {
        if is_copy && i == at {
          heard.push((other, datagram));
        }
        let is_moved = is_copy || i >= at;
        heard.push((if is_moved { ca } else { other }, datagram));
      }

      let first = heard[0].0;
      let mut app = App::default();
      for (from, datagram) in heard {
        let had = app.got.len();
        server.hear(now, from, datagram);
        app.run(&mut server, now);
        assert!(from == first || app.got.len() == had, "{label}");
      }
      let had = app.got.len();
      let each = |server: &mut Engine<Server>, now| app.run(server, now);
      talk((&mut client, ca), &mut server, &mut now, 11 * SECOND, each);
      assert_eq!(client.is_open(conn), first == ca, "{label}");
      for (name, key) in keys {
        let once = Got {
          name,
          is_early: true,
          is_before: true,
        };
        let got = app.of(name);
        if first == ca {
          assert_eq!(got, Some(once), "{label}");
          let answer = client.take_response(key).expect(&label);
          assert_eq!(answer.head().status(), answer_of(name), "{label}");
        } else {
          assert!(got.is_none_or(|got| got == once), "{label}");
          let gave_up = (ErrorKind::Timeout(Phase::Connect), RetryClass::Unknown);
          assert_eq!(failure(&mut client, key), gave_up, "{label}");
        }
      }
      assert!(first == ca || app.got.len() == had, "{label}");
      client.abort(now, conn, Code::NO_ERROR);
      talk((&mut client, ca), &mut server, &mut now, SECOND, |_, _| {});
      place.now = now;
    }
  }
  assert!(rounds >= 8, "{rounds}");
  App::default().run_out(&mut server, &mut place.now);
  assert_eq!(server.stats().panics(), 0);
}

// ============================================================================
// 6. numbers_begin_again
// ============================================================================

/// The server refuses early data. The requests that were in it fail, and those that wait go out on
/// the numbers that the others had. The old ones are released only then, and take none of them
/// along.
#[test]
fn numbers_begin_again() {
  let mut place = Place::new();
  let mut first = place.server(EarlyData::SafeOnly);
  place.get_tickets(&mut first);
  let mut server = place.begun_anew();

  let (mut client, conn, ca) = place.dial();
  let mut now = place.now;
  let early: Vec<StreamKey> = (0..5)
    .map(|name| start(&mut client, conn, now, ("GET", name), marked()))
    .collect();
  let waiting: Vec<StreamKey> = (5..8)
    .map(|name| {
      start(
        &mut client,
        conn,
        now,
        ("GET", name),
        RequestSettings::default(),
      )
    })
    .collect();
  let flight = client.say(now);
  let numbers = |client: &Engine<Client>, keys: &[StreamKey]| -> Vec<Option<u64>> {
    keys.iter().map(|key| stream_of(client, *key)).collect()
  };
  let first_five = [Some(0), Some(4), Some(8), Some(12), Some(16)];
  assert_eq!(numbers(&client, &early), first_five);
  assert_eq!(numbers(&client, &waiting), [None; 3]);

  let mut app = App::default();
  for (_, datagram) in &flight {
    server.hear(now, ca, datagram);
    app.run(&mut server, now);
  }
  for (_, datagram) in server.say(now) {
    client.hear(now, server_addr(), &datagram);
  }
  let second_flight = client.say(now);
  assert!(client.is_open(conn));
  assert_eq!(numbers(&client, &waiting), [Some(0), Some(4), Some(8)]);
  for key in &early {
    let failed = failure(&mut client, *key);
    assert_eq!(failed, (ErrorKind::Connect, RetryClass::Unknown));
    client.release(now, *key);
  }

  for (_, datagram) in &second_flight {
    server.hear(now, ca, datagram);
    app.run(&mut server, now);
  }
  talk(
    (&mut client, ca),
    &mut server,
    &mut now,
    SECOND,
    |server, now| app.run(server, now),
  );
  for name in 0..8 {
    let got = Got {
      name,
      is_early: false,
      is_before: false,
    };
    assert_eq!(app.of(name), (name >= 5).then_some(got), "{name}");
  }
  for (name, key) in (5..8).zip(&waiting) {
    let answer = client.take_response(*key).expect("an answer");
    assert_eq!(answer.head().status(), answer_of(name));
    client.release(now, *key);
  }
  assert_eq!(client.stats().streams(), 0);
}

// ============================================================================
// 7. an_attempt_that_ends
// ============================================================================

/// A client that knows a server from a connection before must not clear the QUIC bit before that
/// has said again that it may (RFC 9287 section 3.1). A strict server would drop such a packet, and
/// the client would lose a second.
#[test]
fn the_quic_bit_is_set() {
  let mut place = Place::new();
  let mut server = place.server(EarlyData::SafeOnly);
  for _ in 0..20 {
    place.get_tickets(&mut server);
    let (mut client, conn, _) = place.dial();
    start(&mut client, conn, place.now, ("GET", 1), marked());
    let flight = client.say(place.now);
    assert!(client.takes_early(conn) && !flight.is_empty());
    for (_, datagram) in &flight {
      assert_ne!(datagram[0] & 0x40, 0, "{:#04x}", datagram[0]);
    }
  }
}

/// The attempt ends before its handshake does. What has left may have been done. What has not left
/// has not.
#[test]
fn an_attempt_that_ends() {
  type End = fn(&mut Engine<Client>, ConnId, &mut Instant);
  let ends: [(&str, End, ErrorKind); 4] = [
    (
      "a clock",
      |client, conn, now| {
        while client.takes_early(conn) {
          let _ = client.say(*now);
          *now = client.next().unwrap().max(*now);
          client.wake(*now);
        }
      },
      ErrorKind::Timeout(Phase::Connect),
    ),
    (
      "a closed port",
      |client, _, now| client.handle_unreachable(*now, server_addr(), Unreachable::Icmp),
      ErrorKind::Connect,
    ),
    (
      "a shutdown",
      |client, conn, now| client.shutdown(*now, conn),
      ErrorKind::ShutDown,
    ),
    (
      "an abort",
      |client, conn, now| client.abort(*now, conn, Code::NO_ERROR),
      ErrorKind::Closed,
    ),
  ];
  for (why, end, kind) in ends {
    let mut place = Place::new();
    let mut server = place.server(EarlyData::SafeOnly);
    place.get_tickets(&mut server);
    let (mut client, conn, _) = place.dial();
    let mut now = place.now;
    let has_left = start(&mut client, conn, now, ("GET", 1), marked());
    let waits = start(&mut client, conn, now, ("POST", 2), marked());
    assert!(!client.say(now).is_empty());
    end(&mut client, conn, &mut now);
    assert!(!client.takes_early(conn), "{why}");
    for (what, key, class) in [
      ("has left", has_left, RetryClass::Unknown),
      ("waits", waits, RetryClass::Unprocessed),
    ] {
      assert_eq!(failure(&mut client, key), (kind, class), "{why}: {what}");
    }
  }
}

// ============================================================================
// 8. off_means_off
// ============================================================================

/// Without one of the two options, or without a ticket, no early data leaves. What comes with an
/// older ticket to a server that takes none any more is not read.
#[test]
fn off_means_off() {
  // The client's option, the server's, whether there is a ticket.
  for (client_takes, server_takes, has_ticket) in [
    (true, true, true),
    (false, true, true),
    (true, false, true),
    (true, true, false),
  ] {
    let label = format!("client {client_takes}, server {server_takes}, ticket {has_ticket}");
    let is_on = client_takes && server_takes && has_ticket;
    let mut place = Place::new();
    let mut server = place.server(if server_takes {
      EarlyData::SafeOnly
    } else {
      EarlyData::Refuse
    });
    if has_ticket {
      place.get_tickets(&mut server);
    }
    let mut client = place.client(client_takes);
    let ca = place.address();
    let mut now = place.now;
    let conn = client.connect(now, server_addr(), SERVER_NAME).unwrap();
    assert_eq!(client.takes_early(conn), is_on, "{label}");
    let key = start(&mut client, conn, now, ("GET", 1), marked());
    let flight = client.say(now);
    let mut datagrams = flight.iter();
    let has_early = datagrams.any(|(_, datagram)| contains_zero_rtt(datagram));
    assert_eq!(has_early, is_on, "{label}");

    let mut app = App::default();
    for (_, datagram) in &flight {
      server.hear(now, ca, datagram);
      app.run(&mut server, now);
    }
    assert_eq!(app.got.len(), usize::from(is_on), "{label}");
    talk(
      (&mut client, ca),
      &mut server,
      &mut now,
      SECOND,
      |server, now| app.run(server, now),
    );
    let got = Got {
      name: 1,
      is_early: is_on,
      is_before: is_on,
    };
    assert_eq!(app.of(1), Some(got), "{label}");
    let info = client.info(conn).unwrap();
    let is_resumed = info.tls(false).unwrap().is_resumed();
    assert_eq!(is_resumed, has_ticket, "{label}");
    assert!(client.take_response(key).is_some(), "{label}");
  }

  // An older ticket.
  let mut place = Place::new();
  let mut server = place.server(EarlyData::SafeOnly);
  place.get_tickets(&mut server);
  let mut server = place.server(EarlyData::Refuse);
  let (mut client, conn, ca) = place.dial();
  let mut now = place.now;
  let key = start(&mut client, conn, now, ("GET", 1), marked());
  let flight = client.say(now);
  assert!(
    flight
      .iter()
      .any(|(_, datagram)| contains_zero_rtt(datagram))
  );
  let mut app = App::default();
  for (_, datagram) in &flight {
    server.hear(now, ca, datagram);
    app.run(&mut server, now);
  }
  assert_eq!(server.stats().streams(), 0, "nothing of it was read");
  talk(
    (&mut client, ca),
    &mut server,
    &mut now,
    SECOND,
    |server, now| app.run(server, now),
  );
  assert!(client.is_open(conn));
  assert!(app.got.is_empty(), "{:?}", app.got);
  let failed = failure(&mut client, key);
  assert_eq!(failed, (ErrorKind::Connect, RetryClass::Unknown));

  // A memory that forgets.
  place.certs.server.session_storage = Arc::new(NoServerSessionStorage {});
  let options =
    |what| ServerOptions::new(Arc::new(place.certs.server.clone())).with_early_data(what);
  let refused = ServerConfig::new(options(EarlyData::SafeOnly)).unwrap_err();
  assert_eq!(refused.option(), "early_data");
  assert!(ServerConfig::new(options(EarlyData::Refuse)).is_ok());
}
