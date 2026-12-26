//! Two endpoints of quinn-proto, and a link between them with a clock of its own.

use bytes::BytesMut;
use quinn_proto::{
  ClientConfig, Connection, ConnectionError, ConnectionHandle, DatagramEvent, Endpoint,
  EndpointConfig, Event, ServerConfig, Side,
};
use std::{
  collections::VecDeque,
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant},
};

/// How long a datagram needs for its way.
pub const LATENCY: Duration = Duration::from_millis(5);

/// What happens to datagrams on their way. It is the same in each run.
pub struct Weather(u64);

impl Weather {
  pub fn new(seed: u64) -> Self {
    Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
  }

  /// Marsaglia's xorshift.
  fn one_in(&mut self, n: u64) -> bool {
    self.0 ^= self.0 << 13;
    self.0 ^= self.0 >> 7;
    self.0 ^= self.0 << 17;
    self.0.is_multiple_of(n)
  }
}

/// One endpoint, with one connection at most.
pub struct Party {
  endpoint: Endpoint,
  address: SocketAddr,
  conn: Option<(ConnectionHandle, Connection)>,
  /// Datagrams on their way to it, with the moment of their arrival.
  inbox: VecDeque<(Instant, Vec<u8>)>,
  /// It wants to see the client's address proven first.
  pub retries: bool,
  /// How many datagrams its connection has sent.
  pub sent: u64,
  /// How often it was told that the handshake data is there.
  pub ready: usize,
  pub connected: Option<Instant>,
  pub lost: Option<ConnectionError>,
}

impl Party {
  fn new(address: &str, server: Option<Arc<ServerConfig>>) -> Self {
    let config = Arc::new(EndpointConfig::default());
    Self {
      endpoint: Endpoint::new(config, server, false, None),
      address: address.parse().unwrap(),
      conn: None,
      inbox: VecDeque::new(),
      retries: false,
      sent: 0,
      ready: 0,
      connected: None,
      lost: None,
    }
  }

  /// # Panics
  ///
  /// If it has none.
  pub fn conn(&mut self) -> &mut Connection {
    &mut self.conn.as_mut().unwrap().1
  }

  /// Takes a datagram, and returns what the endpoint itself says to it.
  fn receive(&mut self, now: Instant, from: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
    let mut answer = Vec::new();
    let data = BytesMut::from(datagram);
    let event = self
      .endpoint
      .handle(now, from, None, None, data, &mut answer)?;
    match event {
      DatagramEvent::ConnectionEvent(_, event) => {
        self.conn().handle_event(event);
        None
      }
      DatagramEvent::Response(_) => Some(answer),
      DatagramEvent::NewConnection(incoming) => {
        if self.retries && !incoming.remote_address_validated() {
          assert!(self.endpoint.retry(incoming, &mut answer).is_ok());
          return Some(answer);
        }
        match self.endpoint.accept(incoming, now, &mut answer, None) {
          Ok(conn) => {
            self.conn = Some(conn);
            None
          }
          Err(error) => {
            self.lost = Some(error.cause);
            error.response.map(|_| answer)
          }
        }
      }
    }
  }

  /// All that the connection wants to send now.
  fn transmit(&mut self, now: Instant) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let Some((handle, conn)) = &mut self.conn else {
      return datagrams;
    };
    if conn.poll_timeout().is_some_and(|at| at <= now) {
      conn.handle_timeout(now);
    }
    let mut batch = Vec::new();
    loop {
      while let Some(event) = conn.poll_endpoint_events() {
        if let Some(event) = self.endpoint.handle_event(*handle, event) {
          conn.handle_event(event);
        }
      }
      batch.clear();
      let Some(transmit) = conn.poll_transmit(now, 10, &mut batch) else {
        break;
      };
      let size = transmit.segment_size.unwrap_or(transmit.size);
      let segments = batch[..transmit.size].chunks(size);
      datagrams.extend(segments.map(<[u8]>::to_vec));
    }
    while let Some(event) = conn.poll() {
      match event {
        Event::HandshakeDataReady => self.ready += 1,
        Event::Connected => self.connected = Some(now),
        Event::ConnectionLost { reason } => self.lost = Some(reason),
        _ => {}
      }
    }
    self.sent += datagrams.len() as u64;
    datagrams
  }

  /// When it has to do something again by itself.
  fn wakes(&mut self) -> Option<Instant> {
    let arrival = self.inbox.front().map(|(at, _)| *at);
    let timeout = self.conn.as_mut().and_then(|(_, conn)| conn.poll_timeout());
    arrival.into_iter().chain(timeout).min()
  }

  /// Takes what has arrived, and returns what the endpoint itself says to it.
  fn arrivals(&mut self, now: Instant, from: SocketAddr) -> Vec<Vec<u8>> {
    let mut answers = Vec::new();
    while let Some((_, datagram)) = self.inbox.pop_front_if(|(at, _)| *at <= now) {
      answers.extend(self.receive(now, from, &datagram));
    }
    answers
  }
}

pub struct Link {
  pub now: Instant,
  /// When the first datagram went out.
  pub start: Instant,
  pub weather: Option<Weather>,
  pub client: Party,
  pub server: Party,
}

impl Link {
  /// A client that begins to connect to `name`.
  pub fn new(client: ClientConfig, server: ServerConfig, name: &str) -> Self {
    let now = Instant::now();
    let server = Party::new("192.0.2.2:443", Some(Arc::new(server)));
    let mut party = Party::new("192.0.2.1:50000", None);
    let conn = party.endpoint.connect(now, client, server.address, name);
    party.conn = Some(conn.unwrap());
    Self {
      now,
      start: now,
      weather: None,
      client: party,
      server,
    }
  }

  /// Lets both sides say what they have to say, and goes on to the next moment in which
  /// something happens. `false`: there is none before `end`.
  pub fn step(&mut self, end: Instant) -> bool {
    let datagrams = self.client.transmit(self.now);
    self.send(datagrams, Side::Server);
    let datagrams = self.server.transmit(self.now);
    self.send(datagrams, Side::Client);

    let next = [self.client.wakes(), self.server.wakes()];
    let Some(next) = next.into_iter().flatten().min().filter(|at| *at <= end) else {
      return false;
    };
    self.now = self.now.max(next);
    let answers = self.client.arrivals(self.now, self.server.address);
    self.send(answers, Side::Server);
    let answers = self.server.arrivals(self.now, self.client.address);
    self.send(answers, Side::Client);
    true
  }

  /// Goes on until neither side has anything to do for three seconds.
  pub fn settle(&mut self) {
    while self.step(self.now + Duration::from_secs(3)) {}
  }

  fn send(&mut self, datagrams: Vec<Vec<u8>>, to: Side) {
    let inbox = match to {
      Side::Client => &mut self.client.inbox,
      Side::Server => &mut self.server.inbox,
    };
    for datagram in datagrams {
      if let Some(weather) = &mut self.weather
        && weather.one_in(100)
      {
        continue;
      }
      inbox.push_back((self.now + LATENCY, datagram));
      if let Some(weather) = &mut self.weather
        && weather.one_in(50)
        && let [.., (_, one), (_, two)] = inbox.make_contiguous()
      {
        core::mem::swap(one, two);
      }
    }
  }
}
