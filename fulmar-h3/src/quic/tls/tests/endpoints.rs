//! Two bare endpoints of quinn-proto in memory, over a link that loses nothing and
//! takes no time.

use super::{
  super::*,
  configs::{Configs, NAME},
};
use crate::engine::keys::Secret;
use core::time::Duration;
use quinn_proto::{
  Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
  Event,
};
use std::{net::SocketAddr, time::Instant};

/// What a server accepts a connection with.
type Accepting = (Arc<ServerTls>, quinn_proto::ServerConfig);

/// One endpoint, with one connection at most.
pub(super) struct Party {
  endpoint: Endpoint,
  accepting: Option<Accepting>,
  attempt: Option<Arc<ServerAttempt>>,
  address: SocketAddr,
  handle: Option<ConnectionHandle>,
  conn: Option<Connection>,
  pub(super) events: Vec<Event>,
  /// Why the endpoint did not take the connection.
  pub(super) refused: Option<ConnectionError>,
}

impl Party {
  fn new(address: &str, config: EndpointConfig, accepting: Option<Accepting>) -> Self {
    let server = accepting
      .as_ref()
      .map(|(_, config)| Arc::new(config.clone()));
    Self {
      endpoint: Endpoint::new(Arc::new(config), server, false, None),
      accepting,
      attempt: None,
      address: address.parse().unwrap(),
      handle: None,
      conn: None,
      events: Vec::new(),
      refused: None,
    }
  }

  pub(super) fn conn(&mut self) -> &mut Connection {
    self.conn.as_mut().unwrap()
  }

  /// Why TLS has ended the connection that was accepted.
  pub(super) fn take_failure(&self) -> Option<rustls::Error> {
    self.attempt.as_ref().unwrap().take_failure()
  }

  pub(super) fn is_connected(&self) -> bool {
    let connected = |event: &Event| matches!(event, Event::Connected);
    self.events.iter().any(connected)
  }

  /// Takes `datagram`, and returns what the endpoint itself says to it.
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
      DatagramEvent::NewConnection(incoming) => {
        let (tls, config) = self.accepting.as_ref().unwrap();
        let attempt = tls.attempt();
        let mut config = config.clone();
        config.crypto = attempt.clone();
        self.attempt = Some(attempt);
        let config = Some(Arc::new(config));
        match self.endpoint.accept(incoming, now, &mut answer, config) {
          Ok((handle, conn)) => {
            self.handle = Some(handle);
            self.conn = Some(conn);
            None
          }
          Err(error) => {
            self.refused = Some(error.cause);
            error.response.map(|_| answer)
          }
        }
      }
      DatagramEvent::Response(_) => Some(answer),
    }
  }

  /// All that the connection wants to send now.
  fn transmit(&mut self, now: Instant) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let (Some(handle), Some(conn)) = (self.handle, self.conn.as_mut()) else {
      return datagrams;
    };
    if conn.poll_timeout().is_some_and(|at| at <= now) {
      conn.handle_timeout(now);
    }
    loop {
      while let Some(event) = conn.poll_endpoint_events() {
        if let Some(event) = self.endpoint.handle_event(handle, event) {
          conn.handle_event(event);
        }
      }
      let mut datagram = Vec::with_capacity(1_500);
      if conn.poll_transmit(now, 1, &mut datagram).is_none() {
        break;
      }
      datagrams.push(datagram);
    }
    self.events.extend(core::iter::from_fn(|| conn.poll()));
    datagrams
  }

  /// Gives `to` what this side has to say. `false`: nothing.
  fn talk(&mut self, to: &mut Self, now: Instant) -> bool {
    let datagrams = self.transmit(now);
    for datagram in &datagrams {
      if let Some(answer) = to.receive(now, self.address, datagram) {
        self.receive(now, to.address, &answer);
      }
    }
    !datagrams.is_empty()
  }
}

pub(super) struct Endpoints {
  now: Instant,
  pub(super) client: Party,
  pub(super) server: Party,
}

impl Endpoints {
  /// `change` can change the server's side of quinn-proto.
  pub(super) fn new(
    configs: &Configs,
    change: impl FnOnce(&mut quinn_proto::ServerConfig),
  ) -> Self {
    let tls = ServerTls::new(Arc::new(configs.server.clone())).unwrap();
    let endpoint = || {
      let secret = Secret::random(tls.random()).unwrap();
      let mut config = EndpointConfig::new(Arc::new(ResetKey::new(&secret, tls.hkdf())));
      config.supported_versions(vec![1]);
      config
    };
    let (client, server) = (endpoint(), endpoint());
    let mut config = quinn_proto::ServerConfig::with_crypto(tls.clone());
    change(&mut config);
    Self {
      now: Instant::now(),
      client: Party::new("192.0.2.1:50000", client, None),
      server: Party::new("192.0.2.2:443", server, Some((tls, config))),
    }
  }

  /// Begins to connect to `name`.
  pub(super) fn connect(
    &mut self,
    attempt: Arc<ClientAttempt>,
    name: &str,
  ) -> Result<(), ConnectError> {
    let config = quinn_proto::ClientConfig::new(attempt);
    let party = &mut self.client;
    let (handle, conn) = party
      .endpoint
      .connect(self.now, config, self.server.address, name)?;
    party.handle = Some(handle);
    party.conn = Some(conn);
    Ok(())
  }

  /// Lets both talk until neither has had anything to say for three seconds. A lost
  /// packet comes again before that.
  pub(super) fn drive(&mut self) {
    let mut last = self.now;
    loop {
      let asked = self.client.talk(&mut self.server, self.now);
      let answered = self.server.talk(&mut self.client, self.now);
      if asked || answered {
        last = self.now;
        continue;
      }
      let next = [&mut self.client, &mut self.server]
        .into_iter()
        .filter_map(|party| party.conn.as_mut()?.poll_timeout())
        .min();
      match next {
        Some(at) if at <= last + Duration::from_secs(3) => self.now = self.now.max(at),
        _ => return,
      }
    }
  }

  /// Two endpoints whose handshake is over.
  pub(super) fn connected(
    configs: &Configs,
    change: impl FnOnce(&mut quinn_proto::ServerConfig),
  ) -> Self {
    let mut endpoints = Self::new(configs, change);
    let client = ClientTls::new(Arc::new(configs.client.clone())).unwrap();
    endpoints.connect(client.attempt(), NAME).unwrap();
    endpoints.drive();
    for party in [&endpoints.client, &endpoints.server] {
      assert!(party.is_connected(), "{:?}", party.events);
    }
    endpoints
  }

  /// Sends `data` from the client on a stream of its own, and returns what comes out.
  pub(super) fn send(&mut self, data: &[u8]) -> Vec<u8> {
    let conn = self.client.conn();
    let id = conn.streams().open(Dir::Uni).unwrap();
    assert_eq!(conn.send_stream(id).write(data).unwrap(), data.len());
    conn.send_stream(id).finish().unwrap();
    self.drive();

    let conn = self.server.conn();
    assert_eq!(conn.streams().accept(Dir::Uni), Some(id));
    let mut stream = conn.recv_stream(id);
    let mut chunks = stream.read(true).unwrap();
    let mut read = Vec::new();
    while let Some(chunk) = chunks.next(usize::MAX).unwrap() {
      read.extend_from_slice(&chunk.bytes);
    }
    let _ = chunks.finalize();
    read
  }
}
