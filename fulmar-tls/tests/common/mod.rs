//! The two ends of a connection in memory, for the integration tests.

// Each test binary compiles this module, and uses a part of it.
#![allow(dead_code)]

pub mod failing;

use fulmar_tls::{
  RecordIo, RecordIoError, RxBuf, RxEvent, Sealed, VecRx,
  harness::peer,
  rustls::{
    ClientConfig, ClientSide, Connection, Error, ServerConfig, ServerSide, SideData,
    SupportedCipherSuite, Tcp,
    crypto::{CryptoProvider, cipher::OutboundPlain},
    pki_types::ServerName,
  },
};
use std::{mem, sync::Arc};

/// The providers that this build has.
// A build has one of the two or both, which `vec!` cannot say.
#[allow(clippy::vec_init_then_push)]
pub fn providers() -> Vec<CryptoProvider> {
  let mut providers = Vec::new();
  #[cfg(feature = "tls-ring")]
  providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
  #[cfg(feature = "tls-aws-lc-rs")]
  providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
  providers
}

/// Every provider of this build, once for each of its cipher suites and with
/// that suite alone.
pub fn suites() -> Vec<(SupportedCipherSuite, CryptoProvider)> {
  let mut suites = Vec::new();
  for provider in providers() {
    for suite in provider.tls13_cipher_suites.iter().copied() {
      let only = CryptoProvider {
        tls13_cipher_suites: vec![suite].into(),
        tls12_cipher_suites: vec![].into(),
        ..provider.clone()
      };
      suites.push((SupportedCipherSuite::Tls13(suite), only));
    }
    for suite in provider.tls12_cipher_suites.iter().copied() {
      let only = CryptoProvider {
        tls13_cipher_suites: vec![].into(),
        tls12_cipher_suites: vec![suite].into(),
        ..provider.clone()
      };
      suites.push((SupportedCipherSuite::Tls12(suite), only));
    }
  }
  suites
}

pub fn is_tls13(suite: SupportedCipherSuite) -> bool {
  matches!(suite, SupportedCipherSuite::Tls13(_))
}

/// Bytes that do not repeat within a record, so that a misplaced one shows.
pub fn data(len: usize) -> Vec<u8> {
  let mut state = len as u32 ^ 0x9e37_79b9;
  (0..len)
    .map(|_| {
      state = state.wrapping_mul(0x0019_660d).wrapping_add(0x3c6e_f35f);
      (state >> 24) as u8
    })
    .collect()
}

/// The records of `wire`, each payload byte in a record of its own.
pub fn one_byte_records(mut wire: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  while let [kind, major, minor, high, low, rest @ ..] = wire {
    let (payload, rest) = rest.split_at(usize::from(u16::from_be_bytes([*high, *low])));
    for byte in payload {
      out.extend_from_slice(&[*kind, *major, *minor, 0, 1, *byte]);
    }
    wire = rest;
  }
  out
}

/// The other side of a connection under test, in plain rustls.
pub struct Peer<S: SideData> {
  pub conn: Connection<S, Tcp>,
  /// What it wrote before it was asked for anything: the hello of a client.
  unsent: Vec<u8>,
  input: Vec<u8>,
  /// The application data that it received.
  pub plaintext: Vec<u8>,
}

pub type Server = Peer<ServerSide>;

impl Peer<ServerSide> {
  pub fn new(config: ServerConfig) -> Self {
    let conn = Connection::<ServerSide, Tcp>::new(Arc::new(config)).unwrap();
    Self::over(conn, Vec::new())
  }
}

impl Peer<ClientSide> {
  pub fn client(config: ClientConfig) -> Self {
    Self::client_of(config, peer::server_name())
  }

  /// A client that asks for the server `name`.
  pub fn client_of(config: ClientConfig, name: ServerName<'static>) -> Self {
    let mut hello = Vec::new();
    let conn = Arc::new(config).connect(name).build(&mut hello).unwrap();
    Self::over(conn, hello)
  }
}

impl<S: SideData> Peer<S> {
  fn over(conn: Connection<S, Tcp>, unsent: Vec<u8>) -> Self {
    Self {
      conn,
      unsent,
      input: Vec::new(),
      plaintext: Vec::new(),
    }
  }

  /// Receives `bytes`, and returns all that it has to say. A client says its hello
  /// when it is read for the first time.
  pub fn read(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    self.input.extend_from_slice(bytes);
    let answer = peer::pump(&mut self.conn, &mut self.input, &mut self.plaintext)?;
    let mut out = mem::take(&mut self.unsent);
    out.extend(answer);
    Ok(out)
  }

  pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    self
      .conn
      .write(OutboundPlain::from(plaintext), &mut out)
      .unwrap();
    out
  }

  pub fn close(&mut self) -> Vec<u8> {
    let mut out = Vec::new();
    self.conn.send_close_notify(&mut out).unwrap();
    out
  }

  pub fn refresh_keys(&mut self) -> Vec<u8> {
    let mut out = Vec::new();
    self.conn.refresh_traffic_keys(&mut out).unwrap();
    out
  }
}

/// The side under test, with the window and the output that a driver has.
pub struct Local {
  pub io: RecordIo,
  pub rx: VecRx,
  pub out: Vec<u8>,
  /// The application data that it received.
  pub plaintext: Vec<u8>,
}

/// The tests that know one side only call it so.
pub type Client = Local;

impl Local {
  /// A client.
  pub fn new(config: ClientConfig) -> Self {
    Self::with_alpn(config, None)
  }

  pub fn server(config: ServerConfig) -> Self {
    Self::over(RecordIo::server(&Arc::new(config)).unwrap(), Vec::new())
  }

  pub fn with_alpn(config: ClientConfig, alpn: Option<&[&[u8]]>) -> Self {
    let mut out = Vec::new();
    let io = RecordIo::client(&Arc::new(config), peer::server_name(), alpn, &mut out).unwrap();
    Self::over(io, out)
  }

  fn over(io: RecordIo, out: Vec<u8>) -> Self {
    Self {
      io,
      rx: VecRx::new(),
      out,
      plaintext: Vec::new(),
    }
  }

  /// Receives `bytes` and processes them, consumes every plaintext, and returns
  /// the events. The last one is the first that asks the driver for something.
  pub fn read(&mut self, bytes: &[u8]) -> Result<Vec<RxEvent>, RecordIoError> {
    self.rx.extend_from_slice(bytes);
    let mut events = Vec::new();
    loop {
      let event = self.io.process(&mut self.rx, &mut self.out)?;
      events.push(event);
      match event {
        RxEvent::Plaintext => self.consume_all(),
        RxEvent::Established => {}
        _ => return Ok(events),
      }
    }
  }

  pub fn consume_all(&mut self) {
    let len = self.io.plaintext_len();
    let plaintext = self.io.plaintext_mut(&mut self.rx);
    assert_eq!(plaintext.len(), len);
    self.plaintext.extend_from_slice(plaintext);
    self.io.consume(&mut self.rx, len).unwrap();
  }

  /// What a driver sends now: all that waits in `out`.
  pub fn send(&mut self) -> Vec<u8> {
    mem::take(&mut self.out)
  }

  /// Seals `plaintext` at the end of `out`, where it waits.
  pub fn seal(&mut self, plaintext: &[&[u8]]) {
    let sealed = self.io.seal(plaintext, &mut self.out).unwrap();
    assert_eq!(sealed, Sealed::Encrypted);
  }

  pub fn seal_and_send(&mut self, plaintext: &[&[u8]]) -> Vec<u8> {
    self.seal(plaintext);
    self.send()
  }

  /// How many bytes the window holds.
  pub fn window_len(&mut self) -> usize {
    self.rx.window().len()
  }
}

/// Completes the handshake, and returns the events of the side under test.
pub fn connect<S: SideData>(local: &mut Local, peer: &mut Peer<S>) -> Vec<RxEvent> {
  let mut events = Vec::new();
  // The third turn is there for a peer that is the client: it speaks first, and
  // hears the last word of the server.
  for _ in 0..3 {
    let answer = peer.read(&local.send()).unwrap();
    events.extend(local.read(&answer).unwrap());
  }
  assert!(!local.io.is_handshaking());
  assert!(!peer.conn.is_handshaking());
  events
}

/// A client under test and its server, which have completed a handshake.
pub fn connected(client: ClientConfig, server: ServerConfig) -> (Local, Server) {
  let mut local = Local::new(client);
  let mut peer = Server::new(server);
  connect(&mut local, &mut peer);
  (local, peer)
}

/// The same, over `provider` alone.
pub fn connected_over(provider: &CryptoProvider) -> (Local, Server) {
  connected(
    peer::client_config(provider.clone()).unwrap(),
    peer::server_config(provider.clone(), &[64]).unwrap(),
  )
}

/// A server under test and its client, which have completed a handshake.
pub fn serving(server: ServerConfig, client: ClientConfig) -> (Local, Peer<ClientSide>) {
  let mut local = Local::server(server);
  let mut peer = Peer::client(client);
  connect(&mut local, &mut peer);
  (local, peer)
}

/// The same, over `provider` alone.
pub fn serving_over(provider: &CryptoProvider) -> (Local, Peer<ClientSide>) {
  serving(
    peer::server_config(provider.clone(), &[64]).unwrap(),
    peer::client_config(provider.clone()).unwrap(),
  )
}
