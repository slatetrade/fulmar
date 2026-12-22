//! The two ends of a connection in memory, for the integration tests.

// Each test binary compiles this module, and uses a part of it.
#![allow(dead_code)]

pub mod failing;

use fulmar_tls::{
  RecordIo, RecordIoError, RxBuf, RxEvent, Sealed, VecRx,
  harness::peer,
  rustls::{
    ClientConfig, Connection, Error, ServerConfig, ServerSide, SupportedCipherSuite, Tcp,
    crypto::{CryptoProvider, cipher::OutboundPlain},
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

/// A server of plain rustls.
pub struct Server {
  pub conn: Connection<ServerSide, Tcp>,
  input: Vec<u8>,
  /// The application data that it received.
  pub plaintext: Vec<u8>,
}

impl Server {
  pub fn new(config: ServerConfig) -> Self {
    Self {
      conn: Connection::<ServerSide, Tcp>::new(Arc::new(config)).unwrap(),
      input: Vec::new(),
      plaintext: Vec::new(),
    }
  }

  /// Receives `bytes`, and returns the answer.
  pub fn read(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    self.input.extend_from_slice(bytes);
    peer::pump(&mut self.conn, &mut self.input, &mut self.plaintext)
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

/// A client under test, with the window and the output that a driver has.
pub struct Client {
  pub io: RecordIo,
  pub rx: VecRx,
  pub out: Vec<u8>,
  /// The application data that it received.
  pub plaintext: Vec<u8>,
}

impl Client {
  pub fn new(config: ClientConfig) -> Self {
    Self::with_alpn(config, None)
  }

  pub fn with_alpn(config: ClientConfig, alpn: Option<&[&[u8]]>) -> Self {
    let mut out = Vec::new();
    let io = RecordIo::client(&Arc::new(config), peer::server_name(), alpn, &mut out).unwrap();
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

/// Completes the handshake, and returns the client's events.
pub fn connect(client: &mut Client, server: &mut Server) -> Vec<RxEvent> {
  let mut events = Vec::new();
  for _ in 0..2 {
    let answer = server.read(&client.send()).unwrap();
    events.extend(client.read(&answer).unwrap());
  }
  assert!(!client.io.is_handshaking());
  assert!(!server.conn.is_handshaking());
  events
}

/// A client and a server that have completed a handshake.
pub fn connected(client: ClientConfig, server: ServerConfig) -> (Client, Server) {
  let mut client = Client::new(client);
  let mut server = Server::new(server);
  connect(&mut client, &mut server);
  (client, server)
}

/// The same, over `provider` alone.
pub fn connected_over(provider: &CryptoProvider) -> (Client, Server) {
  connected(
    peer::client_config(provider.clone()).unwrap(),
    peer::server_config(provider.clone(), &[64]).unwrap(),
  )
}
