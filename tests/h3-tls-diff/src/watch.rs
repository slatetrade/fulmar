//! A TLS session that says what it did. It changes nothing.

use quinn_proto::{
  ConnectError, ConnectionId, Side, TransportError,
  crypto::{
    ClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig,
    Session, UnsupportedVersion,
  },
  transport_parameters::TransportParameters,
};
use std::{
  any::Any,
  sync::{Arc, Mutex},
};

/// What the TLS of one side did in one connection.
#[derive(Clone, Debug, Default)]
pub struct Seen {
  /// The types of the handshake messages that it wrote, in their order (RFC 8446
  /// section 4).
  pub messages: Vec<u8>,
  /// How often it was asked for the keys of the next update: when it gave the first ones,
  /// and at each update.
  pub updates: usize,
}

pub type Shared = Arc<Mutex<Seen>>;

pub struct WatchedClient {
  pub config: Arc<dyn ClientConfig>,
  pub seen: Shared,
}

impl ClientConfig for WatchedClient {
  fn start_session(
    self: Arc<Self>,
    version: u32,
    server_name: &str,
    params: &TransportParameters,
  ) -> Result<Box<dyn Session>, ConnectError> {
    let session = self
      .config
      .clone()
      .start_session(version, server_name, params)?;
    let seen = self.seen.clone();
    Ok(Box::new(Watched { session, seen }))
  }
}

pub struct WatchedServer {
  pub config: Arc<dyn ServerConfig>,
  pub seen: Shared,
}

impl ServerConfig for WatchedServer {
  fn initial_keys(&self, version: u32, dst_cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
    self.config.initial_keys(version, dst_cid)
  }

  fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    self.config.retry_tag(version, orig_dst_cid, packet)
  }

  fn start_session(
    self: Arc<Self>,
    version: u32,
    params: &TransportParameters,
  ) -> Box<dyn Session> {
    let session = self.config.clone().start_session(version, params);
    let seen = self.seen.clone();
    Box::new(Watched { session, seen })
  }
}

struct Watched {
  session: Box<dyn Session>,
  seen: Shared,
}

impl Session for Watched {
  fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
    self.session.initial_keys(dst_cid, side)
  }

  fn handshake_data(&self) -> Option<Box<dyn Any>> {
    self.session.handshake_data()
  }

  fn peer_identity(&self) -> Option<Box<dyn Any>> {
    self.session.peer_identity()
  }

  fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
    self.session.early_crypto()
  }

  fn early_data_accepted(&self) -> Option<bool> {
    self.session.early_data_accepted()
  }

  fn is_handshaking(&self) -> bool {
    self.session.is_handshaking()
  }

  fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
    self.session.read_handshake(buf)
  }

  fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
    self.session.transport_parameters()
  }

  fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
    let before = buf.len();
    let keys = self.session.write_handshake(buf);
    let mut messages = &buf[before..];
    while let [kind, a, b, c, ..] = *messages {
      self.seen.lock().unwrap().messages.push(kind);
      let len = u32::from_be_bytes([0, a, b, c]) as usize;
      messages = &messages[4 + len..];
    }
    assert!(messages.is_empty());
    keys
  }

  fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
    self.seen.lock().unwrap().updates += 1;
    self.session.next_1rtt_keys()
  }

  fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
    self.session.is_valid_retry(orig_dst_cid, header, payload)
  }

  fn export_keying_material(
    &self,
    output: &mut [u8],
    label: &[u8],
    context: &[u8],
  ) -> Result<(), ExportKeyingMaterialError> {
    self.session.export_keying_material(output, label, context)
  }
}
