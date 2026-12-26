//! One side of a handshake without QUIC around it.
//!
//! It asks its session as quinn-proto 0.11.19 does, in `Connection::{new, init_0rtt,
//! read_crypto, write_crypto, upgrade_crypto, process_early_payload,
//! process_decrypted_packet, update_keys}`. **Where quinn-proto panics, it panics too,**
//! so each run of it is a test of what quinn-proto takes for granted.

use super::super::*;
use quinn_proto::crypto::Keys;

/// The levels of CRYPTO data: quinn-proto's `SpaceId`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Level {
  Initial,
  Handshake,
  Data,
}

pub(super) const LEVELS: [Level; 3] = [Level::Initial, Level::Handshake, Level::Data];

/// The first destination connection ID.
pub(super) const CID: [u8; 8] = [8, 7, 6, 5, 4, 3, 2, 1];

pub(super) struct Driver {
  pub(super) session: Session,
  /// `Connection::highest_space`.
  highest: Level,
  /// `State::Established`.
  pub(super) established: bool,
  /// What has been written for each level, and nobody has taken yet.
  out: [Vec<u8>; 3],
  pub(super) keys: [Option<Keys>; 3],
  /// `Connection::next_crypto`.
  next: Option<KeyPair<Box<dyn crypto::PacketKey>>>,
  /// `Connection::zero_rtt_crypto`.
  pub(super) early: Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)>,
  /// What `early_data_accepted` said at the end of the handshake, if there were keys.
  pub(super) accepted: Option<bool>,
  /// How often `read_handshake` has said that the handshake data is there.
  pub(super) ready: usize,
}

impl Driver {
  pub(super) fn new(session: Session) -> Self {
    let initial = session.initial_keys(&ConnectionId::new(&CID), session.side);
    let mut driver = Self {
      session,
      highest: Level::Initial,
      established: false,
      out: Default::default(),
      keys: [Some(initial), None, None],
      next: None,
      early: None,
      accepted: None,
      ready: 0,
    };
    if driver.session.side.is_client() {
      driver.write_crypto();
      driver.init_0rtt();
    }
    driver
  }

  fn init_0rtt(&mut self) {
    let Some(keys) = self.session.early_crypto() else {
      return;
    };
    if self.session.side.is_client() {
      self
        .session
        .transport_parameters()
        .unwrap()
        .expect("crypto layer didn't supply transport parameters with ticket");
    }
    self.early = Some(keys);
  }

  /// One packet of `level` with a CRYPTO frame for each of `frames`, whose octets follow
  /// each other.
  pub(super) fn packet(&mut self, level: Level, frames: &[&[u8]]) -> Result<(), TransportError> {
    let first = self.highest == Level::Initial;
    for frame in frames {
      self.read_crypto(level, frame)?;
    }
    if level == Level::Data {
      return Ok(());
    }
    self.write_crypto();

    if self.session.side.is_server() && first && self.highest != Level::Initial {
      self.session.transport_parameters()?.unwrap();
      self.init_0rtt();
    }
    if level == Level::Handshake && !self.established && !self.session.is_handshaking() {
      if self.session.side.is_client() {
        self.session.transport_parameters()?.unwrap();
        if self.early.is_some() {
          self.accepted = Some(self.session.early_data_accepted().unwrap());
        }
      }
      self.established = true;
    }
    Ok(())
  }

  fn read_crypto(&mut self, level: Level, frame: &[u8]) -> Result<(), TransportError> {
    let expected = match self.highest {
      _ if self.established => Level::Data,
      Level::Initial => Level::Initial,
      _ => Level::Handshake,
    };
    // quinn-proto refuses another level by itself. No test means that.
    assert_eq!(level, expected);
    if !frame.is_empty() && self.session.read_handshake(frame)? {
      self.ready += 1;
      assert!(self.session.handshake_data().is_some());
    }
    Ok(())
  }

  pub(super) fn write_crypto(&mut self) {
    loop {
      let level = self.highest;
      let mut outgoing = Vec::new();
      if let Some(keys) = self.session.write_handshake(&mut outgoing) {
        match level {
          Level::Initial => self.upgrade(Level::Handshake, keys),
          Level::Handshake => self.upgrade(Level::Data, keys),
          Level::Data => unreachable!("got updated secrets during 1-RTT"),
        }
      }
      if outgoing.is_empty() {
        if level == self.highest {
          break;
        }
        continue;
      }
      self.out[level as usize].extend(outgoing);
    }
  }

  fn upgrade(&mut self, level: Level, keys: Keys) {
    if level == Level::Data {
      self.next = Some(
        self
          .session
          .next_1rtt_keys()
          .expect("handshake should be complete"),
      );
    }
    assert!(self.keys[level as usize].is_none());
    self.keys[level as usize] = Some(keys);
    self.highest = level;
  }

  /// `Connection::update_keys`.
  pub(super) fn update_keys(&mut self) {
    let new = self
      .session
      .next_1rtt_keys()
      .expect("only called for `Data` packets");
    let next = self.next.replace(new).unwrap();
    self.keys[Level::Data as usize].as_mut().unwrap().packet = next;
  }

  pub(super) fn take(&mut self, level: Level) -> Vec<u8> {
    core::mem::take(&mut self.out[level as usize])
  }

  pub(super) fn data(&self) -> HandshakeData {
    let data = self.session.handshake_data().unwrap();
    *data.downcast().unwrap()
  }
}

/// Puts a flight into packets for one of the sides.
type Deliver<'a> = dyn FnMut(&mut Driver, Level, &[u8]) -> Result<(), TransportError> + 'a;

/// Gives each side what the other one has written, until neither has anything to say.
pub(super) fn shake_with(
  client: &mut Driver,
  server: &mut Driver,
  deliver: &mut Deliver<'_>,
) -> Result<(), (Side, TransportError)> {
  loop {
    let mut silent = true;
    for level in LEVELS {
      let flight = client.take(level);
      if !flight.is_empty() {
        silent = false;
        deliver(server, level, &flight).map_err(|error| (Side::Server, error))?;
      }
    }
    for level in LEVELS {
      let flight = server.take(level);
      if !flight.is_empty() {
        silent = false;
        deliver(client, level, &flight).map_err(|error| (Side::Client, error))?;
      }
    }
    if silent {
      return Ok(());
    }
  }
}

/// The same, with each flight in one packet.
pub(super) fn shake(
  client: &mut Driver,
  server: &mut Driver,
) -> Result<(), (Side, TransportError)> {
  shake_with(client, server, &mut |side, level, flight| {
    side.packet(level, &[flight])
  })
}

/// Seals a packet on one side and opens it on the other one, headers and all.
pub(super) fn assert_opens(sender: &Keys, receiver: &Keys, number: u32) {
  let plaintext = b"what has to arrive";
  // A short header with a connection ID of 8 octets and a packet number of 4.
  let mut header = vec![0x43];
  header.extend_from_slice(&CID);
  header.extend_from_slice(&number.to_be_bytes());
  let mut packet = header.clone();
  packet.extend_from_slice(plaintext);
  packet.resize(packet.len() + sender.packet.local.tag_len(), 0);

  sender
    .packet
    .local
    .encrypt(number.into(), &mut packet, header.len());
  sender.header.local.encrypt(9, &mut packet);
  assert_ne!(packet[..header.len()], header);
  assert!(!packet.windows(8).any(|octets| octets == &plaintext[..8]));

  receiver.header.remote.decrypt(9, &mut packet);
  assert_eq!(packet[..header.len()], header);
  let mut payload = BytesMut::from(&packet[header.len()..]);
  receiver
    .packet
    .remote
    .decrypt(number.into(), &header, &mut payload)
    .unwrap();
  assert_eq!(payload, plaintext.as_slice());
}

/// Both sides have the same keys at every level, and go on with the same ones.
pub(super) fn assert_same_keys(one: &mut Driver, other: &mut Driver) {
  for level in LEVELS {
    let one = one.keys[level as usize].as_ref().unwrap();
    let other = other.keys[level as usize].as_ref().unwrap();
    assert_opens(one, other, 1);
    assert_opens(other, one, 1);
  }
  for number in 2..5 {
    one.update_keys();
    other.update_keys();
    let one = one.keys[2].as_ref().unwrap();
    let other = other.keys[2].as_ref().unwrap();
    assert_opens(one, other, number);
    assert_opens(other, one, number);
  }
}

/// The first message of `flight`, and what comes behind it.
pub(super) fn split_message(flight: &[u8]) -> (&[u8], &[u8]) {
  let len = u32::from_be_bytes([0, flight[1], flight[2], flight[3]]);
  flight.split_at(4 + len as usize)
}
