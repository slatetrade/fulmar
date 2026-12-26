//! A provider that fails to protect a packet, when a test tells it to.

use super::super::*;
use fulmar_tls::rustls::{
  CipherSuiteCommon, Error, Tls13CipherSuite,
  crypto::{
    CryptoProvider,
    cipher::{AeadKey, Iv},
  },
};
use std::{cell::Cell, sync::MutexGuard};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Fault {
  /// The payload is not encrypted, and is left as it was.
  Payload,
  /// The header is not masked.
  Header,
}

thread_local! {
  static NEXT: Cell<Option<Fault>> = const { Cell::new(None) };
}

/// Lets the next packet fail in this way, and every later one succeed.
pub(super) fn fail_next(fault: Fault) {
  NEXT.set(Some(fault));
}

/// Whether the failure that was asked for has still to come.
pub(super) fn is_pending() -> bool {
  NEXT.get().is_some()
}

fn fails(fault: Fault) -> bool {
  let now = NEXT.get() == Some(fault);
  if now {
    NEXT.set(None);
  }
  now
}

/// The counters are those of the whole process. Whoever changes or compares them holds
/// this meanwhile.
pub(super) fn counters() -> MutexGuard<'static, ()> {
  static COUNTERS: Mutex<()> = Mutex::new(());
  COUNTERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `provider`, whose keys for QUIC can fail.
///
/// rustls asks for suites that live for ever, so each call leaks a few hundred octets.
pub(super) fn faulty(provider: &CryptoProvider) -> CryptoProvider {
  let suites: Vec<&'static Tls13CipherSuite> = provider
    .tls13_cipher_suites
    .iter()
    .map(|suite| {
      let algorithm: &'static Faulty = Box::leak(Box::new(Faulty(suite.quic.unwrap())));
      let suite: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common: CipherSuiteCommon {
          suite: suite.common.suite,
          hash_provider: suite.common.hash_provider,
          confidentiality_limit: suite.common.confidentiality_limit,
        },
        protocol_version: suite.protocol_version,
        hkdf_provider: suite.hkdf_provider,
        aead_alg: suite.aead_alg,
        quic: Some(algorithm),
      }));
      suite
    })
    .collect();
  CryptoProvider {
    tls13_cipher_suites: suites.into(),
    ..provider.clone()
  }
}

struct Faulty(&'static dyn quic::Algorithm);

impl quic::Algorithm for Faulty {
  fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
    Box::new(FaultyPacket(self.0.packet_key(key, iv)))
  }

  fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
    Box::new(FaultyHeader(self.0.header_protection_key(key)))
  }

  fn aead_key_len(&self) -> usize {
    self.0.aead_key_len()
  }
}

struct FaultyPacket(Box<dyn quic::PacketKey>);

impl quic::PacketKey for FaultyPacket {
  fn encrypt_in_place(
    &self,
    packet_number: u64,
    header: &[u8],
    payload: &mut [u8],
    path_id: Option<u32>,
  ) -> Result<quic::Tag, Error> {
    if fails(Fault::Payload) {
      return Err(Error::EncryptError);
    }
    self
      .0
      .encrypt_in_place(packet_number, header, payload, path_id)
  }

  fn decrypt_in_place<'a>(
    &self,
    packet_number: u64,
    header: &[u8],
    payload: &'a mut [u8],
    path_id: Option<u32>,
  ) -> Result<&'a [u8], Error> {
    self
      .0
      .decrypt_in_place(packet_number, header, payload, path_id)
  }

  fn tag_len(&self) -> usize {
    self.0.tag_len()
  }

  fn confidentiality_limit(&self) -> u64 {
    self.0.confidentiality_limit()
  }

  fn integrity_limit(&self) -> u64 {
    self.0.integrity_limit()
  }
}

struct FaultyHeader(Box<dyn quic::HeaderProtectionKey>);

impl quic::HeaderProtectionKey for FaultyHeader {
  fn encrypt_in_place(
    &self,
    sample: &[u8],
    first: &mut u8,
    packet_number: &mut [u8],
  ) -> Result<(), Error> {
    if fails(Fault::Header) {
      return Err(Error::EncryptError);
    }
    self.0.encrypt_in_place(sample, first, packet_number)
  }

  fn decrypt_in_place(
    &self,
    sample: &[u8],
    first: &mut u8,
    packet_number: &mut [u8],
  ) -> Result<(), Error> {
    self.0.decrypt_in_place(sample, first, packet_number)
  }

  fn sample_len(&self) -> usize {
    self.0.sample_len()
  }
}
