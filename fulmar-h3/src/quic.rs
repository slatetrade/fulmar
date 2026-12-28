//! What lies between quinn-proto and the rest of this crate.

pub(crate) mod tls;

pub(crate) use bytes::{Bytes as QuicBytes, BytesMut as QuicBuffer};
#[cfg(feature = "test-harness")]
pub(crate) use quinn_proto::crypto;
#[cfg(test)]
pub(crate) use quinn_proto::{
  ApplicationClose, ConnectionClose, Dir, StreamEvent, StreamId, TransportError, TransportErrorCode,
};
pub(crate) use quinn_proto::{
  ClientConfig as QuicClientConfig, ConnectError, Connection, ConnectionError, ConnectionHandle,
  ConnectionId, ConnectionIdGenerator, DatagramEvent, EcnCodepoint, Endpoint, EndpointConfig,
  EndpointEvent, Event as QuicEvent, IdleTimeout, Incoming, InvalidCid,
  RandomConnectionIdGenerator, ServerConfig as QuicServerConfig, Transmit as QuicTransmit,
  TransportConfig, VarInt,
};

#[cfg(any(test, feature = "test-harness"))]
pub(crate) use seeded::{FixedTimeSource, SeededTokenKey};

#[cfg(any(test, feature = "test-harness"))]
mod seeded {
  use core::time::Duration;
  use fulmar_tls::rustls::crypto::{
    hmac::Tag,
    tls13::{Hkdf, OkmBlock},
  };
  use quinn_proto::{
    TimeSource,
    crypto::{AeadKey, CryptoError, HandshakeTokenKey},
  };
  use std::time::{SystemTime, UNIX_EPOCH};

  /// Fixed wall-clock source for deterministic seeded runs.
  pub(crate) struct FixedTimeSource;

  impl TimeSource for FixedTimeSource {
    fn now(&self) -> SystemTime {
      UNIX_EPOCH
        .checked_add(Duration::from_secs(1_700_000_000))
        .unwrap_or(UNIX_EPOCH)
    }
  }

  /// Deterministic handshake token key derived from an explicit test seed.
  pub(crate) struct SeededTokenKey {
    key: OkmBlock,
    hkdf: &'static dyn Hkdf,
  }

  impl SeededTokenKey {
    pub(crate) fn new(seed: [u8; 32], hkdf: &'static dyn Hkdf) -> Self {
      let key = hkdf
        .expander_for_okm(&OkmBlock::new(&seed))
        .expand_block(&[b"fulmar-h3 seeded token key"]);
      Self { key, hkdf }
    }
  }

  struct SeededTokenAead {
    key: OkmBlock,
    hkdf: &'static dyn Hkdf,
  }

  impl HandshakeTokenKey for SeededTokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
      let key = self
        .hkdf
        .expander_for_okm(&self.key)
        .expand_block(&[b"fulmar-h3 seeded token aead", random_bytes]);
      Box::new(SeededTokenAead {
        key,
        hkdf: self.hkdf,
      })
    }
  }

  impl SeededTokenAead {
    fn compute_tag(&self, aad: &[u8], body: &[u8]) -> Tag {
      let capacity = 8usize.saturating_add(aad.len()).saturating_add(body.len());
      let mut msg = Vec::with_capacity(capacity);
      msg.extend_from_slice(&(aad.len() as u64).to_be_bytes());
      msg.extend_from_slice(aad);
      msg.extend_from_slice(body);
      self.hkdf.hmac_sign(&self.key, &msg)
    }
  }

  impl AeadKey for SeededTokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
      let tag = self.compute_tag(additional_data, data);
      let short = tag.as_ref().get(..16).ok_or(CryptoError)?;
      data.extend_from_slice(short);
      Ok(())
    }

    fn open<'a>(
      &self,
      data: &'a mut [u8],
      additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
      let body_len = data.len().checked_sub(16).ok_or(CryptoError)?;
      let (body, tag) = data.split_at_mut(body_len);
      let expected = self.compute_tag(additional_data, body);
      if expected.as_ref().get(..16) != Some(&*tag) {
        return Err(CryptoError);
      }
      Ok(body)
    }
  }
}
