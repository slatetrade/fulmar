//! What lies between quinn-proto and the rest of this crate.

pub(crate) mod tls;

pub(crate) use bytes::{Bytes as QuicBytes, BytesMut as QuicBuffer};
#[cfg(feature = "test-harness")]
pub(crate) use quinn_proto::crypto;
#[cfg(test)]
pub(crate) use quinn_proto::{
  ApplicationClose, ConnectionClose, TransportError, TransportErrorCode,
};
pub(crate) use quinn_proto::{
  ClientConfig as QuicClientConfig, ClosedStream, ConnectError, Connection, ConnectionError,
  ConnectionHandle, ConnectionId, ConnectionIdGenerator, DatagramEvent, Dir, EcnCodepoint,
  Endpoint, EndpointConfig, EndpointEvent, Event as QuicEvent, FinishError, IdleTimeout, Incoming,
  InvalidCid, RandomConnectionIdGenerator, ReadError, ReadableError,
  ServerConfig as QuicServerConfig, StreamEvent, StreamId, Transmit as QuicTransmit,
  TransportConfig, VarInt, WriteError, Written,
};
#[cfg(test)]
pub(crate) use test_override::OverrideMaxBidiStreamsServerTls;

/// Wraps a [`fulmar_proto::Bytes`] chunk into a [`QuicBytes`] without copying payload octets.
#[inline]
pub(crate) fn bytes_to_quic(chunk: fulmar_proto::Bytes) -> QuicBytes {
  QuicBytes::from_owner(chunk)
}

/// Converts a QUIC [`StreamId`] into an [`h3_proto::StreamId`].
#[inline]
pub(crate) fn h3_stream_id(id: StreamId) -> h3_proto::StreamId {
  h3_proto::StreamId::new(u64::from(id))
}

/// Returns whether the local endpoint has a sending half on `id` (RFC 9000 §2.1).
#[inline]
pub(crate) const fn may_send(is_client: bool, id: h3_proto::StreamId) -> bool {
  let raw = id.get();
  (raw & 2) == 0 || ((raw & 1) == 0) == is_client
}

/// Returns whether the local endpoint has a receiving half on `id` (RFC 9000 §2.1).
#[inline]
pub(crate) const fn may_recv(is_client: bool, id: h3_proto::StreamId) -> bool {
  let raw = id.get();
  (raw & 2) == 0 || ((raw & 1) == 0) != is_client
}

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

#[cfg(test)]
mod test_override {
  use super::tls::ServerTls;
  use core::fmt;
  use quinn_proto::{
    ConnectionId, Side,
    crypto::{self, ServerConfig as _, UnsupportedVersion},
    transport_parameters::TransportParameters,
  };
  use std::sync::Arc;

  /// Wraps [`ServerTls`] for tests to advertise an arbitrary `initial_max_streams_bidi` transport
  /// parameter (such as `2^60`) without making `quinn-proto`'s server preallocate that many local
  /// stream entries.
  pub(crate) struct OverrideMaxBidiStreamsServerTls {
    inner: Arc<ServerTls>,
    max_streams_bidi: u64,
  }

  impl OverrideMaxBidiStreamsServerTls {
    pub(crate) fn new(inner: Arc<ServerTls>, max_streams_bidi: u64) -> Arc<Self> {
      Arc::new(Self {
        inner,
        max_streams_bidi,
      })
    }
  }

  impl fmt::Debug for OverrideMaxBidiStreamsServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("OverrideMaxBidiStreamsServerTls")
        .field("max_streams_bidi", &self.max_streams_bidi)
        .finish_non_exhaustive()
    }
  }

  fn decode_varint(input: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *input.get(*pos)?;
    let len = 1usize << (first >> 6);
    if *pos + len > input.len() {
      return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &input[*pos + 1..*pos + len] {
      val = (val << 8) | u64::from(b);
    }
    *pos += len;
    Some(val)
  }

  fn encode_varint(out: &mut Vec<u8>, value: u64) {
    let mut tmp = [0u8; 8];
    let n = h3_proto::varint::encode(value, &mut tmp).expect("varint fits 62 bits");
    out.extend_from_slice(&tmp[..n]);
  }

  impl crypto::ServerConfig for OverrideMaxBidiStreamsServerTls {
    fn initial_keys(
      &self,
      version: u32,
      dst_cid: &ConnectionId,
    ) -> Result<crypto::Keys, UnsupportedVersion> {
      self.inner.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
      self.inner.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
      self: Arc<Self>,
      version: u32,
      params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
      let mut raw = Vec::new();
      params.write(&mut raw);
      let mut patched_bytes = Vec::with_capacity(raw.len() + 16);
      let mut pos = 0usize;
      while pos < raw.len() {
        let start = pos;
        let id = decode_varint(&raw, &mut pos).expect("valid tp id");
        let len = decode_varint(&raw, &mut pos).expect("valid tp len") as usize;
        pos += len;
        if id != 0x08 {
          patched_bytes.extend_from_slice(&raw[start..pos]);
        }
      }
      let mut val_buf = Vec::new();
      encode_varint(&mut val_buf, self.max_streams_bidi);
      encode_varint(&mut patched_bytes, 0x08);
      encode_varint(&mut patched_bytes, val_buf.len() as u64);
      patched_bytes.extend_from_slice(&val_buf);

      let mut slice = patched_bytes.as_slice();
      let patched =
        TransportParameters::read(Side::Client, &mut slice).expect("patched transport params");
      self.inner.clone().start_session(version, &patched)
    }
  }
}
