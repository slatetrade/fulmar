//! Seeded ChaCha20 byte generator and QUIC connection-ID generators.
//!
//! Each engine seeds its own generator once on construction (from the TLS provider's
//! `SecureRandom`, or from a deterministic test seed) so `generate_cid` is infallible and
//! produces unlinkable connection IDs (RFC 9000 §5.1).

use crate::{
  engine::keys::CidKey,
  quic::{ConnectionId, ConnectionIdGenerator, InvalidCid},
};
use core::{fmt, time::Duration};
use std::sync::Arc;
use zeroize::Zeroizing;

/// RFC 8439 §2.3 ChaCha20 keystream generator with a 256-bit key and 64-bit block counter.
pub(crate) struct Prng {
  key: Zeroizing<[u32; 8]>,
  counter: u64,
  block: [u8; 64],
  offset: usize,
}

impl fmt::Debug for Prng {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("Prng(..)")
  }
}

impl Prng {
  pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
    let mut key = Zeroizing::new([0u32; 8]);
    let (chunks, _) = seed.as_chunks::<4>();
    for (dst, src) in key.iter_mut().zip(chunks) {
      *dst = u32::from_le_bytes(*src);
    }
    Self {
      key,
      counter: 0,
      block: [0; 64],
      offset: 64,
    }
  }

  pub(crate) fn fill_bytes(&mut self, mut out: &mut [u8]) {
    while !out.is_empty() {
      if self.offset >= self.block.len() {
        self.refill();
      }
      let avail = self.block.get(self.offset..).unwrap_or_default();
      let take = avail.len().min(out.len());
      if let (Some(src), Some((dst, rest))) = (avail.get(..take), out.split_at_mut_checked(take)) {
        dst.copy_from_slice(src);
        self.offset = self.offset.saturating_add(take);
        out = rest;
      } else {
        break;
      }
    }
  }

  pub(crate) fn next_8(&mut self) -> [u8; 8] {
    let mut buf = [0u8; 8];
    self.fill_bytes(&mut buf);
    buf
  }

  fn refill(&mut self) {
    let c0 = self.counter as u32;
    let c1 = self.counter.wrapping_shr(32) as u32;
    self.counter = self.counter.wrapping_add(1);

    let [k0, k1, k2, k3, k4, k5, k6, k7] = *self.key;
    let init: [u32; 16] = [
      0x6170_7865,
      0x3320_646e,
      0x7962_2d32,
      0x6b20_6574,
      k0,
      k1,
      k2,
      k3,
      k4,
      k5,
      k6,
      k7,
      c0,
      c1,
      0,
      0,
    ];
    let [
      mut s0,
      mut s1,
      mut s2,
      mut s3,
      mut s4,
      mut s5,
      mut s6,
      mut s7,
      mut s8,
      mut s9,
      mut s10,
      mut s11,
      mut s12,
      mut s13,
      mut s14,
      mut s15,
    ] = init;

    for _ in 0..10 {
      (s0, s4, s8, s12) = quarter_round(s0, s4, s8, s12);
      (s1, s5, s9, s13) = quarter_round(s1, s5, s9, s13);
      (s2, s6, s10, s14) = quarter_round(s2, s6, s10, s14);
      (s3, s7, s11, s15) = quarter_round(s3, s7, s11, s15);
      (s0, s5, s10, s15) = quarter_round(s0, s5, s10, s15);
      (s1, s6, s11, s12) = quarter_round(s1, s6, s11, s12);
      (s2, s7, s8, s13) = quarter_round(s2, s7, s8, s13);
      (s3, s4, s9, s14) = quarter_round(s3, s4, s9, s14);
    }

    let final_state = [
      s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
    ];
    let mut block = [0u8; 64];
    for ((dst, word), base) in block
      .as_chunks_mut::<4>()
      .0
      .iter_mut()
      .zip(final_state)
      .zip(init)
    {
      *dst = word.wrapping_add(base).to_le_bytes();
    }
    self.block = block;
    self.offset = 0;
  }
}

#[inline]
const fn quarter_round(mut a: u32, mut b: u32, mut c: u32, mut d: u32) -> (u32, u32, u32, u32) {
  a = a.wrapping_add(b);
  d ^= a;
  d = d.rotate_left(16);
  c = c.wrapping_add(d);
  b ^= c;
  b = b.rotate_left(12);
  a = a.wrapping_add(b);
  d ^= a;
  d = d.rotate_left(8);
  c = c.wrapping_add(d);
  b ^= c;
  b = b.rotate_left(7);
  (a, b, c, d)
}

/// Derives a distinct 32-byte sub-seed from `seed` and domain/shard tag bytes.
pub(crate) fn derive_seed(mut seed: [u8; 32], domain: u8, extra: u8) -> [u8; 32] {
  let [first, second, ..] = &mut seed;
  *first ^= domain;
  *second ^= extra;
  let mut prng = Prng::from_seed(seed);
  let mut out = [0u8; 32];
  prng.fill_bytes(&mut out);
  out
}

/// Server connection-ID generator backed by [`CidKey`] and an engine-local [`Prng`].
pub(crate) struct ServerCidGen {
  key: Arc<CidKey>,
  shard: u8,
  rng: Prng,
}

impl ServerCidGen {
  pub(crate) fn new(key: Arc<CidKey>, shard: u8, seed: [u8; 32]) -> Self {
    Self {
      key,
      shard,
      rng: Prng::from_seed(seed),
    }
  }
}

impl ConnectionIdGenerator for ServerCidGen {
  fn generate_cid(&mut self) -> ConnectionId {
    let bytes = self.key.make(self.rng.next_8(), self.shard);
    ConnectionId::new(&bytes)
  }

  fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
    self.key.shard(cid).map(|_| ()).ok_or(InvalidCid)
  }

  fn cid_len(&self) -> usize {
    CidKey::LEN
  }

  fn cid_lifetime(&self) -> Option<Duration> {
    None
  }
}

/// Deterministic 8-byte client connection-ID generator used when a test seed is configured.
pub(crate) struct SeededClientCidGen {
  rng: Prng,
}

impl SeededClientCidGen {
  pub(crate) fn new(seed: [u8; 32]) -> Self {
    Self {
      rng: Prng::from_seed(seed),
    }
  }
}

impl ConnectionIdGenerator for SeededClientCidGen {
  fn generate_cid(&mut self) -> ConnectionId {
    let bytes = self.rng.next_8();
    ConnectionId::new(&bytes)
  }

  fn cid_len(&self) -> usize {
    8
  }

  fn cid_lifetime(&self) -> Option<Duration> {
    None
  }
}
