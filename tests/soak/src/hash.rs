//! Streaming SHA-256, deterministic PRNG, and zero-buffer seeded payload sources.

use fulmar_proto::{BodyLength, BodySource, Bytes, Error, ErrorKind, RetryClass};
use std::task::{Context, Poll};

/// Chunk size used for streaming uploads and downloads so 8 MiB bodies never allocate whole.
pub(crate) const STREAM_CHUNK_BYTES: usize = 32 * 1024;

/// Maximum body size exercised by the soak workload (8 MiB).
pub(crate) const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

const K: [u32; 64] = [
  0x428a_2f98,
  0x7137_4491,
  0xb5c0_fbcf,
  0xe9b5_dba5,
  0x3956_c25b,
  0x59f1_11f1,
  0x923f_82a4,
  0xab1c_5ed5,
  0xd807_aa98,
  0x1283_5b01,
  0x2431_85be,
  0x550c_7dc3,
  0x72be_5d74,
  0x80de_b1fe,
  0x9bdc_06a7,
  0xc19b_f174,
  0xe49b_69c1,
  0xefbe_4786,
  0x0fc1_9dc6,
  0x240c_a1cc,
  0x2de9_2c6f,
  0x4a74_84aa,
  0x5cb0_a9dc,
  0x76f9_88da,
  0x983e_5152,
  0xa831_c66d,
  0xb003_27c8,
  0xbf59_7fc7,
  0xc6e0_0bf3,
  0xd5a7_9147,
  0x06ca_6351,
  0x1429_2967,
  0x27b7_0a85,
  0x2e1b_2138,
  0x4d2c_6dfc,
  0x5338_0d13,
  0x650a_7354,
  0x766a_0abb,
  0x81c2_c92e,
  0x9272_2c85,
  0xa2bf_e8a1,
  0xa81a_664b,
  0xc24b_8b70,
  0xc76c_51a3,
  0xd192_e819,
  0xd699_0624,
  0xf40e_3585,
  0x106a_a070,
  0x19a4_c116,
  0x1e37_6c08,
  0x2748_774c,
  0x34b0_bcb5,
  0x391c_0cb3,
  0x4ed8_aa4a,
  0x5b9c_ca4f,
  0x682e_6ff3,
  0x748f_82ee,
  0x78a5_636f,
  0x84c8_7814,
  0x8cc7_0208,
  0x90be_fffa,
  0xa450_6ceb,
  0xbef9_a3f7,
  0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub(crate) struct Sha256 {
  state: [u32; 8],
  buffer: [u8; 64],
  buffered: usize,
  length: u64,
}

impl Sha256 {
  pub(crate) const fn new() -> Self {
    Self {
      state: [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
      ],
      buffer: [0; 64],
      buffered: 0,
      length: 0,
    }
  }

  pub(crate) fn update(&mut self, mut bytes: &[u8]) {
    self.length = self.length.wrapping_add(bytes.len() as u64);
    while !bytes.is_empty() {
      let room = 64usize.saturating_sub(self.buffered);
      let take = room.min(bytes.len());
      let Some(dst) = self.buffer.get_mut(self.buffered..self.buffered + take) else {
        return;
      };
      let Some(src) = bytes.get(..take) else {
        return;
      };
      dst.copy_from_slice(src);
      self.buffered += take;
      bytes = bytes.get(take..).unwrap_or_default();
      if self.buffered == 64 {
        let block = self.buffer;
        self.compress(&block);
        self.buffered = 0;
      }
    }
  }

  pub(crate) fn finish_bytes(mut self) -> [u8; 32] {
    let bits = self.length.wrapping_mul(8);
    self.update(&[0x80]);
    while self.buffered != 56 {
      self.update(&[0]);
    }
    let mut block = self.buffer;
    if let Some(tail) = block.get_mut(56..64) {
      tail.copy_from_slice(&bits.to_be_bytes());
    }
    self.compress(&block);

    let mut out = [0u8; 32];
    for (idx, word) in self.state.iter().enumerate() {
      let start = idx * 4;
      if let Some(slot) = out.get_mut(start..start + 4) {
        slot.copy_from_slice(&word.to_be_bytes());
      }
    }
    out
  }

  pub(crate) fn finish_hex(self) -> String {
    hex_encode(&self.finish_bytes())
  }

  fn compress(&mut self, block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (idx, slot) in w.iter_mut().take(16).enumerate() {
      let at = idx * 4;
      *slot = u32::from_be_bytes([
        block.get(at).copied().unwrap_or(0),
        block.get(at + 1).copied().unwrap_or(0),
        block.get(at + 2).copied().unwrap_or(0),
        block.get(at + 3).copied().unwrap_or(0),
      ]);
    }
    for idx in 16..64 {
      let x = w.get(idx - 15).copied().unwrap_or(0);
      let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
      let y = w.get(idx - 2).copied().unwrap_or(0);
      let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
      let v = w
        .get(idx - 16)
        .copied()
        .unwrap_or(0)
        .wrapping_add(s0)
        .wrapping_add(w.get(idx - 7).copied().unwrap_or(0))
        .wrapping_add(s1);
      if let Some(slot) = w.get_mut(idx) {
        *slot = v;
      }
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
    for idx in 0..64 {
      let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
      let ch = (e & f) ^ ((!e) & g);
      let t1 = h
        .wrapping_add(s1)
        .wrapping_add(ch)
        .wrapping_add(K.get(idx).copied().unwrap_or(0))
        .wrapping_add(w.get(idx).copied().unwrap_or(0));
      let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
      let maj = (a & b) ^ (a & c) ^ (b & c);
      let t2 = s0.wrapping_add(maj);

      h = g;
      g = f;
      f = e;
      e = d.wrapping_add(t1);
      d = c;
      c = b;
      b = a;
      a = t1.wrapping_add(t2);
    }

    let delta = [a, b, c, d, e, f, g, h];
    for (dst, add) in self.state.iter_mut().zip(delta) {
      *dst = dst.wrapping_add(add);
    }
  }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(HEX[usize::from(b >> 4)] as char);
    out.push(HEX[usize::from(b & 0x0f)] as char);
  }
  out
}

/// Deterministic SplitMix64 PRNG.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rng {
  state: u64,
}

impl Rng {
  pub(crate) const fn new(seed: u64) -> Self {
    Self { state: seed }
  }

  pub(crate) fn next_u64(&mut self) -> u64 {
    self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  pub(crate) fn gen_range(&mut self, upper: u64) -> u64 {
    if upper <= 1 {
      return 0;
    }
    self.next_u64() % upper
  }

  pub(crate) fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
    self.gen_range(denominator) < numerator
  }

  /// Picks a body length spanning `0` octets up to `8 MiB`, weighting both tiny edge sizes and
  /// large multi-megabyte transfers.
  pub(crate) fn pick_body_len(&mut self) -> usize {
    match self.gen_range(100) {
      0..=9 => 0,
      10..=24 => 1 + (self.gen_range(64) as usize),
      25..=44 => 65 + (self.gen_range(4096) as usize),
      45..=64 => 4097 + (self.gen_range(65_536) as usize),
      65..=81 => 65_537 + (self.gen_range(512 * 1024) as usize),
      82..=92 => 512 * 1024 + (self.gen_range(2 * 1024 * 1024) as usize),
      93..=97 => 2 * 1024 * 1024 + (self.gen_range(6 * 1024 * 1024) as usize),
      _ => MAX_BODY_BYTES,
    }
  }
}

/// Fills `dst` deterministically from `rng` (8 bytes at a time) so the byte sequence depends ONLY
/// on `(seed, total_offset)` regardless of chunk boundaries.
#[derive(Clone, Copy)]
pub(crate) struct SeededStream {
  rng: Rng,
  word: [u8; 8],
  word_pos: usize,
}

impl SeededStream {
  pub(crate) const fn new(seed: u64) -> Self {
    Self {
      rng: Rng::new(seed),
      word: [0; 8],
      word_pos: 8,
    }
  }

  pub(crate) fn fill(&mut self, mut dst: &mut [u8]) {
    while !dst.is_empty() {
      if self.word_pos == 8 {
        self.word = self.rng.next_u64().to_le_bytes();
        self.word_pos = 0;
      }
      let avail = 8 - self.word_pos;
      let take = avail.min(dst.len());
      let (head, tail) = dst.split_at_mut(take);
      head.copy_from_slice(&self.word[self.word_pos..self.word_pos + take]);
      self.word_pos += take;
      dst = tail;
    }
  }
}

/// Computes the SHA-256 hex digest of `len` bytes produced by `SeededStream::new(seed)` using only
/// a fixed stack buffer (zero large heap allocation).
pub(crate) fn seeded_sha256_hex(seed: u64, mut len: usize) -> String {
  let mut stream = SeededStream::new(seed);
  let mut hasher = Sha256::new();
  let mut buf = [0u8; 4096];
  while len > 0 {
    let take = len.min(buf.len());
    stream.fill(&mut buf[..take]);
    hasher.update(&buf[..take]);
    len -= take;
  }
  hasher.finish_hex()
}

/// Computes the raw 32-byte SHA-256 digest of `data`.
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  let mut hasher = Sha256::new();
  hasher.update(data);
  hasher.finish_bytes()
}

/// Generates a deterministic ASCII text buffer of `len` bytes for WebSocket text frames.
pub(crate) fn seeded_ascii_string(seed: u64, len: usize) -> String {
  let mut stream = SeededStream::new(seed);
  let mut raw = vec![0u8; len];
  stream.fill(&mut raw);
  for b in &mut raw {
    *b = b'!' + (*b % 94);
  }
  String::from_utf8(raw).unwrap_or_default()
}

/// Streaming `BodySource` emitting `remaining` deterministic bytes in bounded chunks without ever
/// materializing the whole body in memory.
pub(crate) struct SeededBodySource {
  stream: SeededStream,
  remaining: usize,
  known_length: bool,
  fail_after: Option<usize>,
  sent: usize,
}

impl SeededBodySource {
  pub(crate) const fn new(
    seed: u64,
    len: usize,
    known_length: bool,
    fail_after: Option<usize>,
  ) -> Self {
    Self {
      stream: SeededStream::new(seed),
      remaining: len,
      known_length,
      fail_after,
      sent: 0,
    }
  }
}

impl BodySource for SeededBodySource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if let Some(limit) = self.fail_after
      && self.sent >= limit
    {
      self.remaining = 0;
      return Poll::Ready(Some(Err(Error::new(
        ErrorKind::BodySource,
        RetryClass::Unprocessed,
      ))));
    }
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let take = self.remaining.min(STREAM_CHUNK_BYTES);
    let mut chunk = vec![0u8; take];
    self.stream.fill(&mut chunk);
    self.remaining -= take;
    self.sent += take;
    Poll::Ready(Some(Ok(Bytes::from(chunk))))
  }

  fn length(&self) -> BodyLength {
    if self.known_length {
      BodyLength::Exact(self.remaining as u64)
    } else {
      BodyLength::Unknown
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn sha256_matches_nist_vectors() {
    assert_eq!(
      Sha256::new().finish_hex(),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut h = Sha256::new();
    h.update(b"abc");
    assert_eq!(
      h.finish_hex(),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  }

  #[test]
  fn seeded_stream_is_chunk_boundary_invariant() {
    let expected = seeded_sha256_hex(42, 70_000);
    let mut stream = SeededStream::new(42);
    let mut h = Sha256::new();
    for chunk_size in [1, 7, 13, 1024, 32_768, 36_187] {
      let mut buf = vec![0u8; chunk_size];
      stream.fill(&mut buf);
      h.update(&buf);
    }
    assert_eq!(h.finish_hex(), expected);
  }
}
