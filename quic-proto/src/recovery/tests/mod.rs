mod a_line;
mod cubic;
mod every_row;
mod handshakes;
mod nothing_is_lost;
mod rfc9002;

use std::vec::Vec;

use crate::{
  frame::{AckFrame, AckRange, EcnCounts, Frame, decode_frame, encode_ack},
  time::Time,
};

use super::{Fate, Sent};

pub(super) const MS: u64 = 1_000_000;
pub(super) const US: u64 = 1_000;

#[inline]
pub(super) const fn ms(n: u64) -> Time {
  Time::from_nanos(n.saturating_mul(MS))
}

#[inline]
pub(super) const fn pkt(size: u16, eliciting: bool) -> Sent {
  Sent {
    size,
    eliciting,
    padded: false,
    ecn: false,
    path_probe: false,
  }
}

/// Encodes an `ACK` frame from descending `(smallest, largest)` inclusive ranges.
pub(super) fn encode_ack_buf(ranges: &[(u64, u64)], ecn: Option<EcnCounts>) -> Vec<u8> {
  let ack_ranges: Vec<AckRange> = ranges
    .iter()
    .map(|&(s, l)| AckRange::new(s, l).expect("valid range"))
    .collect();
  let mut buf = std::vec![0u8; 64 + ack_ranges.len() * 16];
  let len = encode_ack(0, &ack_ranges, ecn, &mut buf).expect("encode ack");
  buf.truncate(len);
  buf
}

pub(super) fn decode_ack_buf(buf: &[u8]) -> AckFrame<'_> {
  let (used, Frame::Ack(ack)) = decode_frame(buf).expect("decode ack") else {
    panic!("expected ACK frame");
  };
  assert_eq!(used, buf.len());
  ack
}

/// Builds descending contiguous ranges from a sorted or unsorted slice of packet numbers.
pub(super) fn ranges_from_numbers(nums: &[u64]) -> Vec<(u64, u64)> {
  let mut sorted = nums.to_vec();
  sorted.sort_unstable();
  sorted.dedup();
  let mut out = Vec::new();
  for &n in sorted.iter().rev() {
    match out.last_mut() {
      Some((lo, _hi)) if *lo == n + 1 => *lo = n,
      _ => out.push((n, n)),
    }
  }
  out
}

pub(super) fn collect_fates<T: Copy>(log: &mut Vec<(T, Fate)>) -> impl FnMut(T, Fate) + '_ {
  move |item, fate| log.push((item, fate))
}

/// Deterministic SplitMix64 PRNG so randomized verification runs are identical
/// across platforms and toolchains.
#[derive(Clone, Copy)]
pub(super) struct Rng(u64);

impl Rng {
  pub(super) const fn new(seed: u64) -> Self {
    Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
  }

  pub(super) fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  pub(super) fn range(&mut self, upper: u64) -> u64 {
    if upper <= 1 {
      return 0;
    }
    self.next_u64() % upper
  }

  pub(super) fn range_usize(&mut self, upper: usize) -> usize {
    self.range(upper as u64) as usize
  }

  pub(super) fn f64(&mut self) -> f64 {
    ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
  }

  pub(super) fn chance(&mut self, prob: f64) -> bool {
    self.f64() < prob
  }
}
