//! Random numbers that are the same everywhere for the same seed.

/// SplitMix64.
pub struct Random(u64);

impl Random {
  pub fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn draw(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut bits = self.0;
    bits = (bits ^ (bits >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    bits = (bits ^ (bits >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    bits ^ (bits >> 31)
  }

  /// A number below this one, which is not 0.
  pub fn below(&mut self, end: usize) -> usize {
    (self.draw() % end as u64) as usize
  }

  /// Yes, in so many cases of a hundred.
  pub fn percent(&mut self, chance: usize) -> bool {
    self.below(100) < chance
  }

  pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
    from[self.below(from.len())]
  }
}
