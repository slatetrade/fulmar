//! Generational identifier for one HTTP/2 stream slot.

/// Names one HTTP/2 exchange within an engine.
///
/// The generation changes whenever a slot is freed, so a key from a closed exchange never aliases
/// a later exchange that reuses the same slot index.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct StreamKey {
  index: u32,
  generation: u32,
}

impl StreamKey {
  /// Builds a key from its slot index and generation.
  #[inline]
  pub(crate) const fn new(index: u32, generation: u32) -> Self {
    Self { index, generation }
  }

  /// The slot index in the stream table and scheduler.
  #[inline]
  pub(crate) const fn index(self) -> u32 {
    self.index
  }

  /// The generation of the slot when this key was issued.
  #[inline]
  pub(crate) const fn generation(self) -> u32 {
    self.generation
  }
}

#[cfg(test)]
mod tests;
