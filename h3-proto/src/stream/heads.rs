//! The buffers for field sections that cannot be read where they lie. The streams of a
//! connection share them.

use core::num::NonZeroU32;

/// The slot of a stream in the store of its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slot(NonZeroU32);

impl Slot {
  /// The slot `index`. No store has 2^32 of them.
  pub(crate) fn new(index: usize) -> Self {
    Self(u32::try_from(index).map_or(NonZeroU32::MAX, |n| NonZeroU32::MIN.saturating_add(n)))
  }

  pub(crate) fn index(self) -> usize {
    usize::try_from(self.0.get())
      .unwrap_or(usize::MAX)
      .saturating_sub(1)
  }
}

/// What a stream has of the buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadBuffer {
  /// None, and it needs none.
  None,
  /// None, although its next field section needs one. The stream stands in the line between
  /// these two, and nothing is read of it until it is its turn.
  Waits {
    before: Option<Slot>,
    behind: Option<Slot>,
  },
  /// It was its turn: one is set aside for it.
  SetAside,
  /// One, with what has come of a field section.
  Held,
}

/// How many buffers there are, and the line of the streams that wait for one.
///
/// A stream takes a buffer when it needs one, as long as nobody waits. After that they go
/// round in the order in which the streams came, and the connection hands each on, with an
/// event for the driver.
pub(crate) struct HeadBuffers {
  most: u32,
  /// How many are held by a stream, or set aside for one.
  away: u32,
  /// Both ends of the line.
  pub(crate) first: Option<Slot>,
  pub(crate) last: Option<Slot>,
  /// The stream that came to wait last, until somebody who can reach the others gives it
  /// its place in the line.
  pub(crate) newcomer: Option<Slot>,
}

impl HeadBuffers {
  /// `most` buffers, all of them free.
  pub(crate) const fn new(most: u32) -> Self {
    Self {
      most,
      away: 0,
      first: None,
      last: None,
      newcomer: None,
    }
  }

  const fn is_one_free(&self) -> bool {
    self.away < self.most
  }

  /// Whether every stream that needs a buffer has one.
  pub(crate) const fn nobody_waits(&self) -> bool {
    self.first.is_none() && self.newcomer.is_none()
  }

  /// Gives the stream that has `buffer` one to put octets in, if it has none yet. Returns
  /// whether it has one now.
  pub(crate) fn take(&mut self, buffer: &mut HeadBuffer) -> bool {
    match buffer {
      HeadBuffer::Held => return true,
      HeadBuffer::SetAside => {}
      HeadBuffer::None if self.nobody_waits() && self.is_one_free() => {
        self.away = self.away.saturating_add(1);
      }
      HeadBuffer::None | HeadBuffer::Waits { .. } => return false,
    }
    *buffer = HeadBuffer::Held;
    true
  }

  /// Takes back the buffer of a stream that does not stand in the line.
  pub(crate) fn give_back(&mut self, buffer: HeadBuffer) {
    if matches!(buffer, HeadBuffer::SetAside | HeadBuffer::Held) {
      self.away = self.away.saturating_sub(1);
    }
  }

  /// The first stream in the line, if there is a buffer for it, which is away from now on.
  pub(crate) fn hand_on(&mut self) -> Option<Slot> {
    let first = self.first.filter(|_| self.is_one_free())?;
    self.away = self.away.saturating_add(1);
    Some(first)
  }

  /// How many buffers are away.
  #[cfg(test)]
  pub(crate) const fn away(&self) -> u32 {
    self.away
  }
}
