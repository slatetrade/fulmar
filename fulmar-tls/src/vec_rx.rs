//! The reference receive window.

use crate::rx::{AdvanceRefused, RxBuf};
use core::fmt;
#[cfg(feature = "std")]
use std::io::{self, Read};
use std::vec::Vec;

/// How much one read asks for: a full record and a little more.
#[cfg(feature = "std")]
const READ: usize = 20 * 1024;

/// A receive window in a `Vec`: the reference [`RxBuf`].
///
/// It serves tests, examples and drivers with modest needs. The window begins
/// somewhere inside the `Vec`. Its bytes move to the front of the `Vec` when
/// more is received than fits behind them.
#[derive(Default)]
pub struct VecRx {
  bytes: Vec<u8>,
  /// Where the window begins: at most `bytes.len()`.
  head: usize,
  eof: bool,
}

impl VecRx {
  /// An empty window.
  #[inline]
  pub const fn new() -> Self {
    Self {
      bytes: Vec::new(),
      head: 0,
      eof: false,
    }
  }

  /// Appends received bytes at the window's end.
  pub fn extend_from_slice(&mut self, received: &[u8]) {
    self.make_room(received.len());
    self.bytes.extend_from_slice(received);
  }

  /// Notes that the transport reported the end of the stream.
  #[inline]
  pub const fn set_eof(&mut self) {
    self.eof = true;
  }

  /// Reads once from `source`, and appends what it returned.
  ///
  /// A read of no bytes is the end of the stream, and is noted as such.
  ///
  /// # Errors
  ///
  /// The error of `source`. The window is then unchanged.
  #[cfg(feature = "std")]
  #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
  pub fn fill_from(&mut self, source: &mut impl Read) -> io::Result<usize> {
    self.make_room(READ);
    let len = self.bytes.len();
    self.bytes.resize(len.saturating_add(READ), 0);
    let read = source.read(self.bytes.get_mut(len..).unwrap_or_default());
    let received = read.as_ref().copied().unwrap_or(0);
    self.bytes.truncate(len.saturating_add(received));
    if matches!(read, Ok(0)) {
      self.eof = true;
    }
    read
  }

  /// Moves the window to the front of the `Vec`, when `more` bytes do not fit
  /// behind it.
  fn make_room(&mut self, more: usize) {
    let spare = self.bytes.capacity().saturating_sub(self.bytes.len());
    if spare < more {
      self.compact();
    }
  }

  /// Moves the window to the front of the `Vec`.
  pub(crate) fn compact(&mut self) {
    // `head` never exceeds the length. The minimum says so to the reader and to
    // the compiler, because `drain` panics past the end.
    let head = self.head.min(self.bytes.len());
    self.bytes.drain(..head);
    self.head = 0;
  }
}

impl RxBuf for VecRx {
  #[inline]
  fn window(&mut self) -> &mut [u8] {
    self.bytes.get_mut(self.head..).unwrap_or_default()
  }

  #[inline]
  fn advance(&mut self, n: usize) -> Result<(), AdvanceRefused> {
    let head = self.head.checked_add(n).ok_or(AdvanceRefused)?;
    if head > self.bytes.len() {
      return Err(AdvanceRefused);
    }
    self.head = head;
    if head == self.bytes.len() {
      self.bytes.clear();
      self.head = 0;
    }
    Ok(())
  }

  #[inline]
  fn eof(&self) -> bool {
    self.eof
  }
}

/// The three moves that the contract of a window allows.
#[cfg(feature = "test-harness")]
impl crate::harness::Manager for VecRx {
  fn receive(&mut self, bytes: &[u8]) {
    self.extend_from_slice(bytes);
  }

  fn finish(&mut self) {
    self.set_eof();
  }

  fn rearrange(&mut self, choice: u32) {
    // Bytes that belong to nobody, in front of the window.
    let head = match choice % 3 {
      0 => return self.compact(),
      // Relocated: the front of a larger buffer.
      1 => 0,
      // Carried: behind the bytes of another window.
      _ => 100,
    };
    let window = self.window();
    let mut bytes = Vec::with_capacity(window.len().saturating_mul(2).saturating_add(head));
    bytes.resize(head, 0xcc);
    bytes.extend_from_slice(window);
    self.bytes = bytes;
    self.head = head;
  }
}

/// Lengths, and never a received byte.
impl fmt::Debug for VecRx {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("VecRx")
      .field("head", &self.head)
      .field("len", &self.bytes.len())
      .field("capacity", &self.bytes.capacity())
      .field("eof", &self.eof)
      .finish()
  }
}

#[cfg(test)]
mod tests;
