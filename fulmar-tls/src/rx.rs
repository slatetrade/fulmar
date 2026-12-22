//! What a driver and `RecordIo` exchange on the receive side: the window, and
//! the events.

use core::fmt;

/// The caller's receive buffer, seen as a window over received bytes.
///
/// `RecordIo` decrypts inside the window and hands out its front as
/// authenticated plaintext. An implementation, and the code that moves its
/// window, therefore sit on the authentication boundary. The contract has three
/// rules:
///
/// - **Append only.** Between two calls of one connection, the window keeps its
///   bytes, in order and from the same front. The caller may add bytes at its
///   end, and may write inside the plaintext, which is its first
///   `plaintext_len()` bytes.
/// - **Only `RecordIo` advances the front.**
/// - **A move copies the whole window,** byte for byte: when it is compacted,
///   relocated to a larger buffer, or carried into another one.
///
/// `RecordIo` refuses a window that became shorter, and one whose pending TLS
/// bytes changed. It cannot see a window that was replaced while only plaintext
/// was pending.
pub trait RxBuf {
  /// The window: every byte received and not yet advanced over, oldest first.
  fn window(&mut self) -> &mut [u8];

  /// Drops the window's first `n` bytes.
  ///
  /// `RecordIo` calls this only with `n <= self.window().len()`.
  ///
  /// # Errors
  ///
  /// [`AdvanceRefused`] for any other `n`. The window is then unchanged.
  fn advance(&mut self, n: usize) -> Result<(), AdvanceRefused>;

  /// Whether the transport reported the end of the stream after the window's
  /// last byte.
  #[inline]
  fn eof(&self) -> bool {
    false
  }
}

/// An [`RxBuf`] was asked to advance past the end of its window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvanceRefused;

impl fmt::Display for AdvanceRefused {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("the advance goes past the end of the receive window")
  }
}

impl core::error::Error for AdvanceRefused {}

/// What one `process` call came to.
#[must_use]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxEvent {
  /// The plaintext grew. Offer `plaintext_mut` to the protocol core, then
  /// `consume` what it took.
  ///
  /// Empty records of application data are skipped, and never reported.
  Plaintext,
  /// No complete record is left. Receive more bytes into the window.
  NeedInput(NeedInput),
  /// The handshake completed in this call, so `alpn` is final.
  ///
  /// Plaintext that arrived in the same call is reported by the next `process`.
  Established,
  /// The peer's close_notify arrived, and every plaintext byte before it has
  /// been reported. Whatever follows it is ignored (RFC 9846 section 6.1).
  PeerClosed,
  /// The buffer reported the end of the stream, and nothing further can be
  /// decrypted.
  Eof(Eof),
}

/// How much more [`RxEvent::NeedInput`] asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeedInput {
  min_window: Option<usize>,
}

impl NeedInput {
  #[cfg(any(feature = "std", feature = "alloc"))]
  pub(crate) const fn new(min_window: Option<usize>) -> Self {
    Self { min_window }
  }

  /// The length that the window must reach, counted from its front, before the
  /// next `process` can make progress: the end of the first incomplete record.
  ///
  /// `None` when that is not known. A TLS connection answers so while a
  /// handshake message that spans records is being joined: make room, and keep
  /// appending.
  #[inline]
  pub const fn min_window(&self) -> Option<usize> {
    self.min_window
  }
}

/// How the stream ended.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eof {
  /// A plaintext connection ended. Only the protocol can judge whether it was
  /// complete.
  Plain,
  /// The peer's close_notify came before the end: the stream is complete.
  CloseNotify,
  /// There was no close_notify. A protocol without a length of its own must
  /// treat this as a truncation.
  Truncated,
  /// The handshake never completed.
  MidHandshake,
}
