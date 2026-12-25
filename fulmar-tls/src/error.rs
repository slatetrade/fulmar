//! Why a call failed.

use core::fmt;

/// Why a call of `RecordIo` failed.
///
/// `Display` and `Debug` never print what the peer sent. For `Tls` they name
/// the kind of the error and nothing else, because rustls's own text quotes the
/// names in the peer's certificate. A caller that wants the details matches the
/// variant, and decides what to log.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum RecordIoError {
  /// rustls refused: a protocol error, a certificate error, an alert from the
  /// peer, a key of TLS 1.2 that is used up, or a call in the wrong phase. The
  /// alert for the peer, if there is one, is in `out`.
  #[cfg(feature = "rustls")]
  #[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
  Tls(rustls::Error),
  /// The window is shorter than the last call left it.
  WindowShrunk(WindowShrunk),
  /// TLS bytes were pending, and those at their front changed between two
  /// calls: the window was replaced, not moved.
  WindowReplaced,
  /// `consume` was asked for more plaintext than there is.
  ConsumeOverrun(ConsumeOverrun),
  /// The [`RxBuf`](crate::RxBuf) refused an advance inside its own window, or
  /// did not carry it out.
  AdvanceRefused,
  /// rustls holds more bytes than the connection may keep while it makes no
  /// progress.
  TlsPendingTooLarge(TlsPendingTooLarge),
  /// rustls returned application data that does not lie in the bytes it
  /// released. This is a check on the rustls version that the crate pins.
  ForeignPayload,
  /// The ALPN list cannot be offered.
  InvalidAlpn(InvalidAlpn),
  /// A server's configuration allows early data, which rustls would drop without
  /// a word.
  EarlyDataEnabled,
  /// There is no trust anchor that can be read, neither in the system's store nor
  /// where the environment says.
  NoRoots,
}

impl fmt::Display for RecordIoError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      #[cfg(feature = "rustls")]
      Self::Tls(error) => write!(f, "tls: {}", kind(error)),
      Self::WindowShrunk(shrunk) => write!(
        f,
        "the receive window has {} bytes where the last call left {}",
        shrunk.actual, shrunk.expected
      ),
      Self::WindowReplaced => f.write_str("the receive window was replaced between two calls"),
      Self::ConsumeOverrun(overrun) => write!(
        f,
        "{} plaintext bytes consumed out of {}",
        overrun.requested, overrun.available
      ),
      Self::AdvanceRefused => f.write_str("the receive buffer did not advance inside its window"),
      Self::TlsPendingTooLarge(pending) => write!(
        f,
        "{} TLS bytes pending without progress, more than {}",
        pending.pending, pending.cap
      ),
      Self::ForeignPayload => {
        f.write_str("application data outside the bytes that rustls released")
      }
      Self::InvalidAlpn(alpn) => write!(
        f,
        "ALPN id {} of {} bytes cannot be offered",
        alpn.index, alpn.len
      ),
      Self::EarlyDataEnabled => f.write_str("the server's configuration allows early data"),
      Self::NoRoots => f.write_str("there is no trust anchor that can be read"),
    }
  }
}

impl fmt::Debug for RecordIoError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      #[cfg(feature = "rustls")]
      Self::Tls(error) => write!(f, "Tls({})", kind(error)),
      Self::WindowShrunk(shrunk) => shrunk.fmt(f),
      Self::WindowReplaced => f.write_str("WindowReplaced"),
      Self::ConsumeOverrun(overrun) => overrun.fmt(f),
      Self::AdvanceRefused => f.write_str("AdvanceRefused"),
      Self::TlsPendingTooLarge(pending) => pending.fmt(f),
      Self::ForeignPayload => f.write_str("ForeignPayload"),
      Self::InvalidAlpn(alpn) => alpn.fmt(f),
      Self::EarlyDataEnabled => f.write_str("EarlyDataEnabled"),
      Self::NoRoots => f.write_str("NoRoots"),
    }
  }
}

impl core::error::Error for RecordIoError {}

/// The kind of a rustls error, without anything the peer sent.
#[cfg(feature = "rustls")]
fn kind(error: &rustls::Error) -> &'static str {
  use rustls::Error;

  match error {
    Error::InappropriateMessage { .. } => "unexpected message",
    Error::InappropriateHandshakeMessage { .. } => "unexpected handshake message",
    Error::InvalidEncryptedClientHello(_) => "invalid encrypted client hello",
    Error::InvalidMessage(_) => "invalid message",
    Error::UnsupportedNameType => "unsupported name type",
    Error::DecryptError => "cannot decrypt",
    Error::EncryptError => "cannot encrypt",
    Error::PeerIncompatible(_) => "peer incompatible",
    Error::PeerMisbehaved(_) => "peer misbehaved",
    Error::AlertReceived(_) => "alert received",
    Error::InvalidCertificate(_) => "invalid certificate",
    Error::InvalidCertRevocationList(_) => "invalid certificate revocation list",
    Error::FailedToGetCurrentTime => "no current time",
    Error::FailedToGetRandomBytes => "no random bytes",
    Error::HandshakeNotComplete => "handshake not complete",
    Error::PeerSentOversizedRecord => "oversized record",
    Error::NoApplicationProtocol => "no application protocol",
    Error::NoSuitableCertificate => "no suitable certificate",
    Error::BadMaxFragmentSize => "bad maximum fragment size",
    Error::InconsistentKeys(_) => "inconsistent keys",
    Error::RejectedEch(_) => "encrypted client hello rejected",
    Error::ApiMisuse(_) => "call out of order",
    _ => "other",
  }
}

/// The payload of [`RecordIoError::WindowShrunk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowShrunk {
  expected: usize,
  actual: usize,
}

impl WindowShrunk {
  #[inline]
  pub(crate) const fn new(expected: usize, actual: usize) -> Self {
    Self { expected, actual }
  }

  /// The least length that the window had to have.
  #[inline]
  pub const fn expected(&self) -> usize {
    self.expected
  }

  /// The length that it had.
  #[inline]
  pub const fn actual(&self) -> usize {
    self.actual
  }
}

/// The payload of [`RecordIoError::ConsumeOverrun`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumeOverrun {
  requested: usize,
  available: usize,
}

impl ConsumeOverrun {
  #[inline]
  pub(crate) const fn new(requested: usize, available: usize) -> Self {
    Self {
      requested,
      available,
    }
  }

  /// How many plaintext bytes `consume` was asked for.
  #[inline]
  pub const fn requested(&self) -> usize {
    self.requested
  }

  /// How many there were.
  #[inline]
  pub const fn available(&self) -> usize {
    self.available
  }
}

/// The payload of [`RecordIoError::TlsPendingTooLarge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsPendingTooLarge {
  pending: usize,
  cap: usize,
}

impl TlsPendingTooLarge {
  #[inline]
  pub(crate) const fn new(pending: usize, cap: usize) -> Self {
    Self { pending, cap }
  }

  /// How many TLS bytes were pending.
  #[inline]
  pub const fn pending(&self) -> usize {
    self.pending
  }

  /// How many may be.
  #[inline]
  pub const fn cap(&self) -> usize {
    self.cap
  }
}

/// The payload of [`RecordIoError::InvalidAlpn`]: the first id that cannot be
/// offered.
///
/// An id has 1 to 255 bytes (RFC 7301 section 3.1). When [`len`](Self::len) is
/// in that range, the id itself is fine, and it is the one that takes the list
/// past [`MAX_ALPN_BYTES`](crate::MAX_ALPN_BYTES).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAlpn {
  index: usize,
  len: usize,
}

// An id of length 0 is one of the two things this type reports, and no
// collection: `is_empty` would only repeat `len() == 0`.
#[allow(clippy::len_without_is_empty)]
impl InvalidAlpn {
  #[inline]
  pub(crate) const fn new(index: usize, len: usize) -> Self {
    Self { index, len }
  }

  /// The id's position in the list, from 0.
  #[inline]
  pub const fn index(&self) -> usize {
    self.index
  }

  /// The id's length in bytes.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }
}

/// A refusal of the crate's own on the receive side.
///
/// It is `Copy` and holds no rustls type, so that the cursor, and the step that
/// carries out its plans, can be proven free of panics together with their
/// errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
  WindowShrunk(WindowShrunk),
  WindowReplaced,
  ConsumeOverrun(ConsumeOverrun),
  AdvanceRefused,
  TlsPendingTooLarge(TlsPendingTooLarge),
  ForeignPayload,
}

impl From<Refusal> for RecordIoError {
  fn from(refusal: Refusal) -> Self {
    match refusal {
      Refusal::WindowShrunk(shrunk) => Self::WindowShrunk(shrunk),
      Refusal::WindowReplaced => Self::WindowReplaced,
      Refusal::ConsumeOverrun(overrun) => Self::ConsumeOverrun(overrun),
      Refusal::AdvanceRefused => Self::AdvanceRefused,
      Refusal::TlsPendingTooLarge(pending) => Self::TlsPendingTooLarge(pending),
      Refusal::ForeignPayload => Self::ForeignPayload,
    }
  }
}

#[cfg(test)]
mod tests;
