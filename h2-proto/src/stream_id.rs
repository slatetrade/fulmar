//! Validated 31-bit HTTP/2 stream identifier (RFC 9113 §5.1.1).

use derive_more::Display;

/// Maximum legal 31-bit HTTP/2 stream identifier (`2^31 - 1`, RFC 9113 §5.1.1).
pub const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// A validated 31-bit HTTP/2 stream identifier (`0..=2^31 - 1`, RFC 9113 §5.1.1).
///
/// Stream identifier `0` ([`StreamId::ZERO`]) is reserved for connection-wide
/// control frames. Client-initiated streams use odd non-zero identifiers;
/// server-initiated streams use even non-zero identifiers.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Display)]
#[display("{_0}")]
pub struct StreamId(u32);

impl StreamId {
  /// The connection control stream identifier (`0`, RFC 9113 §5.1.1).
  pub const ZERO: Self = Self(0);

  /// The largest valid 31-bit stream identifier (`0x7fff_ffff`, RFC 9113 §5.1.1).
  pub const MAX: Self = Self(MAX_STREAM_ID);

  /// Wraps `raw` if it fits within 31 bits (`<= 0x7fff_ffff`), returning `None`
  /// if the reserved most-significant bit is set.
  #[inline]
  pub const fn new(raw: u32) -> Option<Self> {
    if raw <= MAX_STREAM_ID {
      Some(Self(raw))
    } else {
      None
    }
  }

  /// Decodes a 32-bit wire field by clearing the reserved most-significant bit
  /// (RFC 9113 §4.1: receivers ignore the reserved bit).
  #[inline]
  pub const fn from_wire(raw: u32) -> Self {
    Self(raw & MAX_STREAM_ID)
  }

  /// Returns the underlying 31-bit identifier.
  #[inline]
  pub const fn get(self) -> u32 {
    self.0
  }

  /// Returns `true` when this is the connection control stream (`0`).
  #[inline]
  pub const fn is_zero(self) -> bool {
    self.0 == 0
  }

  /// Returns `true` when this is a client-initiated stream (odd, non-zero;
  /// RFC 9113 §5.1.1).
  #[inline]
  pub const fn is_client_initiated(self) -> bool {
    self.0 & 1 == 1
  }

  /// Returns `true` when this is a server-initiated stream (even, non-zero;
  /// RFC 9113 §5.1.1).
  #[inline]
  pub const fn is_server_initiated(self) -> bool {
    self.0 != 0 && self.0 & 1 == 0
  }

  /// Advances a non-zero stream identifier by 2 to the next identifier of the
  /// same initiator parity, returning `None` for [`StreamId::ZERO`] or if the
  /// result would exceed [`StreamId::MAX`].
  #[inline]
  pub const fn next(self) -> Option<Self> {
    if self.0 == 0 {
      return None;
    }
    match self.0.checked_add(2) {
      Some(n) if n <= MAX_STREAM_ID => Some(Self(n)),
      _ => None,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn stream_id_bounds_and_parity() {
    assert_eq!(StreamId::ZERO.get(), 0);
    assert!(StreamId::ZERO.is_zero());
    assert!(!StreamId::ZERO.is_client_initiated());
    assert!(!StreamId::ZERO.is_server_initiated());
    assert_eq!(StreamId::ZERO.next(), None);

    assert_eq!(StreamId::new(0), Some(StreamId::ZERO));
    assert_eq!(StreamId::new(MAX_STREAM_ID), Some(StreamId::MAX));
    assert_eq!(StreamId::new(0x8000_0000), None);
    assert_eq!(StreamId::new(u32::MAX), None);

    assert_eq!(StreamId::from_wire(0x8000_0001).get(), 1);
    assert_eq!(StreamId::from_wire(0x8000_0000), StreamId::ZERO);
    assert_eq!(StreamId::from_wire(u32::MAX), StreamId::MAX);

    let c1 = StreamId::new(1).expect("1 is valid");
    assert!(c1.is_client_initiated());
    assert!(!c1.is_server_initiated());
    assert_eq!(c1.next(), StreamId::new(3));

    let s2 = StreamId::new(2).expect("2 is valid");
    assert!(!s2.is_client_initiated());
    assert!(s2.is_server_initiated());
    assert_eq!(s2.next(), StreamId::new(4));

    assert_eq!(StreamId::MAX.next(), None);
    let max_even = StreamId::new(MAX_STREAM_ID - 1).expect("2^31 - 2 is valid");
    assert_eq!(max_even.next(), None);
  }
}
