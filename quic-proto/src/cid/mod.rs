//! Inline QUIC version 1 connection identifiers (RFC 9000 §5.1 and §17.2).

use core::{fmt, hash};

/// Maximum length in octets of a QUIC version 1 connection ID (RFC 9000 §17.2).
pub const MAX_CID_LEN: usize = 20;

/// Error returned when a connection ID exceeds [`MAX_CID_LEN`] (20 octets).
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("connection ID length {len} exceeds maximum {MAX_CID_LEN}")]
pub struct CidTooLong {
  len: usize,
}

impl CidTooLong {
  /// Creates an error recording the offending length in octets.
  #[inline]
  pub const fn new(len: usize) -> Self {
    Self { len }
  }

  /// Returns the rejected connection ID length in octets.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `false` (an over-long connection ID is never empty).
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
}

/// A QUIC version 1 connection ID stored inline (0 to 20 octets, RFC 9000 §17.2).
///
/// Unused trailing bytes in the inline array are always zeroed so value equality
/// and hashing depend strictly on the active prefix.
#[derive(Copy, Clone)]
pub struct ConnectionId {
  len: u8,
  bytes: [u8; MAX_CID_LEN],
}

impl ConnectionId {
  /// The zero-length connection ID.
  pub const EMPTY: Self = Self {
    len: 0,
    bytes: [0u8; MAX_CID_LEN],
  };

  /// Copies `slice` into an inline [`ConnectionId`].
  ///
  /// Returns [`CidTooLong`] if `slice.len() > MAX_CID_LEN`.
  #[inline]
  pub fn from_slice(slice: &[u8]) -> Result<Self, CidTooLong> {
    let len = slice.len();
    if len > MAX_CID_LEN {
      return Err(CidTooLong::new(len));
    }
    let mut bytes = [0u8; MAX_CID_LEN];
    if let Some(dst) = bytes.get_mut(..len) {
      dst.copy_from_slice(slice);
    }
    let len_u8 = u8::try_from(len).map_err(|_| CidTooLong::new(len))?;
    Ok(Self { len: len_u8, bytes })
  }

  /// Returns the active connection ID octets.
  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
  }

  /// Returns the length of this connection ID in octets (`0..=20`).
  #[inline]
  pub const fn len(&self) -> usize {
    self.len as usize
  }

  /// Returns `true` if this connection ID is zero-length.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }
}

impl Default for ConnectionId {
  #[inline]
  fn default() -> Self {
    Self::EMPTY
  }
}

impl AsRef<[u8]> for ConnectionId {
  #[inline]
  fn as_ref(&self) -> &[u8] {
    self.as_bytes()
  }
}

impl PartialEq for ConnectionId {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.as_bytes() == other.as_bytes()
  }
}

impl Eq for ConnectionId {}

impl PartialEq<[u8]> for ConnectionId {
  #[inline]
  fn eq(&self, other: &[u8]) -> bool {
    self.as_bytes() == other
  }
}

impl PartialEq<&[u8]> for ConnectionId {
  #[inline]
  fn eq(&self, other: &&[u8]) -> bool {
    self.as_bytes() == *other
  }
}

impl hash::Hash for ConnectionId {
  #[inline]
  fn hash<H: hash::Hasher>(&self, state: &mut H) {
    self.as_bytes().hash(state);
  }
}

impl fmt::Debug for ConnectionId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("ConnectionId(")?;
    for byte in self.as_bytes() {
      write!(f, "{byte:02x}")?;
    }
    f.write_str(")")
  }
}

#[cfg(test)]
mod tests;
