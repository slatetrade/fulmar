use core::{fmt, iter::FusedIterator};

use crate::RawStr;

/// An inbound JSON-RPC 2.0 `id` member.
///
/// Absent `id` stays `Option::None` at the message level; `"id": null` is
/// [`Id::Null`]. It derives no equality traits; match outbound `u64` ids with
/// [`as_u64`](Self::as_u64).
#[derive(Clone, Copy)]
pub enum Id<'a> {
  /// JSON `null`.
  Null,
  /// A JSON number token, preserved verbatim.
  Number(IdNumber<'a>),
  /// A JSON string token, still escaped.
  Str(RawStr<'a>),
}

impl Id<'_> {
  /// Returns `Some(n)` if this id is a canonical unsigned integer fitting in
  /// `u64`, and `None` otherwise.
  #[must_use]
  #[inline]
  pub fn as_u64(&self) -> Option<u64> {
    match self {
      Self::Number(number) => number.as_u64(),
      Self::Null | Self::Str(_) => None,
    }
  }
}

impl fmt::Debug for Id<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Null => f.write_str("Null"),
      Self::Number(number) => f.debug_tuple("Number").field(number).finish(),
      Self::Str(raw) => f.debug_tuple("Str").field(raw).finish(),
    }
  }
}

/// The raw JSON number token of a numeric [`Id`].
///
/// Preserves the exact wire token (such as `-0`, `1.0`, or `1e0`) so callers
/// can distinguish tokens or echo them unchanged. Its `Debug` implementation
/// prints only its byte length and never prints peer bytes.
#[derive(Clone, Copy)]
pub struct IdNumber<'a> {
  token: &'a str,
}

impl<'a> IdNumber<'a> {
  /// Wraps the raw JSON number token.
  #[cfg_attr(not(any(feature = "std", feature = "alloc")), allow(dead_code))]
  #[inline]
  pub(crate) const fn from_token(token: &'a str) -> Self {
    Self { token }
  }

  /// The raw JSON number token as received.
  #[must_use]
  #[inline]
  pub const fn as_str(&self) -> &'a str {
    self.token
  }

  /// The raw JSON number token bytes as received.
  #[must_use]
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.token.as_bytes()
  }

  /// Parses the token as a canonical `u64` matching `0` or `[1-9][0-9]*`.
  ///
  /// Non-canonical spellings (`-0`, `1.0`, `1e0`, leading zeros) and integers
  /// above `u64::MAX` return `None`.
  #[must_use]
  pub fn as_u64(&self) -> Option<u64> {
    let bytes = self.token.as_bytes();
    match bytes {
      [b'0'] => Some(0),
      [first @ b'1'..=b'9', rest @ ..] => {
        let mut acc = u64::from(first.saturating_sub(b'0'));
        for &byte in rest {
          if !byte.is_ascii_digit() {
            return None;
          }
          acc = acc
            .checked_mul(10)?
            .checked_add(u64::from(byte.saturating_sub(b'0')))?;
        }
        Some(acc)
      }
      _ => None,
    }
  }
}

impl fmt::Debug for IdNumber<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("IdNumber")
      .field("len", &self.token.len())
      .finish()
  }
}

/// Allocates outbound request ids.
///
/// Ids start at 1, never repeat, and never wrap: after `u64::MAX` the
/// allocator yields `None` forever. A client that runs out opens a new
/// connection.
#[derive(Debug, Clone)]
pub struct IdAllocator {
  /// The next id to hand out; 0 means exhausted.
  next: u64,
}

impl IdAllocator {
  /// A fresh allocator whose first id is 1.
  #[inline]
  pub const fn new() -> Self {
    Self { next: 1 }
  }

  /// Creates an allocator starting at `next`, where `0` means exhausted.
  #[cfg(test)]
  pub(crate) const fn starting_at(next: u64) -> Self {
    Self { next }
  }
}

impl Default for IdAllocator {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl Iterator for IdAllocator {
  type Item = u64;

  #[inline]
  fn next(&mut self) -> Option<u64> {
    if self.next == 0 {
      return None;
    }
    let id = self.next;
    self.next = id.checked_add(1).unwrap_or(0);
    Some(id)
  }
}

impl FusedIterator for IdAllocator {}

#[cfg(test)]
mod tests;
