//! Borrowed header access for decoded field sections, and the outbound-header
//! supplier trait. Keeps the core WebSocket-agnostic: the driver decides which
//! headers go out (e.g. from websocket-proto's `connect` module) and inspects
//! the ones that come in.

use core::fmt;

/// One outbound HTTP/3 header field borrowing its name and raw value bytes,
/// carrying the RFC 9204 §7.1.3 never-indexed (`N`) flag.
///
/// Field names are validated UTF-8 tokens (`&str`), while field values are raw
/// byte slices (`&[u8]`) so RFC 9110 §5.5 `obs-text` (`0x80..=0xFF`) is
/// preserved verbatim.
///
/// `Debug` prints field lengths and the `never_index` flag, never header names
/// or values.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct HeaderField<'a> {
  name: &'a str,
  value: &'a [u8],
  never_index: bool,
}

impl fmt::Debug for HeaderField<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HeaderField")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .field("never_index", &self.never_index)
      .finish_non_exhaustive()
  }
}

impl<'a> HeaderField<'a> {
  /// Constructs a regular header field (`never_index == false`).
  #[inline]
  pub const fn new(name: &'a str, value: &'a [u8]) -> Self {
    Self {
      name,
      value,
      never_index: false,
    }
  }

  /// Constructs a sensitive header field marked never-indexed (RFC 9204 §7.1.3).
  #[inline]
  pub const fn never_indexed(name: &'a str, value: &'a [u8]) -> Self {
    Self {
      name,
      value,
      never_index: true,
    }
  }

  /// Constructs a header field with an explicit `never_index` flag (useful when
  /// forwarding a decoded [`Pair`](crate::qpack::Pair)).
  #[inline]
  pub const fn with_never_index(name: &'a str, value: &'a [u8], never_index: bool) -> Self {
    Self {
      name,
      value,
      never_index,
    }
  }

  /// The header field name.
  #[inline]
  pub const fn name(&self) -> &'a str {
    self.name
  }

  /// The raw header field value bytes (may carry RFC 9110 §5.5 `obs-text`).
  #[inline]
  pub const fn value(&self) -> &'a [u8] {
    self.value
  }

  /// Returns `true` when this field must be encoded with the QPACK
  /// never-indexed literal representation and never inserted into the dynamic table
  /// (RFC 9204 §7.1.3).
  #[inline]
  pub const fn never_index(&self) -> bool {
    self.never_index
  }
}

/// An outbound header set the core QPACK-encodes. The driver implements this
/// (typically forwarding a `websocket_proto::handshake::connect` header iterator
/// or an application header map).
pub trait Headers {
  /// Visits each [`HeaderField`] in order. Returning `Err` aborts encoding.
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error>;
}

impl<T: Headers + ?Sized> Headers for &T {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    (**self).for_each(f)
  }
}

/// Blanket impl for slices of UTF-8 `(name, value)` pairs (`never_index == false`).
impl<'a> Headers for [(&'a str, &'a str)] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    for &(n, v) in self {
      f(HeaderField::new(n, v.as_bytes()));
    }
    Ok(())
  }
}

/// Blanket impl for fixed-length arrays of UTF-8 `(name, value)` pairs.
impl<'a, const N: usize> Headers for [(&'a str, &'a str); N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    self.as_slice().for_each(f)
  }
}

/// Blanket impl for slices of `(name, value)` pairs carrying raw value bytes
/// (preserving RFC 9110 §5.5 `obs-text`, `never_index == false`).
impl<'a> Headers for [(&'a str, &'a [u8])] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    for &(n, v) in self {
      f(HeaderField::new(n, v));
    }
    Ok(())
  }
}

/// Blanket impl for fixed-length arrays of `(name, value)` pairs carrying raw
/// value bytes.
impl<'a, const N: usize> Headers for [(&'a str, &'a [u8]); N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    self.as_slice().for_each(f)
  }
}

/// Blanket impl for slices of [`HeaderField`] values, preserving each field's
/// [`HeaderField::never_index`] flag (RFC 9204 §7.1.3).
impl Headers for [HeaderField<'_>] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    for &field in self {
      f(field);
    }
    Ok(())
  }
}

/// Blanket impl for fixed-length arrays of [`HeaderField`] values.
impl<const N: usize> Headers for [HeaderField<'_>; N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), crate::Error> {
    self.as_slice().for_each(f)
  }
}

#[cfg(test)]
mod tests;
