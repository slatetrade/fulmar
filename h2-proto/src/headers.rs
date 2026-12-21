//! Outbound header-list supplier trait ([`Headers`]).
//!
//! Keeps the HTTP/2 protocol core agnostic of how a driver stores outbound
//! header collections (static slices, `http::HeaderMap`, WebSocket handshake
//! headers, or custom arena lists). Both raw `&[u8]` pairs (preserving
//! RFC 9110 §5.5 `obs-text`) and UTF-8 `&str` pairs are supported without
//! allocation.

use crate::{error::Error, hpack::HeaderField};

/// An outbound HTTP/2 field section supplied to the protocol core for
/// single-pass semantic validation and HPACK encoding.
///
/// Implementations visit each `(name, value)` byte pair in transmission order
/// (pseudo-headers first, followed by regular header fields, per RFC 9113
/// §8.3). Returning `Err` aborts traversal immediately.
pub trait Headers {
  /// Visits each `(name, value)` pair in order.
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error>;
}

impl<T: Headers + ?Sized> Headers for &T {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    (**self).for_each(f)
  }
}

/// Blanket implementation for slices of raw `(name, value)` byte pairs.
impl<'a> Headers for [(&'a [u8], &'a [u8])] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    for &(name, value) in self {
      f(name, value);
    }
    Ok(())
  }
}

/// Blanket implementation for fixed-length arrays of raw `(name, value)` byte pairs.
impl<'a, const N: usize> Headers for [(&'a [u8], &'a [u8]); N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    self.as_slice().for_each(f)
  }
}

/// Blanket implementation for slices of UTF-8 `(name, value)` string pairs.
impl<'a> Headers for [(&'a str, &'a str)] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    for &(name, value) in self {
      f(name.as_bytes(), value.as_bytes());
    }
    Ok(())
  }
}

/// Blanket implementation for fixed-length arrays of UTF-8 `(name, value)` string pairs.
impl<'a, const N: usize> Headers for [(&'a str, &'a str); N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    self.as_slice().for_each(f)
  }
}

/// Blanket implementation for slices of decoded [`HeaderField`] values.
impl<'a> Headers for [HeaderField<'a>] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    for field in self {
      f(field.name(), field.value());
    }
    Ok(())
  }
}

/// Blanket implementation for fixed-length arrays of decoded [`HeaderField`] values.
impl<'a, const N: usize> Headers for [HeaderField<'a>; N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), Error> {
    self.as_slice().for_each(f)
  }
}

#[cfg(test)]
mod tests {
  use super::Headers;
  use crate::hpack::HeaderField;

  #[test]
  fn visits_str_byte_and_header_field_slices() {
    let str_slice: &[(&str, &str)] = &[(":method", "GET"), (":path", "/")];
    let mut count = 0usize;
    let mut total_bytes = 0usize;
    str_slice
      .for_each(&mut |n, v| {
        count = count.saturating_add(1);
        total_bytes = total_bytes.saturating_add(n.len()).saturating_add(v.len());
      })
      .unwrap();
    assert_eq!(count, 2);
    assert_eq!(total_bytes, 7 + 3 + 5 + 1);

    let byte_arr: [(&[u8], &[u8]); 1] = [(b"x-bin", &[0x80, 0xff])];
    let mut saw_obs = false;
    byte_arr
      .for_each(&mut |n, v| {
        if n == b"x-bin" && v == [0x80, 0xff] {
          saw_obs = true;
        }
      })
      .unwrap();
    assert!(saw_obs);

    let hf_arr = [HeaderField::new(b":status", b"200")];
    let mut saw_status = false;
    (&hf_arr)
      .for_each(&mut |n, v| {
        if n == b":status" && v == b"200" {
          saw_status = true;
        }
      })
      .unwrap();
    assert!(saw_status);
  }
}
