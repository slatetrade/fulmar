//! Outbound header-list supplier trait ([`Headers`]).
//!
//! Keeps the HTTP/2 protocol core agnostic of how a driver stores outbound
//! header collections (static slices, `http::HeaderMap`, WebSocket handshake
//! headers, or custom arena lists). Raw byte slices (preserving RFC 9110 §5.5
//! `obs-text`), UTF-8 `&str` pairs, and [`HeaderField`] slices (preserving
//! RFC 7541 §6.2.3 never-indexed flags) are supported without allocation.

use crate::{error::Error, hpack::HeaderField};

/// An outbound HTTP/2 field section supplied to the protocol core for
/// semantic validation and HPACK encoding.
///
/// The connection calls [`Headers::for_each`] more than once for a single
/// outbound header block (first to validate and size the section, then to
/// HPACK-encode it). Implementations MUST visit the exact same sequence of
/// [`HeaderField`] entries — with identical names, values, and
/// [`HeaderField::never_index`] flags — on every call, in transmission order
/// (pseudo-headers first, followed by regular header fields, per RFC 9113
/// §8.3). If two walks disagree, the connection fails before queueing anything.
/// Returning `Err` aborts traversal immediately.
pub trait Headers {
  /// Visits each [`HeaderField`] in transmission order.
  ///
  /// Must be repeatable: consecutive calls on the same `&self` must yield the
  /// exact same sequence of fields.
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error>;
}

impl<T: Headers + ?Sized> Headers for &T {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    (**self).for_each(f)
  }
}

/// Blanket implementation for slices of raw `(name, value)` byte pairs.
impl<'a> Headers for [(&'a [u8], &'a [u8])] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    for &(name, value) in self {
      f(HeaderField::new(name, value));
    }
    Ok(())
  }
}

/// Blanket implementation for fixed-length arrays of raw `(name, value)` byte pairs.
impl<'a, const N: usize> Headers for [(&'a [u8], &'a [u8]); N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    self.as_slice().for_each(f)
  }
}

/// Blanket implementation for slices of UTF-8 `(name, value)` string pairs.
impl<'a> Headers for [(&'a str, &'a str)] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    for &(name, value) in self {
      f(HeaderField::new(name.as_bytes(), value.as_bytes()));
    }
    Ok(())
  }
}

/// Blanket implementation for fixed-length arrays of UTF-8 `(name, value)` string pairs.
impl<'a, const N: usize> Headers for [(&'a str, &'a str); N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    self.as_slice().for_each(f)
  }
}

/// Blanket implementation for slices of [`HeaderField`] values, preserving each
/// field's [`HeaderField::never_index`] flag (RFC 7541 §6.2.3).
impl Headers for [HeaderField<'_>] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
    for &field in self {
      f(field);
    }
    Ok(())
  }
}

/// Blanket implementation for fixed-length arrays of [`HeaderField`] values,
/// preserving each field's [`HeaderField::never_index`] flag.
impl<const N: usize> Headers for [HeaderField<'_>; N] {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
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
      .for_each(&mut |field| {
        assert!(!field.never_index());
        count = count.saturating_add(1);
        total_bytes = total_bytes
          .saturating_add(field.name().len())
          .saturating_add(field.value().len());
      })
      .unwrap();
    assert_eq!(count, 2);
    assert_eq!(total_bytes, 7 + 3 + 5 + 1);

    let byte_arr: [(&[u8], &[u8]); 1] = [(b"x-bin", &[0x80, 0xff])];
    let mut saw_obs = false;
    byte_arr
      .for_each(&mut |field| {
        if field.name() == b"x-bin" && field.value() == [0x80, 0xff] && !field.never_index() {
          saw_obs = true;
        }
      })
      .unwrap();
    assert!(saw_obs);

    let hf_arr = [
      HeaderField::new(b":status", b"200"),
      HeaderField::never_indexed(b"x-api-key", b"s3cret"),
    ];
    let mut saw_status = false;
    let mut saw_secret = false;
    (&hf_arr)
      .for_each(&mut |field| {
        if field.name() == b":status" && field.value() == b"200" && !field.never_index() {
          saw_status = true;
        }
        if field.name() == b"x-api-key" && field.value() == b"s3cret" && field.never_index() {
          saw_secret = true;
        }
      })
      .unwrap();
    assert!(saw_status);
    assert!(saw_secret);
  }
}
