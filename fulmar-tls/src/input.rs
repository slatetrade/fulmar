//! The TLS region of a window, as the input buffer that rustls asks for.

use core::ops::Range;
use rustls::TlsInputBuffer;

/// The TLS region during one run of rustls.
///
/// rustls may only see fewer bytes at the front, through `discard`, and never
/// other bytes or fewer at the end: it keeps offsets into this region from call
/// to call, and panics when one of them lies outside. Both methods below are
/// total, whatever it asks for.
pub(crate) struct Input<'a> {
  region: &'a mut [u8],
  released: usize,
  eof: bool,
  closed: bool,
}

impl<'a> Input<'a> {
  pub(crate) fn new(region: &'a mut [u8], eof: bool) -> Self {
    Self {
      region,
      released: 0,
      eof,
      closed: false,
    }
  }

  /// How many bytes rustls gave up, from the region's front.
  pub(crate) fn released(&self) -> usize {
    self.released
  }

  /// Whether the peer's close_notify arrived in this run.
  pub(crate) fn closed(&self) -> bool {
    self.closed
  }

  /// Where the `len` bytes at `address` lie in the region.
  ///
  /// `None` unless all of them are in the bytes that rustls released. The others
  /// are still rustls's, and what lies outside the region is no plaintext of
  /// this window.
  pub(crate) fn locate(&self, address: usize, len: usize) -> Option<Range<usize>> {
    let start = address.checked_sub(self.region.as_ptr().addr())?;
    let end = start.checked_add(len)?;
    (end <= self.released).then_some(start..end)
  }
}

impl TlsInputBuffer for Input<'_> {
  fn slice_mut(&mut self) -> &mut [u8] {
    self.region.get_mut(self.released..).unwrap_or_default()
  }

  fn discard(&mut self, num_bytes: usize) {
    self.released = self
      .released
      .saturating_add(num_bytes)
      .min(self.region.len());
  }

  fn received_close_notify(&mut self) {
    self.closed = true;
  }

  fn has_seen_eof(&self) -> bool {
    self.eof
  }
}

#[cfg(test)]
mod tests;
