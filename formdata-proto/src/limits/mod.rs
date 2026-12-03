//! The limits a reader holds a form to.

/// The ceilings one form is held to: how many parts, how long each part head,
/// and how many bytes in all.
///
/// A form that passes one ends in a typed, terminal
/// [`FormDataError`](crate::FormDataError), and no event is yielded for a byte
/// past the limit.
///
/// # What each counts
///
/// - **`max_parts`** counts every part. The part one over the limit is
///   [`TooManyParts`](crate::FormDataError::TooManyParts), whatever its fields
///   say. It is asked once the framer has read the head whole, so a head the
///   framer refuses, as too long or as holding a dash-boundary line, ends in
///   its framing error first.
/// - **`max_part_head_bytes`** bounds each part head, in both feeds. A head is
///   every byte from the one after its delimiter line to the last one before
///   the blank line's CRLF. A longer one is refused, never truncated.
/// - **`max_total_bytes`** counts every byte the reader consumes: the preamble,
///   every part, the padding runs and the epilogue. It is a `u64`, because a
///   body can be longer than a 32-bit `usize`.
///
/// # Zero is a limit
///
/// `0` is the smallest value of each, and never the spelling of no limit:
///
/// - `max_parts = 0` refuses the first part. A form with no part still ends.
/// - `max_part_head_bytes = 0` admits only an empty head.
/// - `max_total_bytes = 0` refuses any non-empty feed before
///   [`finish`](crate::FormData::finish). A feed after `finish` is a caller
///   error that no limit holds, so this one does not refuse it either.
///
/// A caller who wants no limit passes `usize::MAX` or `u64::MAX`. For
/// `max_part_head_bytes` that holds under the contiguous feed only, where the
/// caller's buffer must still hold the whole head: a discontiguous reader
/// built with `usize::MAX` is refused with `Framing(ScratchTooShort)`, because
/// its scratch has to be that long.
///
/// # Defaults
///
/// [`new`](Self::new) and [`Default`] give these. They hold smear's
/// configuration, which is 64 files plus their fields within a 1 GiB body.
///
/// - **`max_total_bytes` is `1 << 30`,** which is 1 GiB, smear's body limit.
/// - **`max_parts` is 256.** 64 file parts, one text field for each file, and
///   the two fields `operations` and `map` of a GraphQL multipart request are
///   64 + 64 + 2 = 130 parts. The next power of two leaves room for a few more
///   fields.
/// - **`max_part_head_bytes` is 2048.** A filename of 255 bytes and a name of
///   255 bytes, each written as `%XX` escapes that triple it to 765 bytes,
///   plus the `Content-Disposition` syntax and a `Content-Type` line, come to
///   about 1.7 KiB, so 2 KiB admits the worst head such a name and filename
///   make. It is also the least scratch a reader of a discontiguous input owns,
///   so 2 KiB is the per-stream memory the default costs.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Limits {
  max_parts: usize,
  max_part_head_bytes: usize,
  max_total_bytes: u64,
}

impl Limits {
  /// 64 file parts, one text field for each, and GraphQL's `operations` and
  /// `map` make 130; the next power of two is 256.
  const DEFAULT_MAX_PARTS: usize = 256;
  /// 2 KiB, over the 1.7 KiB worst case in this type's documentation.
  const DEFAULT_MAX_PART_HEAD_BYTES: usize = 2048;
  /// 1 GiB, smear's body limit.
  const DEFAULT_MAX_TOTAL_BYTES: u64 = 1 << 30;

  /// The default limits, which the type's documentation gives with their
  /// arithmetic.
  #[must_use]
  pub const fn new() -> Self {
    Self {
      max_parts: Self::DEFAULT_MAX_PARTS,
      max_part_head_bytes: Self::DEFAULT_MAX_PART_HEAD_BYTES,
      max_total_bytes: Self::DEFAULT_MAX_TOTAL_BYTES,
    }
  }

  /// Sets how many parts a form may hold. `0` refuses the first part, and
  /// `usize::MAX` is no limit.
  #[must_use]
  pub const fn with_max_parts(mut self, max_parts: usize) -> Self {
    self.max_parts = max_parts;
    self
  }

  /// Sets how many bytes one part head may hold. `0` admits only an empty
  /// head, and `usize::MAX` is no limit under the contiguous feed, where the
  /// caller's buffer must still hold the whole head.
  ///
  /// The discontiguous feed copies each head into the reader's scratch, which
  /// therefore has to be at least this long, so a reader built with
  /// `usize::MAX` is refused with `Framing(ScratchTooShort)`.
  #[must_use]
  pub const fn with_max_part_head_bytes(mut self, max_part_head_bytes: usize) -> Self {
    self.max_part_head_bytes = max_part_head_bytes;
    self
  }

  /// Sets how many bytes a form may hold in all. `0` refuses any non-empty
  /// feed before [`finish`](crate::FormData::finish), and `u64::MAX` is no
  /// limit.
  #[must_use]
  pub const fn with_max_total_bytes(mut self, max_total_bytes: u64) -> Self {
    self.max_total_bytes = max_total_bytes;
    self
  }

  /// How many parts a form may hold.
  #[must_use]
  pub const fn max_parts(&self) -> usize {
    self.max_parts
  }

  /// How many bytes one part head may hold.
  #[must_use]
  pub const fn max_part_head_bytes(&self) -> usize {
    self.max_part_head_bytes
  }

  /// How many bytes a form may hold in all.
  #[must_use]
  pub const fn max_total_bytes(&self) -> u64 {
    self.max_total_bytes
  }
}

impl Default for Limits {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests;
