//! Incremental RFC 1952 gzip member header and trailer parsers.
//!
//! Zero heap allocation: optional `FEXTRA`, `FNAME`, and `FCOMMENT` fields are
//! skipped incrementally while enforcing `max_header_bytes` and, when `FHCRC`
//! is set, updating the header CRC-32.

use core::fmt;

use super::{crc32::Crc32, decompress::DecompressError};

/// RFC 1952 §2.3.1 first identification byte (`ID1 = 31`).
const ID1: u8 = 0x1F;
/// RFC 1952 §2.3.1 second identification byte (`ID2 = 139`).
const ID2: u8 = 0x8B;
/// RFC 1952 §2.3.1 compression method for DEFLATE (`CM = 8`).
const CM_DEFLATE: u8 = 0x08;

/// RFC 1952 §2.3.1 `FLG.FHCRC` (bit 1): 2-byte header CRC-16 present.
const FLG_FHCRC: u8 = 0x02;
/// RFC 1952 §2.3.1 `FLG.FEXTRA` (bit 2): optional extra subfields present.
const FLG_FEXTRA: u8 = 0x04;
/// RFC 1952 §2.3.1 `FLG.FNAME` (bit 3): NUL-terminated original file name
/// present.
const FLG_FNAME: u8 = 0x08;
/// RFC 1952 §2.3.1 `FLG.FCOMMENT` (bit 4): NUL-terminated file comment
/// present.
const FLG_FCOMMENT: u8 = 0x10;
/// RFC 1952 §2.3.1 reserved `FLG` bits 5–7 (`Reserved FLG bits must be zero.`).
const FLG_RESERVED: u8 = 0xE0;

/// Length of the mandatory fixed RFC 1952 member header in bytes.
const FIXED_HEADER_LEN: usize = 10;

/// Length of the RFC 1952 member trailer (`CRC32` + `ISIZE`) in bytes.
const TRAILER_LEN: usize = 8;

/// Progress of [`GzipHeaderParser::feed`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum HeaderStep {
  /// Header is not yet complete; caller must supply more bytes. Carries the
  /// number of input bytes consumed from the offered slice.
  NeedsInput(usize),
  /// Complete RFC 1952 member header validated; DEFLATE payload starts
  /// immediately after the reported consumed byte count.
  Complete(usize),
}

/// Internal stage of the RFC 1952 header state machine.
#[derive(Copy, Clone, Eq, PartialEq)]
enum HeaderPhase {
  /// Reading the fixed 10-byte header (`ID1`, `ID2`, `CM`, `FLG`, `MTIME`,
  /// `XFL`, `OS`).
  Fixed {
    /// Fixed header octets collected so far.
    buf: [u8; FIXED_HEADER_LEN],
    /// Number of octets currently stored in `buf` (`0..10`).
    pos: u8,
  },
  /// Reading the 2-byte little-endian `XLEN` field for `FEXTRA`.
  ExtraLen {
    /// `XLEN` octets collected so far.
    buf: [u8; 2],
    /// Number of octets currently stored in `buf` (`0..2`).
    pos: u8,
  },
  /// Skipping `remaining` octets of `FEXTRA` payload.
  ExtraBody {
    /// Remaining `FEXTRA` octets to skip.
    remaining: u16,
  },
  /// Skipping the NUL-terminated `FNAME` field.
  Name,
  /// Skipping the NUL-terminated `FCOMMENT` field.
  Comment,
  /// Reading the 2-byte little-endian `FHCRC` (`CRC16`) field.
  Hcrc {
    /// `CRC16` octets collected so far.
    buf: [u8; 2],
    /// Number of octets currently stored in `buf` (`0..2`).
    pos: u8,
  },
  /// Header parsing has completed for the current member.
  Done,
}

impl HeaderPhase {
  /// Short tag name for redacted `Debug` formatting.
  const fn tag(&self) -> &'static str {
    match self {
      Self::Fixed { .. } => "Fixed",
      Self::ExtraLen { .. } => "ExtraLen",
      Self::ExtraBody { .. } => "ExtraBody",
      Self::Name => "Name",
      Self::Comment => "Comment",
      Self::Hcrc { .. } => "Hcrc",
      Self::Done => "Done",
    }
  }
}

/// Incremental RFC 1952 §2.3.1 gzip member header parser.
///
/// Enforces RFC 1952 §2.3.1.2 compliance: "A compliant decompressor must check
/// ID1, ID2, and CM, and provide an error indication if any of these have
/// incorrect values. It must examine FEXTRA/XLEN, FNAME, FCOMMENT and FHCRC at
/// least so it can skip over the optional fields if they are present." And: "A
/// compliant decompressor must give an error indication if any reserved bit is
/// non-zero, since such a bit could indicate the presence of a new field that
/// would cause subsequent data to be interpreted incorrectly."
#[derive(Copy, Clone)]
pub(crate) struct GzipHeaderParser {
  phase: HeaderPhase,
  flags: u8,
  bytes_read: usize,
  header_crc: Crc32,
}

impl fmt::Debug for GzipHeaderParser {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GzipHeaderParser")
      .field("phase", &self.phase.tag())
      .field("bytes_read", &self.bytes_read)
      .finish_non_exhaustive()
  }
}

impl GzipHeaderParser {
  /// Creates a parser ready for the first byte of an RFC 1952 member header.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      phase: HeaderPhase::Fixed {
        buf: [0; FIXED_HEADER_LEN],
        pos: 0,
      },
      flags: 0,
      bytes_read: 0,
      header_crc: Crc32::new(),
    }
  }

  /// Resets the parser in place for a subsequent concatenated gzip member.
  #[inline]
  pub(crate) fn reset(&mut self) {
    *self = Self::new();
  }

  /// Feeds compressed wire bytes into the header parser, enforcing
  /// `max_header_bytes` across the fixed header and all optional fields.
  pub(crate) fn feed(
    &mut self,
    input: &[u8],
    max_header_bytes: usize,
  ) -> Result<HeaderStep, DecompressError> {
    let mut cursor = input;
    let mut consumed: usize = 0;

    loop {
      match self.phase {
        HeaderPhase::Fixed { mut buf, mut pos } => {
          while usize::from(pos) < FIXED_HEADER_LEN {
            let Some((&byte, rest)) = cursor.split_first() else {
              self.phase = HeaderPhase::Fixed { buf, pos };
              return Ok(HeaderStep::NeedsInput(consumed));
            };
            // Validate ID1, ID2, CM, and reserved FLG bits immediately as each
            // octet arrives so trailing non-gzip garbage fails on byte 0, and
            // reject insufficient `max_header_bytes` as soon as the known
            // minimum header length exceeds it.
            match pos {
              0 => {
                if byte != ID1 {
                  return Err(DecompressError::InvalidGzipHeader);
                }
                if FIXED_HEADER_LEN > max_header_bytes {
                  return Err(DecompressError::HeaderTooLarge);
                }
              }
              1 if byte != ID2 => return Err(DecompressError::InvalidGzipHeader),
              2 if byte != CM_DEFLATE => return Err(DecompressError::InvalidGzipHeader),
              3 => {
                if (byte & FLG_RESERVED) != 0 {
                  return Err(DecompressError::InvalidGzipHeader);
                }
                if FIXED_HEADER_LEN.saturating_add(min_bytes_after_fixed(byte)) > max_header_bytes {
                  return Err(DecompressError::HeaderTooLarge);
                }
              }
              _ => {}
            }
            let next_read = self.bytes_read.saturating_add(1);
            if next_read > max_header_bytes {
              return Err(DecompressError::HeaderTooLarge);
            }
            if let Some(slot) = buf.get_mut(usize::from(pos)) {
              *slot = byte;
            }
            pos = pos.saturating_add(1);
            self.bytes_read = next_read;
            consumed = consumed.saturating_add(1);
            cursor = rest;
          }

          let flg = buf.get(3).copied().unwrap_or(0);
          self.flags = flg;
          if (flg & FLG_FHCRC) != 0 {
            self.header_crc.update(&buf);
          }

          let min_after = min_bytes_after_fixed(flg);
          if self.bytes_read.saturating_add(min_after) > max_header_bytes {
            return Err(DecompressError::HeaderTooLarge);
          }

          self.phase = next_phase_after_fixed(flg);
          if matches!(self.phase, HeaderPhase::Done) {
            return Ok(HeaderStep::Complete(consumed));
          }
        }

        HeaderPhase::ExtraLen { mut buf, mut pos } => {
          while usize::from(pos) < 2 {
            let Some((&byte, rest)) = cursor.split_first() else {
              self.phase = HeaderPhase::ExtraLen { buf, pos };
              return Ok(HeaderStep::NeedsInput(consumed));
            };
            let next_read = self.bytes_read.saturating_add(1);
            if next_read > max_header_bytes {
              return Err(DecompressError::HeaderTooLarge);
            }
            if pos == 0 {
              // `XLEN` is little-endian (`lo | (hi << 8)`), so `xlen >= lo`
              // regardless of the high byte. Reject immediately if even
              // `hi == 0` cannot fit within `max_header_bytes`.
              let min_after_lo = 1usize
                .saturating_add(usize::from(byte))
                .saturating_add(min_bytes_after_extra(self.flags));
              if next_read.saturating_add(min_after_lo) > max_header_bytes {
                return Err(DecompressError::HeaderTooLarge);
              }
            }
            if let Some(slot) = buf.get_mut(usize::from(pos)) {
              *slot = byte;
            }
            pos = pos.saturating_add(1);
            self.bytes_read = next_read;
            consumed = consumed.saturating_add(1);
            cursor = rest;
          }

          if (self.flags & FLG_FHCRC) != 0 {
            self.header_crc.update(&buf);
          }
          let xlen = u16::from_le_bytes(buf);
          let min_after = usize::from(xlen).saturating_add(min_bytes_after_extra(self.flags));
          if self.bytes_read.saturating_add(min_after) > max_header_bytes {
            return Err(DecompressError::HeaderTooLarge);
          }

          if xlen > 0 {
            self.phase = HeaderPhase::ExtraBody { remaining: xlen };
          } else {
            self.phase = next_phase_after_extra(self.flags);
            if matches!(self.phase, HeaderPhase::Done) {
              return Ok(HeaderStep::Complete(consumed));
            }
          }
        }

        HeaderPhase::ExtraBody { mut remaining } => {
          let take = cursor.len().min(usize::from(remaining));
          if take == 0 {
            return Ok(HeaderStep::NeedsInput(consumed));
          }
          let next_read = self.bytes_read.saturating_add(take);
          if next_read > max_header_bytes {
            return Err(DecompressError::HeaderTooLarge);
          }
          let chunk = cursor.get(..take).unwrap_or(&[]);
          if (self.flags & FLG_FHCRC) != 0 {
            self.header_crc.update(chunk);
          }
          self.bytes_read = next_read;
          consumed = consumed.saturating_add(take);
          cursor = cursor.get(take..).unwrap_or(&[]);
          let taken_u16 = u16::try_from(take).unwrap_or(u16::MAX);
          remaining = remaining.saturating_sub(taken_u16);

          if remaining > 0 {
            self.phase = HeaderPhase::ExtraBody { remaining };
            return Ok(HeaderStep::NeedsInput(consumed));
          }
          self.phase = next_phase_after_extra(self.flags);
          if matches!(self.phase, HeaderPhase::Done) {
            return Ok(HeaderStep::Complete(consumed));
          }
        }

        HeaderPhase::Name => {
          let min_after = min_bytes_after_name(self.flags);
          let budget = max_header_bytes
            .saturating_sub(self.bytes_read)
            .saturating_sub(min_after);
          if budget == 0 {
            return Err(DecompressError::HeaderTooLarge);
          }
          if cursor.is_empty() {
            return Ok(HeaderStep::NeedsInput(consumed));
          }
          let limit = cursor.len().min(budget);
          let scan = cursor.get(..limit).unwrap_or(&[]);
          if let Some(nul_idx) = scan.iter().position(|&b| b == 0) {
            let take = nul_idx.saturating_add(1);
            if (self.flags & FLG_FHCRC) != 0 {
              self.header_crc.update(scan.get(..take).unwrap_or(&[]));
            }
            self.bytes_read = self.bytes_read.saturating_add(take);
            consumed = consumed.saturating_add(take);
            cursor = cursor.get(take..).unwrap_or(&[]);
            self.phase = next_phase_after_name(self.flags);
            if matches!(self.phase, HeaderPhase::Done) {
              return Ok(HeaderStep::Complete(consumed));
            }
          } else if limit == budget {
            return Err(DecompressError::HeaderTooLarge);
          } else {
            if (self.flags & FLG_FHCRC) != 0 {
              self.header_crc.update(scan);
            }
            self.bytes_read = self.bytes_read.saturating_add(limit);
            consumed = consumed.saturating_add(limit);
            return Ok(HeaderStep::NeedsInput(consumed));
          }
        }

        HeaderPhase::Comment => {
          let min_after = min_bytes_after_comment(self.flags);
          let budget = max_header_bytes
            .saturating_sub(self.bytes_read)
            .saturating_sub(min_after);
          if budget == 0 {
            return Err(DecompressError::HeaderTooLarge);
          }
          if cursor.is_empty() {
            return Ok(HeaderStep::NeedsInput(consumed));
          }
          let limit = cursor.len().min(budget);
          let scan = cursor.get(..limit).unwrap_or(&[]);
          if let Some(nul_idx) = scan.iter().position(|&b| b == 0) {
            let take = nul_idx.saturating_add(1);
            if (self.flags & FLG_FHCRC) != 0 {
              self.header_crc.update(scan.get(..take).unwrap_or(&[]));
            }
            self.bytes_read = self.bytes_read.saturating_add(take);
            consumed = consumed.saturating_add(take);
            cursor = cursor.get(take..).unwrap_or(&[]);
            self.phase = next_phase_after_comment(self.flags);
            if matches!(self.phase, HeaderPhase::Done) {
              return Ok(HeaderStep::Complete(consumed));
            }
          } else if limit == budget {
            return Err(DecompressError::HeaderTooLarge);
          } else {
            if (self.flags & FLG_FHCRC) != 0 {
              self.header_crc.update(scan);
            }
            self.bytes_read = self.bytes_read.saturating_add(limit);
            consumed = consumed.saturating_add(limit);
            return Ok(HeaderStep::NeedsInput(consumed));
          }
        }

        HeaderPhase::Hcrc { mut buf, mut pos } => {
          while usize::from(pos) < 2 {
            let Some((&byte, rest)) = cursor.split_first() else {
              self.phase = HeaderPhase::Hcrc { buf, pos };
              return Ok(HeaderStep::NeedsInput(consumed));
            };
            let next_read = self.bytes_read.saturating_add(1);
            if next_read > max_header_bytes {
              return Err(DecompressError::HeaderTooLarge);
            }
            if let Some(slot) = buf.get_mut(usize::from(pos)) {
              *slot = byte;
            }
            pos = pos.saturating_add(1);
            self.bytes_read = next_read;
            consumed = consumed.saturating_add(1);
            cursor = rest;
          }

          // RFC 1952 §2.3.1: "The CRC16 consists of the two least significant
          // bytes of the CRC32 for all bytes of the gzip header up to and not
          // including the CRC16."
          let expected = (self.header_crc.finalize() & 0xFFFF) as u16;
          let actual = u16::from_le_bytes(buf);
          if actual != expected {
            return Err(DecompressError::ChecksumMismatch);
          }
          self.phase = HeaderPhase::Done;
          return Ok(HeaderStep::Complete(consumed));
        }

        HeaderPhase::Done => return Ok(HeaderStep::Complete(consumed)),
      }
    }
  }
}

/// Minimum optional header bytes remaining right after the fixed 10-byte
/// header.
#[inline]
const fn min_bytes_after_fixed(flg: u8) -> usize {
  let extra: usize = if (flg & FLG_FEXTRA) != 0 { 2 } else { 0 };
  extra.saturating_add(min_bytes_after_extra(flg))
}

/// Minimum optional header bytes remaining after `FEXTRA`.
#[inline]
const fn min_bytes_after_extra(flg: u8) -> usize {
  let name: usize = if (flg & FLG_FNAME) != 0 { 1 } else { 0 };
  name.saturating_add(min_bytes_after_name(flg))
}

/// Minimum optional header bytes remaining after `FNAME`.
#[inline]
const fn min_bytes_after_name(flg: u8) -> usize {
  let comment: usize = if (flg & FLG_FCOMMENT) != 0 { 1 } else { 0 };
  comment.saturating_add(min_bytes_after_comment(flg))
}

/// Minimum optional header bytes remaining after `FCOMMENT`.
#[inline]
const fn min_bytes_after_comment(flg: u8) -> usize {
  if (flg & FLG_FHCRC) != 0 { 2 } else { 0 }
}

/// First optional phase after the fixed 10-byte header.
#[inline]
const fn next_phase_after_fixed(flg: u8) -> HeaderPhase {
  if (flg & FLG_FEXTRA) != 0 {
    HeaderPhase::ExtraLen {
      buf: [0; 2],
      pos: 0,
    }
  } else {
    next_phase_after_extra(flg)
  }
}

/// Next optional phase after `FEXTRA`.
#[inline]
const fn next_phase_after_extra(flg: u8) -> HeaderPhase {
  if (flg & FLG_FNAME) != 0 {
    HeaderPhase::Name
  } else {
    next_phase_after_name(flg)
  }
}

/// Next optional phase after `FNAME`.
#[inline]
const fn next_phase_after_name(flg: u8) -> HeaderPhase {
  if (flg & FLG_FCOMMENT) != 0 {
    HeaderPhase::Comment
  } else {
    next_phase_after_comment(flg)
  }
}

/// Next optional phase after `FCOMMENT`.
#[inline]
const fn next_phase_after_comment(flg: u8) -> HeaderPhase {
  if (flg & FLG_FHCRC) != 0 {
    HeaderPhase::Hcrc {
      buf: [0; 2],
      pos: 0,
    }
  } else {
    HeaderPhase::Done
  }
}

/// Progress of [`GzipTrailerParser::feed`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum TrailerStep {
  /// Fewer than 8 trailer octets collected so far; carries input bytes
  /// consumed.
  NeedsInput(usize),
  /// All 8 trailer octets collected and verified against CRC-32 and `ISIZE`;
  /// carries input bytes consumed.
  Complete(usize),
}

/// Incremental RFC 1952 §2.3.1 8-byte gzip member trailer parser (`CRC32` +
/// `ISIZE`).
#[derive(Copy, Clone)]
pub(crate) struct GzipTrailerParser {
  buf: [u8; TRAILER_LEN],
  pos: u8,
}

impl fmt::Debug for GzipTrailerParser {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GzipTrailerParser")
      .field("bytes_read", &self.pos)
      .finish_non_exhaustive()
  }
}

impl GzipTrailerParser {
  /// Creates an empty trailer parser.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      buf: [0; TRAILER_LEN],
      pos: 0,
    }
  }

  /// Resets the trailer parser in place for a subsequent gzip member.
  #[inline]
  pub(crate) fn reset(&mut self) {
    self.pos = 0;
  }

  /// Feeds bytes into the 8-byte trailer accumulator and verifies `CRC32` and
  /// `ISIZE` once complete.
  pub(crate) fn feed(
    &mut self,
    input: &[u8],
    expected_crc32: u32,
    expected_isize: u32,
  ) -> Result<TrailerStep, DecompressError> {
    let need = TRAILER_LEN.saturating_sub(usize::from(self.pos));
    let take = input.len().min(need);
    let start = usize::from(self.pos);
    let end = start.saturating_add(take);
    if let (Some(dst), Some(src)) = (self.buf.get_mut(start..end), input.get(..take)) {
      dst.copy_from_slice(src);
    }
    let taken_u8 = u8::try_from(take).unwrap_or(u8::MAX);
    self.pos = self.pos.saturating_add(taken_u8);

    if usize::from(self.pos) < TRAILER_LEN {
      return Ok(TrailerStep::NeedsInput(take));
    }

    let crc_bytes = [
      self.buf.first().copied().unwrap_or(0),
      self.buf.get(1).copied().unwrap_or(0),
      self.buf.get(2).copied().unwrap_or(0),
      self.buf.get(3).copied().unwrap_or(0),
    ];
    let isize_bytes = [
      self.buf.get(4).copied().unwrap_or(0),
      self.buf.get(5).copied().unwrap_or(0),
      self.buf.get(6).copied().unwrap_or(0),
      self.buf.get(7).copied().unwrap_or(0),
    ];

    if u32::from_le_bytes(crc_bytes) != expected_crc32 {
      return Err(DecompressError::ChecksumMismatch);
    }
    if u32::from_le_bytes(isize_bytes) != expected_isize {
      return Err(DecompressError::SizeMismatch);
    }
    Ok(TrailerStep::Complete(take))
  }
}
