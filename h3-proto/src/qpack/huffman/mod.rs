//! HPACK/QPACK Huffman coding (RFC 7541 Appendix B). Decode is mandatory
//! (peers may Huffman-code string literals); `encoded_len` sizes the encoder's
//! output. The decoder is a panic-free 4-bit nibble-indexed DFA over the
//! canonical RFC 7541 Appendix B code tree.

use core::cmp::Ordering;

use super::QpackError;
use crate::error::BufferTooSmallDetail;
mod generated;

use generated::{CODE_LENGTHS, HUFFMAN_ROOT};

/// The number of bytes `input` occupies Huffman-encoded: the sum of the per-byte
/// code lengths, rounded up to whole bytes.
// The seed for outbound Huffman encoding (tracked separately); no production
// caller sizes an encode yet, so it is dead outside tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn encoded_len(input: &[u8]) -> usize {
  let bits = input.iter().fold(0usize, |acc, &byte| {
    acc.saturating_add(
      CODE_LENGTHS
        .get(usize::from(byte))
        .map_or(0, |&len| usize::from(len)),
    )
  });
  bits.div_ceil(8)
}

/// Decodes a Huffman-coded byte string from `input` into `out`, returning the
/// number of bytes written. Rejects the EOS symbol, padding longer than 7 bits,
/// and non-all-ones padding (RFC 7541 §5.2).
///
/// Processes each input byte as two 4-bit nibbles through a 256-state DFA table.
/// Because the shortest RFC 7541 Appendix B code is 5 bits, each nibble emits at
/// most one byte. If `out` runs out of space, continues validating every
/// remaining nibble and trailing padding on a cold path without allocating so a
/// wire Huffman violation is never masked by a local scratch-buffer limit
/// (`QpackError::Buffer`).
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, QpackError> {
  let mut state = HUFFMAN_ROOT;
  let mut written: usize = 0;
  for &byte in input {
    for nibble in [byte.wrapping_shr(4), byte & 0x0f] {
      let [lo, hi] = generated::step(state, nibble).to_le_bytes();
      match i8::from_ne_bytes([hi]).cmp(&0) {
        Ordering::Greater => {
          let Some(slot) = out.get_mut(written) else {
            return Err(validate_overflow(input, out.len()));
          };
          *slot = lo;
          written = written.saturating_add(1);
          state = hi;
        }
        Ordering::Equal => state = lo,
        Ordering::Less => return Err(QpackError::HuffmanEos),
      }
    }
  }
  if generated::is_accepting(state) {
    Ok(written)
  } else {
    Err(QpackError::HuffmanPadding)
  }
}

/// Returns `true` iff the valid Huffman-coded `encoded` string decodes to the
/// exact octets in `expected`, without writing to any scratch buffer.
#[cold]
#[inline(never)]
pub(crate) fn decoded_eq(encoded: &[u8], expected: &[u8]) -> bool {
  let mut state = HUFFMAN_ROOT;
  let mut pos: usize = 0;
  for &byte in encoded {
    for nibble in [byte.wrapping_shr(4), byte & 0x0f] {
      let [lo, hi] = generated::step(state, nibble).to_le_bytes();
      match i8::from_ne_bytes([hi]).cmp(&0) {
        Ordering::Greater => {
          if expected.get(pos).copied() != Some(lo) {
            return false;
          }
          pos = pos.saturating_add(1);
          state = hi;
        }
        Ordering::Equal => state = lo,
        Ordering::Less => return false,
      }
    }
  }
  generated::is_accepting(state) && pos == expected.len()
}

/// Validates the full Huffman-coded `input` without writing output once `out` ran out
/// of capacity, keeping the normal `decode` hot loop identical to the non-overflowing
/// fast path while never masking a wire Huffman error behind `QpackError::Buffer`.
#[cold]
#[inline(never)]
fn validate_overflow(input: &[u8], out_len: usize) -> QpackError {
  let mut state = HUFFMAN_ROOT;
  let mut total: usize = 0;
  for &byte in input {
    for nibble in [byte.wrapping_shr(4), byte & 0x0f] {
      let [lo, hi] = generated::step(state, nibble).to_le_bytes();
      match i8::from_ne_bytes([hi]).cmp(&0) {
        Ordering::Greater => {
          total = total.saturating_add(1);
          state = hi;
        }
        Ordering::Equal => state = lo,
        Ordering::Less => return QpackError::HuffmanEos,
      }
    }
  }
  if generated::is_accepting(state) {
    QpackError::Buffer(BufferTooSmallDetail::new(total, out_len))
  } else {
    QpackError::HuffmanPadding
  }
}
